package health

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The server's own line. Every path starts with the same first step, from
// this server to its provider's gateway. When packets go missing there, each
// path looks weak although none of the far servers is at fault. The monitor
// therefore pings the gateway in every full round and notes how busy the
// network card is while it does.

const (
	linePings   = 10
	lineSpacing = 100 * time.Millisecond
	lineWindow  = time.Hour
	// lossyPercent is the loss above which a path is no longer good; it is
	// the interface's limit for the grade "good" too.
	lossyPercent = 1.5
	// unevenMillis is the jitter above which a path is no longer good enough.
	unevenMillis = 20
	// Fewer packets than these say nothing about loss.
	lineMinimum = 40
	pathMinimum = 10
	// pathLosses is how many packets the paths must have lost together.
	pathLosses = 4
)

// LineSample is one look at the line. Sent is 0 without a known gateway.
type LineSample struct {
	Time    time.Time
	Gateway string
	Sent    int
	Lost    int
	RTT     *float64
	// Received and Transmitted are bits per second during the pings; nil when
	// the card's counters cannot be read.
	Received    *float64
	Transmitted *float64
	Queues      int
	CPUs        int
}

// Line trouble: "gateway" when packets are already lost on the first step,
// "network" when every path loses packets and the gateway does not show why.
const (
	LineGateway = "gateway"
	LineNetwork = "network"
)

// LineView summarizes the last hour of the line.
type LineView struct {
	Gateway string `json:"gateway,omitempty"`
	// Loss and Ping describe the gateway; nil when it does not answer pings.
	Loss *float64 `json:"loss,omitempty"`
	Ping *float64 `json:"ping_ms,omitempty"`
	Sent int      `json:"sent"`
	// Bits per second: the average and the busiest look of the hour.
	Received    *float64 `json:"received_bps,omitempty"`
	Transmitted *float64 `json:"transmitted_bps,omitempty"`
	Peak        *float64 `json:"peak_bps,omitempty"`
	// Queues is the number of receive queues of the network card.
	Queues int `json:"queues,omitempty"`
	CPUs   int `json:"cpus,omitempty"`
	// Trouble is empty while the line is fine. Affected lists the paths that
	// lose packets with it and PathLoss how much they lose on average.
	Trouble  string   `json:"trouble,omitempty"`
	Affected []string `json:"affected,omitempty"`
	PathLoss *float64 `json:"path_loss,omitempty"`
}

type lineWatch struct{ samples []LineSample }

func (w *lineWatch) add(s LineSample) {
	from := s.Time.Add(-lineWindow)
	kept := w.samples[:0]
	for _, old := range w.samples {
		// Another gateway is another line.
		if old.Time.After(from) && old.Gateway == s.Gateway {
			kept = append(kept, old)
		}
	}
	w.samples = append(kept, s)
}

// RecordLine adds one look at the server's own line.
func (m *Monitor) RecordLine(s LineSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.data.Settings.Enabled {
		m.line.add(s)
	}
}

func (w *lineWatch) view(now time.Time, owners []OwnerView) *LineView {
	from := now.Add(-lineWindow)
	v := LineView{}
	answered, sum := 0, 0.0
	lost, n := 0, 0
	received, transmitted, rates, peak := 0.0, 0.0, 0, 0.0
	for _, s := range w.samples {
		if s.Time.Before(from) {
			continue
		}
		n++
		v.Gateway, v.Queues, v.CPUs = s.Gateway, s.Queues, s.CPUs
		v.Sent += s.Sent
		lost += s.Lost
		if s.RTT != nil {
			sum += *s.RTT
			answered++
		}
		if s.Received != nil && s.Transmitted != nil {
			received += *s.Received
			transmitted += *s.Transmitted
			peak = math.Max(peak, math.Max(*s.Received, *s.Transmitted))
			rates++
		}
	}
	if n == 0 {
		return nil
	}
	if rates > 0 {
		a, b := math.Round(received/float64(rates)), math.Round(transmitted/float64(rates))
		peak = math.Round(peak)
		v.Received, v.Transmitted, v.Peak = &a, &b, &peak
	}
	// A gateway that never answers does not take pings; that is no loss.
	if answered > 0 {
		ping := round1(sum / float64(answered))
		v.Ping, v.Loss = &ping, ratio(lost, v.Sent)
	}
	v.judge(owners, from.Unix())
	return &v
}

// judge decides whether the loss of the paths comes from the line they share.
// The evidence is far addresses, each counted once however many connections go
// there. A tunnel's inside is not a path of its own: what crosses it is
// already in its outer path.
func (v *LineView) judge(owners []OwnerView, from int64) {
	type count struct{ sent, lost int }
	far := map[string]count{}
	losses := []float64{}
	for _, o := range owners {
		sent, lost := 0, 0
		for _, t := range o.Targets {
			if !countsLoss(t) || t.Status == StatusDown {
				continue
			}
			a, b := t.answered(from)
			sent, lost = sent+a, lost+b
			if ip, e := netip.ParseAddr(t.Address); e == nil && !ip.IsPrivate() {
				c := far[t.Address]
				far[t.Address] = count{c.sent + a, c.lost + b}
			}
		}
		if sent >= pathMinimum && Lossy(sent, lost) {
			v.Affected = append(v.Affected, o.Owner)
			losses = append(losses, 100*float64(lost)/float64(sent))
		}
	}
	measured, lossy, lost := 0, 0, 0
	networks := map[string]bool{}
	for address, c := range far {
		if c.sent < pathMinimum {
			continue
		}
		measured++
		if Lossy(c.sent, c.lost) {
			lossy++
			lost += c.lost
			networks[network(address)] = true
		}
	}
	gateway := v.Loss != nil && v.Sent >= lineMinimum && *v.Loss > lossyPercent
	switch {
	case lossy == 0 || lost < pathLosses:
	case gateway && 2*lossy >= measured:
		v.Trouble = LineGateway
	// Different far networks that all lose packets share only this server.
	case lossy == measured && len(networks) > 1:
		v.Trouble = LineNetwork
	}
	if v.Trouble == "" {
		v.Affected = nil
		return
	}
	// A relay's own check shows the resent packet only as an uneven ping.
	for _, o := range owners {
		if o.Quality != nil && o.Quality.Jitter != nil && *o.Quality.Jitter > unevenMillis && !slices.Contains(v.Affected, o.Owner) {
			v.Affected = append(v.Affected, o.Owner)
		}
	}
	v.PathLoss = average(losses)
	if v.PathLoss != nil {
		*v.PathLoss = round1(*v.PathLoss)
	}
}

// answered counts the packets of the checks that got an answer. Unanswered
// checks are an outage of that one destination, not loss along the way.
func (t TargetView) answered(from int64) (sent, lost int) {
	for _, p := range t.Recent {
		if p.T >= from && p.R >= 0 {
			a, b := p.packets()
			sent, lost = sent+a, lost+b
		}
	}
	return sent, lost
}

// countsLoss is true for checks this server makes itself: a relay's own check
// and a tunnel's link report a state and a round trip, but no lost packets.
func countsLoss(t TargetView) bool {
	return t.Via == "" && (t.Kind == KindTCP || t.Kind == KindICMP)
}

// network groups addresses that are likely in one place.
func network(address string) string {
	a, e := netip.ParseAddr(address)
	if e != nil {
		return address
	}
	a = a.Unmap()
	bits := 16
	if a.Is6() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// Lossy reports whether a share of lost packets is more than a good path has.
func Lossy(sent, lost int) bool {
	return lost > 1 && 100*float64(lost)/float64(max(1, sent)) > lossyPercent
}

// LineSampler looks at the line. The zero value is not usable.
type LineSampler struct {
	mu     sync.Mutex
	prober Prober
	read   func(string) ([]byte, error)
	list   func(string) ([]string, error)
}

func NewLineSampler() *LineSampler {
	return &LineSampler{
		prober: NetProber{Timeout: 3 * time.Second, Burst: linePings, Spacing: lineSpacing},
		read:   readSmall,
		list:   filepath.Glob,
	}
}

// Sample pings the IPv4 default gateway and measures the card meanwhile; it
// takes about a second. ok is false without a default route.
func (l *LineSampler) Sample(ctx context.Context, now time.Time) (s LineSample, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	route, e := l.read("/proc/net/route")
	if e != nil {
		return s, false
	}
	card, gateway, ok := defaultGateway(string(route))
	if !ok {
		return s, false
	}
	s = LineSample{Time: now, Gateway: gateway.String()}
	if queues, e := l.list("/sys/class/net/" + card + "/queues/rx-*"); e == nil {
		s.Queues = len(queues)
	}
	if stat, e := l.read("/proc/stat"); e == nil {
		s.CPUs = strings.Count(string(stat), "\ncpu")
	}
	counters := func() (rx, tx uint64, ok bool) {
		a, e1 := l.counter(card, "rx_bytes")
		b, e2 := l.counter(card, "tx_bytes")
		return a, b, e1 == nil && e2 == nil
	}
	rx, tx, first := counters()
	start := time.Now()
	r := l.prober.Probe(ctx, Target{Kind: KindICMP, Address: s.Gateway})
	seconds := time.Since(start).Seconds()
	rx2, tx2, second := counters()
	if first && second && rx2 >= rx && tx2 >= tx && seconds >= 0.5 {
		a, b := 8*float64(rx2-rx)/seconds, 8*float64(tx2-tx)/seconds
		s.Received, s.Transmitted = &a, &b
	}
	s.Sent, s.Lost = r.samples()
	if r.Sent == 0 && !r.OK {
		s.Sent, s.Lost = linePings, linePings
	}
	if r.OK {
		rtt := r.RTT
		s.RTT = &rtt
	}
	return s, true
}

func (l *LineSampler) counter(card, name string) (uint64, error) {
	data, e := l.read("/sys/class/net/" + card + "/statistics/" + name)
	if e != nil {
		return 0, e
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

// defaultGateway reads /proc/net/route: the up default route with the lowest
// metric that goes through a gateway.
func defaultGateway(text string) (card string, gateway netip.Addr, ok bool) {
	best := uint64(math.MaxUint64)
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || strings.ContainsRune(f[0], os.PathSeparator) {
			continue
		}
		flags, e1 := strconv.ParseUint(f[3], 16, 32)
		metric, e2 := strconv.ParseUint(f[6], 10, 32)
		raw, e3 := hex.DecodeString(f[2])
		// 0x1 is "up" and 0x2 "through a gateway".
		if e1 != nil || e2 != nil || e3 != nil || len(raw) != 4 || flags&3 != 3 || metric >= best {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], binary.BigEndian.Uint32(raw))
		card, gateway, best, ok = f[0], netip.AddrFrom4(b), metric, true
	}
	return
}
