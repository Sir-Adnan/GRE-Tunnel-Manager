package health

import (
	"cmp"
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Prober checks one target. Implementations must honor ctx and stay bounded.
type Prober interface {
	Probe(ctx context.Context, t Target) Result
}

// NetProber opens one TCP connection (closed at once, before any payload)
// or sends Burst ICMP echoes (one when unset). ICMP needs a raw socket, which
// the root broker has.
type NetProber struct {
	Timeout time.Duration
	Burst   int
	// Spacing separates the echoes of a burst; unset means burstSpacing.
	Spacing time.Duration
}

// BurstPings is how many pings a monitoring round sends to one address;
// burstSpacing keeps them apart so one short hiccup is not four losses.
const (
	BurstPings   = 4
	burstSpacing = 150 * time.Millisecond
)

func (p NetProber) timeout() time.Duration {
	if p.Timeout <= 0 {
		return 3 * time.Second
	}
	return p.Timeout
}

func (p NetProber) Probe(ctx context.Context, t Target) Result {
	address, e := netip.ParseAddr(t.Address)
	if e != nil || address.Zone() != "" {
		return Result{Error: "invalid address"}
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	switch t.Kind {
	case KindTLS, KindHTTP, KindHTTPS:
		return applicationProbe(ctx, address, t)
	case KindTCP:
		if t.Port < 1 || t.Port > 65535 {
			return Result{Error: "invalid port"}
		}
		return tcpProbe(ctx, netip.AddrPortFrom(address.Unmap(), uint16(t.Port)))
	case KindICMP:
		return icmpProbe(ctx, address.Unmap(), max(1, p.Burst), cmp.Or(p.Spacing, burstSpacing))
	}
	return Result{Error: "unsupported probe"}
}

func tcpProbe(ctx context.Context, address netip.AddrPort) Result {
	start := time.Now()
	conn, e := (&net.Dialer{}).DialContext(ctx, "tcp", address.String())
	if e != nil {
		return Result{Error: classify(e)}
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000
	resent, measured := handshake(conn)
	_ = conn.Close()
	return dialed(elapsed, resent, measured)
}

// dialed turns one handshake into a result. Every opening packet sent again is
// a lost packet, not a slow path, so the waiting between tries is left out.
func dialed(elapsed float64, resent int, measured float64) Result {
	r := Result{OK: true, RTT: elapsed, Sent: 1 + max(0, resent), Lost: max(0, resent)}
	if r.Lost == 0 {
		return r
	}
	if measured > 0 {
		r.RTT = min(elapsed, measured)
	} else {
		// No figure from the kernel: what is left of the last whole second.
		r.RTT = math.Mod(elapsed, 1000)
	}
	return r
}

// classify maps network errors to short stable reasons for the interface.
func classify(e error) string {
	switch {
	case errors.Is(e, context.DeadlineExceeded), errors.Is(e, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.Is(e, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(e, syscall.EHOSTUNREACH), errors.Is(e, syscall.ENETUNREACH):
		return "unreachable"
	case errors.Is(e, syscall.EPERM), errors.Is(e, syscall.EACCES):
		return "blocked"
	}
	var t interface{ Timeout() bool }
	if errors.As(e, &t) && t.Timeout() {
		return "timeout"
	}
	// Other platforms (development builds) report these only as text.
	text := e.Error()
	switch {
	case strings.Contains(text, "refused"):
		return "refused"
	case strings.Contains(text, "unreachable"):
		return "unreachable"
	}
	return "error"
}

// icmpProbe sends count echo requests, spacing apart, and waits for their
// replies. One answer is enough for the check to succeed; the burst gives
// real jitter and packet loss instead of a single sample.
func icmpProbe(ctx context.Context, address netip.Addr, count int, spacing time.Duration) Result {
	network, request, reply := "ip4:icmp", byte(8), byte(0)
	if address.Is6() {
		network, request, reply = "ip6:ipv6-icmp", 128, 129
	}
	conn, e := net.ListenPacket(network, "")
	if e != nil {
		return Result{Error: "icmp unavailable"}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	id, first := uint16(rand.Uint32()), uint16(rand.Uint32())
	message := func(i int) []byte {
		seq := first + uint16(i)
		b := []byte{request, 0, 0, 0, byte(id >> 8), byte(id), byte(seq >> 8), byte(seq), 'g', 't', 'm', '-', 'p', 'r', 'b', 0}
		if !address.Is6() {
			// The kernel fills the ICMPv6 checksum; IPv4 needs it here.
			sum := checksum(b)
			b[2], b[3] = byte(sum>>8), byte(sum)
		}
		return b
	}
	to := &net.IPAddr{IP: address.AsSlice()}
	sent := make([]time.Time, count)
	rtts := make([]float64, count)
	for i := range rtts {
		rtts[i] = -1
	}
	buffer := make([]byte, 1500)
	answered, failure := 0, ""
	// read collects replies until the given time or until all have arrived.
	read := func(until time.Time) {
		if until.After(deadline) {
			until = deadline
		}
		_ = conn.SetReadDeadline(until)
		for answered < count {
			n, from, e := conn.ReadFrom(buffer)
			now := time.Now()
			if e != nil {
				failure = classify(e)
				return
			}
			source, ok := from.(*net.IPAddr)
			if !ok || n < 8 {
				continue
			}
			got, ok := netip.AddrFromSlice(source.IP)
			if !ok || got.Unmap() != address || buffer[0] != reply || uint16(buffer[4])<<8|uint16(buffer[5]) != id {
				continue
			}
			i := int(uint16(buffer[6])<<8 | uint16(buffer[7]) - first)
			if i >= count || sent[i].IsZero() || rtts[i] >= 0 {
				continue
			}
			rtts[i] = float64(now.Sub(sent[i]).Microseconds()) / 1000
			answered++
		}
	}
	for i := range count {
		if ctx.Err() != nil {
			break
		}
		sent[i] = time.Now()
		if _, e = conn.WriteTo(message(i), to); e != nil {
			if i == 0 {
				return Result{Error: classify(e)}
			}
			break
		}
		if i < count-1 {
			read(time.Now().Add(spacing))
		}
	}
	read(deadline)
	if answered == 0 {
		return Result{Error: failure}
	}
	return burst(rtts)
}

// burst summarizes the round trips of one check; negative values were lost.
func burst(rtts []float64) Result {
	r := Result{OK: true, Sent: len(rtts)}
	sum, jitter, previous, pairs := 0.0, 0.0, -1.0, 0
	for _, v := range rtts {
		if v < 0 {
			r.Lost++
			continue
		}
		sum += v
		if previous >= 0 {
			jitter += math.Abs(v - previous)
			pairs++
		}
		previous = v
	}
	r.OK = r.Lost < r.Sent
	if r.OK {
		r.RTT = sum / float64(r.Sent-r.Lost)
	}
	if pairs > 0 {
		j := jitter / float64(pairs)
		r.Jitter = &j
	}
	return r
}

func checksum(b []byte) uint16 {
	sum := uint32(0)
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// Run probes targets with bounded parallelism and returns results by key.
// Service and link targets are skipped; the caller reads them from systemd
// and the kernel.
func Run(ctx context.Context, p Prober, targets []Target, parallel int) map[string]Result {
	results := make(map[string]Result, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	gate := make(chan struct{}, max(1, parallel))
	for _, t := range targets {
		if t.Kind == KindService || t.Kind == KindLink || t.Kind == KindPassive {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case gate <- struct{}{}:
			case <-ctx.Done():
				mu.Lock()
				results[t.Key] = Result{Error: "timeout"}
				mu.Unlock()
				return
			}
			r := p.Probe(ctx, t)
			<-gate
			if len(r.Error) > 40 {
				r.Error = strings.TrimSpace(r.Error[:40])
			}
			mu.Lock()
			results[t.Key] = r
			mu.Unlock()
		}()
	}
	wg.Wait()
	return results
}
