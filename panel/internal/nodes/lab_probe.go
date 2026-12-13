package nodes

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The Tunnel Lab measures one candidate path end to end. The Agent runs a
// short-lived responder behind the candidate (the reverse tunnel's local
// service, the GRE inner address or, for the direct baseline, its public
// address); the Controller connects through the path and measures. Every
// connection starts with a one-time token, the responder accepts a bounded
// number of connections and stops after labResponderLimit.
// labSeconds is each direction's transfer time; tests shorten it.
var labSeconds = 5

const (
	labEchoRounds     = 20
	labUDPPackets     = 40
	labSample         = 250 * time.Millisecond
	labResponderLimit = 90 * time.Second
	labConnections    = 24
	labReplyLimit     = 4 * time.Second
)

// LabOffer asks an Agent to run the responder for one trial.
type LabOffer struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Token   string `json:"token"`
	UDP     bool   `json:"udp"`
	// Service is the trial's systemd unit on this server, read for CPU use.
	Service string `json:"service,omitempty"`
}

// LabResponderState reports the Agent side of a trial.
type LabResponderState struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

var labService = regexp.MustCompile(`^(gtm-(frp|rathole|backhaul|gost)-(entrance|destination)-[A-Za-z0-9_-]{1,48}|gre-tun-[0-9]{1,3})$`)

func (o LabOffer) validate() error {
	a, e := netip.ParseAddr(o.Address)
	ok := e == nil && a.Is4() && (a.IsLoopback() || a.IsPrivate() || a.IsUnspecified())
	if !ok || o.Port < 20000 || o.Port > 60999 || !idPattern.MatchString(o.ID) || !hashPattern.MatchString(o.Token) || (o.Service != "" && !labService.MatchString(o.Service)) {
		return errors.New("invalid lab offer")
	}
	return nil
}

func (s *LabResponderState) validate() error {
	if s != nil && (!idPattern.MatchString(s.ID) || len(s.Error) > 120 || !one(s.State, "starting", "listening", "done", "failed")) {
		return errors.New("invalid lab state")
	}
	return nil
}

// cgroupCPU returns a unit's cumulative CPU time in microseconds from the
// cgroup v2 hierarchy, or -1 when it cannot be read.
var cgroupRoot = "/sys/fs/cgroup/system.slice"

func cgroupCPU(service string) int64 {
	if !labService.MatchString(service) {
		return -1
	}
	raw, e := os.ReadFile(cgroupRoot + "/" + service + ".service/cpu.stat")
	if e != nil || len(raw) > 4096 {
		return -1
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
			n, e := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if e == nil && n >= 0 {
				return n
			}
		}
	}
	return -1
}

// labResponder is the Agent's responder for one trial at a time; a new
// request stops the previous one.
type labResponder struct {
	mu     sync.Mutex
	state  *LabResponderState
	cancel context.CancelFunc
}

func (r *labResponder) set(s LabResponderState) {
	r.mu.Lock()
	r.state = &s
	r.mu.Unlock()
}

// update changes the state only while it still belongs to trial id.
func (r *labResponder) update(id string, s LabResponderState) {
	r.mu.Lock()
	if r.state != nil && r.state.ID == id {
		r.state = &s
	}
	r.mu.Unlock()
}

// start stops a previous responder and runs a new one in the background.
func (r *labResponder) start(ctx context.Context, o LabOffer) {
	ctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	r.cancel = cancel
	r.state = &LabResponderState{ID: o.ID, State: "starting"}
	r.mu.Unlock()
	go func() {
		defer cancel()
		r.run(ctx, o)
	}()
}

func (r *labResponder) get() *LabResponderState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		return nil
	}
	s := *r.state
	return &s
}

// busy reports whether a responder is starting or listening.
func (r *labResponder) busy() bool {
	s := r.get()
	return s != nil && one(s.State, "starting", "listening")
}

func (r *labResponder) run(ctx context.Context, o LabOffer) {
	ctx, cancel := context.WithTimeout(ctx, labResponderLimit)
	defer cancel()
	address := net.JoinHostPort(o.Address, strconv.Itoa(o.Port))
	ln, e := net.Listen("tcp4", address)
	if e != nil {
		r.update(o.ID, LabResponderState{ID: o.ID, State: "failed", Error: "cannot listen on the test address"})
		return
	}
	defer ln.Close()
	if o.UDP {
		pc, e := net.ListenPacket("udp4", address)
		if e != nil {
			r.update(o.ID, LabResponderState{ID: o.ID, State: "failed", Error: "cannot listen for UDP on the test address"})
			return
		}
		defer pc.Close()
		go labEchoUDP(ctx, pc, o.Token)
	}
	// Q from the Controller ends the trial early.
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	r.update(o.ID, LabResponderState{ID: o.ID, State: "listening"})
	var wg sync.WaitGroup
	for i := 0; i < labConnections; i++ {
		conn, e := ln.Accept()
		if e != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			if labServe(ctx, conn, o) {
				quit()
			}
		}()
	}
	wg.Wait()
	r.update(o.ID, LabResponderState{ID: o.ID, State: "done"})
}

// labServe answers one connection: P echoes lines, U counts an upload and
// replies with its per-interval samples, D sends for labSeconds, C reports
// the unit's CPU time and Q ends the trial (it returns true).
func labServe(ctx context.Context, conn net.Conn, o LabOffer) bool {
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	reader := bufio.NewReaderSize(conn, 64*1024)
	line, e := reader.ReadString('\n')
	if e != nil || len(line) > 80 || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(line)), []byte(o.Token)) != 1 {
		return false
	}
	command, e := reader.ReadString('\n')
	if e != nil || len(command) > 16 {
		return false
	}
	switch strings.TrimSpace(command) {
	case "P":
		for i := 0; i < labEchoRounds+2; i++ {
			l, e := reader.ReadString('\n')
			if e != nil || len(l) > 64 {
				return false
			}
			if _, e = io.WriteString(conn, l); e != nil {
				return false
			}
		}
	case "U":
		limit := time.Duration(labSeconds+3) * time.Second
		_ = conn.SetReadDeadline(time.Now().Add(limit))
		samples, total, elapsed := labCount(&labFrames{r: reader}, limit)
		_, _ = fmt.Fprintf(conn, "U %d %d %s\n", total, elapsed.Microseconds(), joinInts(samples))
		// Closing with unread data would reset the connection under the reply.
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, reader)
	case "D":
		labSend(conn, time.Duration(labSeconds)*time.Second)
	case "C":
		_, _ = fmt.Fprintf(conn, "C %d\n", cgroupCPU(o.Service))
	case "Q":
		return true
	}
	return false
}

func labEchoUDP(ctx context.Context, pc net.PacketConn, token string) {
	buffer := make([]byte, 256)
	prefix := []byte(token + " ")
	for i := 0; i < labUDPPackets*2 && ctx.Err() == nil; i++ {
		deadline, _ := ctx.Deadline()
		_ = pc.SetReadDeadline(deadline)
		n, from, e := pc.ReadFrom(buffer)
		if e != nil {
			return
		}
		if n > len(prefix) && n <= 160 && subtle.ConstantTimeCompare(buffer[:len(prefix)], prefix) == 1 {
			_, _ = pc.WriteTo(buffer[:n], from)
		}
	}
}

// labFrame is the unit of an upload. Most reverse engines close a connection
// in both directions when one side ends, so an upload cannot end with a
// half-close: the first byte of every frame says whether another follows.
const labFrame = 32 * 1024

// labSendFrames uploads for d and ends with a last frame.
func labSendFrames(w io.Writer, d time.Duration) error {
	buffer := make([]byte, labFrame)
	buffer[0] = 1
	until := time.Now().Add(d)
	for time.Now().Before(until) {
		if _, e := w.Write(buffer); e != nil {
			return e
		}
	}
	buffer[0] = 0
	_, e := w.Write(buffer)
	return e
}

// labFrames reads the payload of an upload and returns io.EOF after its last
// frame, while the connection stays open for the answer.
type labFrames struct {
	r    *bufio.Reader
	left int
	last bool
}

func (f *labFrames) Read(p []byte) (int, error) {
	if f.left == 0 {
		if f.last {
			return 0, io.EOF
		}
		flag, e := f.r.ReadByte()
		if e != nil {
			return 0, e
		}
		f.last, f.left = flag == 0, labFrame-1
	}
	if len(p) > f.left {
		p = p[:f.left]
	}
	n, e := f.r.Read(p)
	f.left -= n
	return n, e
}

// labCount reads until EOF or the limit and returns bytes per labSample.
func labCount(r io.Reader, limit time.Duration) ([]int64, int64, time.Duration) {
	buffer := make([]byte, 64*1024)
	samples := []int64{}
	var total, current int64
	start := time.Now()
	slot := start.Add(labSample)
	for time.Since(start) < limit {
		n, e := r.Read(buffer)
		for time.Now().After(slot) && len(samples) < 64 {
			samples = append(samples, current)
			current = 0
			slot = slot.Add(labSample)
		}
		current += int64(n)
		total += int64(n)
		if e != nil {
			break
		}
	}
	if current > 0 && len(samples) < 64 {
		samples = append(samples, current)
	}
	return samples, total, time.Since(start)
}

func labSend(w io.Writer, d time.Duration) {
	buffer := make([]byte, 32*1024)
	until := time.Now().Add(d)
	for time.Now().Before(until) {
		if _, e := w.Write(buffer); e != nil {
			return
		}
	}
}

func joinInts(v []int64) string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.FormatInt(n, 10)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

// LabMetrics is what one trial measured. Rates are Mbit/s, times are
// milliseconds; nil means "not measured" (for example UDP on a TCP-only path).
type LabMetrics struct {
	SetupMS        *float64  `json:"setup_ms,omitempty"`
	RTTMS          *float64  `json:"rtt_ms,omitempty"`
	RTTMinMS       *float64  `json:"rtt_min_ms,omitempty"`
	RTTMaxMS       *float64  `json:"rtt_max_ms,omitempty"`
	JitterMS       *float64  `json:"jitter_ms,omitempty"`
	UploadMbps     *float64  `json:"upload_mbps,omitempty"`
	DownloadMbps   *float64  `json:"download_mbps,omitempty"`
	UploadSeries   []float64 `json:"upload_series,omitempty"`
	DownloadSeries []float64 `json:"download_series,omitempty"`
	UploadStalled  bool      `json:"upload_stalled,omitempty"`
	DownloadStall  bool      `json:"download_stalled,omitempty"`
	Stability      *float64  `json:"stability,omitempty"`
	LossPercent    *float64  `json:"loss_percent,omitempty"`
	UDPRTTMS       *float64  `json:"udp_rtt_ms,omitempty"`
	CPUEntrance    *float64  `json:"cpu_entrance,omitempty"`
	CPUDestination *float64  `json:"cpu_destination,omitempty"`
}

func round(v float64, places int) *float64 {
	p := math.Pow(10, float64(places))
	r := math.Round(v*p) / p
	return &r
}

// labTarget is where the Controller connects for one trial.
type labTarget struct {
	Address string
	Port    int
	Token   string
	UDP     bool
	// Wait is how long the path may take to carry its first reply.
	Wait time.Duration
	// LocalService is the trial's unit on the Controller, read for CPU use.
	LocalService string
}

type labConn struct {
	net.Conn
	reader *bufio.Reader
}

func labDial(ctx context.Context, t labTarget, command string) (*labConn, error) {
	address := net.JoinHostPort(t.Address, strconv.Itoa(t.Port))
	conn, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", address)
	if e != nil {
		return nil, errors.New("unreachable")
	}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(labSeconds+15) * time.Second))
	if _, e = io.WriteString(conn, t.Token+"\n"+command+"\n"); e != nil {
		conn.Close()
		return nil, errors.New("unreachable")
	}
	return &labConn{conn, bufio.NewReaderSize(conn, 64*1024)}, nil
}

// measureLab runs echo, CPU, upload, download and UDP phases in turn. It
// returns what it measured so far with an error naming the phase that failed.
func measureLab(ctx context.Context, t labTarget) (LabMetrics, error) {
	m := LabMetrics{}
	if e := labEcho(ctx, t, &m); e != nil {
		return m, e
	}
	start := time.Now()
	localBefore, remoteBefore := cgroupCPU(t.LocalService), labRemoteCPU(ctx, t)
	if e := labUpload(ctx, t, &m); e != nil {
		return m, e
	}
	if e := labDownload(ctx, t, &m); e != nil {
		return m, e
	}
	wall := time.Since(start).Microseconds()
	if after := cgroupCPU(t.LocalService); localBefore >= 0 && after >= localBefore && wall > 0 {
		m.CPUEntrance = round(float64(after-localBefore)*100/float64(wall), 1)
	}
	if after := labRemoteCPU(ctx, t); remoteBefore >= 0 && after >= remoteBefore && wall > 0 {
		m.CPUDestination = round(float64(after-remoteBefore)*100/float64(wall), 1)
	}
	m.Stability = stability(m.UploadSeries, m.DownloadSeries)
	if t.UDP {
		labUDP(ctx, t, &m)
	}
	if c, e := labDial(ctx, t, "Q"); e == nil {
		c.Close()
	}
	return m, nil
}

// labFirstReply opens the echo connection and returns it with the time its
// first line took. A tunnel that was just made may refuse or swallow the
// first connections until its far end has dialed back, so failed attempts
// repeat until t.Wait has passed.
func labFirstReply(ctx context.Context, t labTarget) (*labConn, float64, error) {
	until := time.Now().Add(t.Wait)
	for {
		c, ms, e := labTryReply(ctx, t)
		if e == nil || !time.Now().Before(until) {
			return c, ms, e
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func labTryReply(ctx context.Context, t labTarget) (*labConn, float64, error) {
	c, e := labDial(ctx, t, "P")
	if e != nil {
		return nil, 0, e
	}
	payload := labLine(0)
	sent := time.Now()
	_ = c.SetReadDeadline(sent.Add(labReplyLimit))
	if _, e = io.WriteString(c, payload); e == nil {
		var l string
		if l, e = c.reader.ReadString('\n'); e == nil && l == payload {
			ms := float64(time.Since(sent).Microseconds()) / 1000
			_ = c.SetReadDeadline(sent.Add(time.Duration(labSeconds+15) * time.Second))
			return c, ms, nil
		}
	}
	c.Close()
	return nil, 0, errors.New("no_response")
}

func labLine(i int) string { return fmt.Sprintf("%02d %s\n", i, strings.Repeat("x", 24)) }

func labEcho(ctx context.Context, t labTarget, m *LabMetrics) error {
	c, first, e := labFirstReply(ctx, t)
	if e != nil {
		return e
	}
	defer c.Close()
	m.SetupMS = round(first, 1)
	rtts := []float64{}
	for i := 1; i <= labEchoRounds; i++ {
		payload := labLine(i)
		sent := time.Now()
		if _, e = io.WriteString(c, payload); e != nil {
			return errors.New("no_response")
		}
		l, e := c.reader.ReadString('\n')
		if e != nil || l != payload {
			return errors.New("no_response")
		}
		rtts = append(rtts, float64(time.Since(sent).Microseconds())/1000)
		time.Sleep(100 * time.Millisecond)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	sum, low, high, jitter := 0.0, math.Inf(1), 0.0, 0.0
	for i, v := range rtts {
		sum += v
		low, high = math.Min(low, v), math.Max(high, v)
		if i > 0 {
			jitter += math.Abs(v - rtts[i-1])
		}
	}
	m.RTTMS, m.RTTMinMS, m.RTTMaxMS = round(sum/float64(len(rtts)), 1), round(low, 1), round(high, 1)
	m.JitterMS = round(jitter/float64(len(rtts)-1), 1)
	return nil
}

func labRemoteCPU(ctx context.Context, t labTarget) int64 {
	c, e := labDial(ctx, t, "C")
	if e != nil {
		return -1
	}
	defer c.Close()
	var n int64
	l, e := c.reader.ReadString('\n')
	if e != nil || len(l) > 40 {
		return -1
	}
	if _, e = fmt.Sscanf(strings.TrimSpace(l), "C %d", &n); e != nil {
		return -1
	}
	return n
}

func series(samples []int64) []float64 {
	out := make([]float64, 0, len(samples))
	for _, b := range samples {
		out = append(out, *round(float64(b)*8/labSample.Seconds()/1e6, 2))
	}
	return out
}

// stalled reports a path that stopped carrying data: less than 256 KB in
// total (direct relays from Iran often stop after 40–100 KB) or a second or
// more with nothing after data started.
func stalled(samples []int64, total int64) bool {
	if total < 256*1024 {
		return true
	}
	started, gap := false, 0
	for _, b := range samples {
		if b > 0 {
			started, gap = true, 0
		} else if started {
			gap++
			if gap >= 4 {
				return true
			}
		}
	}
	return false
}

func labUpload(ctx context.Context, t labTarget, m *LabMetrics) error {
	c, e := labDial(ctx, t, "U")
	if e != nil {
		return e
	}
	defer c.Close()
	// A path that stops carrying data blocks the sender; the exit still
	// answers with what arrived once its own limit has passed.
	_ = c.SetWriteDeadline(time.Now().Add(time.Duration(labSeconds+3) * time.Second))
	_ = labSendFrames(c, time.Duration(labSeconds)*time.Second)
	_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
	l, e := c.reader.ReadString('\n')
	fields := strings.Fields(l)
	if e != nil || len(l) > 1024 || len(fields) != 4 || fields[0] != "U" {
		m.UploadStalled = true
		return errors.New("upload_failed")
	}
	total, e1 := strconv.ParseInt(fields[1], 10, 64)
	micros, e2 := strconv.ParseInt(fields[2], 10, 64)
	if e1 != nil || e2 != nil || total < 0 || micros < 0 {
		return errors.New("upload_failed")
	}
	samples := []int64{}
	if fields[3] != "-" {
		for _, f := range strings.Split(fields[3], ",") {
			n, e := strconv.ParseInt(f, 10, 64)
			if e != nil || n < 0 || len(samples) >= 64 {
				return errors.New("upload_failed")
			}
			samples = append(samples, n)
		}
	}
	m.UploadMbps = round(mbps(total, time.Duration(micros)*time.Microsecond), 2)
	m.UploadSeries = series(samples)
	m.UploadStalled = stalled(samples, total)
	return nil
}

func labDownload(ctx context.Context, t labTarget, m *LabMetrics) error {
	c, e := labDial(ctx, t, "D")
	if e != nil {
		return e
	}
	defer c.Close()
	limit := time.Duration(labSeconds+3) * time.Second
	_ = c.SetReadDeadline(time.Now().Add(limit))
	samples, total, elapsed := labCount(c.reader, limit)
	m.DownloadMbps = round(mbps(total, elapsed), 2)
	m.DownloadSeries = series(samples)
	m.DownloadStall = stalled(samples, total)
	return nil
}

// stability is 1 minus the coefficient of variation of the per-interval
// rates of both directions (first interval skipped as warm-up), within 0–1.
func stability(a, b []float64) *float64 {
	values := []float64{}
	for _, s := range [][]float64{a, b} {
		if len(s) > 1 {
			values = append(values, s[1:]...)
		}
	}
	if len(values) < 4 {
		return nil
	}
	mean := 0.0
	for _, v := range values {
		mean += v
	}
	mean /= float64(len(values))
	if mean <= 0 {
		zero := 0.0
		return &zero
	}
	variance := 0.0
	for _, v := range values {
		variance += (v - mean) * (v - mean)
	}
	cv := math.Sqrt(variance/float64(len(values))) / mean
	return round(math.Max(0, math.Min(1, 1-cv)), 2)
}

func labUDP(ctx context.Context, t labTarget, m *LabMetrics) {
	conn, e := (&net.Dialer{}).DialContext(ctx, "udp4", net.JoinHostPort(t.Address, strconv.Itoa(t.Port)))
	if e != nil {
		return
	}
	defer conn.Close()
	sent := map[int]time.Time{}
	var mu sync.Mutex
	rtts := []float64{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 256)
		_ = conn.SetReadDeadline(time.Now().Add(labUDPPackets*25*time.Millisecond + 1500*time.Millisecond))
		for {
			n, e := conn.Read(buffer)
			if e != nil {
				return
			}
			f := strings.Fields(string(buffer[:n]))
			if len(f) != 2 || f[0] != t.Token {
				continue
			}
			seq, e := strconv.Atoi(f[1])
			mu.Lock()
			if at, ok := sent[seq]; ok && e == nil {
				rtts = append(rtts, float64(time.Since(at).Microseconds())/1000)
				delete(sent, seq)
			}
			mu.Unlock()
		}
	}()
	for i := 0; i < labUDPPackets; i++ {
		mu.Lock()
		sent[i] = time.Now()
		mu.Unlock()
		_, _ = fmt.Fprintf(conn, "%s %d", t.Token, i)
		time.Sleep(25 * time.Millisecond)
	}
	<-done
	m.LossPercent = round(float64(labUDPPackets-len(rtts))*100/labUDPPackets, 1)
	if len(rtts) > 0 {
		sum := 0.0
		for _, v := range rtts {
			sum += v
		}
		m.UDPRTTMS = round(sum/float64(len(rtts)), 1)
	}
}
