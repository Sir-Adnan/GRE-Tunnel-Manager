package nodes

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// A trial is always measured on the entrance, where its users connect. The
// entrance is either this panel's own server, which measures in the
// Controller, or a joined server: the Controller then sends its Agent a
// measuring order on /v1/work, next to the responder order the exit gets.

const (
	// labLinkWait is how long a new tunnel may take to carry its first reply:
	// the far end dials back every few seconds until the link stands.
	labLinkWait = 20 * time.Second
	// labMeasureLimit bounds one measurement, the wait above included.
	labMeasureLimit = 75 * time.Second
	// labDeliver is the extra time an Agent has to pick up an order and to
	// bring the result back.
	labDeliver = 40 * time.Second
)

// LabMeasure asks the entrance's Agent to measure through one trial path.
type LabMeasure struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Token   string `json:"token"`
	UDP     bool   `json:"udp"`
	// Service is the trial's systemd unit on the entrance, read for CPU use.
	Service string `json:"service,omitempty"`
	// Wait is how many seconds the path may take to answer at first.
	Wait int `json:"wait"`
}

// LabMeasurement is the entrance Agent's answer to a LabMeasure.
type LabMeasurement struct {
	ID      string     `json:"id"`
	Code    string     `json:"code,omitempty"`
	Metrics LabMetrics `json:"metrics"`
}

func (o LabMeasure) validate() error {
	a, e := netip.ParseAddr(o.Address)
	if e != nil || a.Zone() != "" || a.IsMulticast() || a.IsUnspecified() || o.Port < 20000 || o.Port > 60999 || o.Wait < 0 || o.Wait > 30 || !idPattern.MatchString(o.ID) || !hashPattern.MatchString(o.Token) || (o.Service != "" && !labService.MatchString(o.Service)) {
		return errors.New("invalid lab measurement")
	}
	return nil
}

func (o LabMeasure) target() labTarget {
	return labTarget{Address: o.Address, Port: o.Port, Token: o.Token, UDP: o.UDP, LocalService: o.Service, Wait: time.Duration(o.Wait) * time.Second}
}

// order is the same measurement for an Agent.
func (t labTarget) order() LabMeasure {
	return LabMeasure{ID: randomID(), Address: t.Address, Port: t.Port, Token: t.Token, UDP: t.UDP, Service: t.LocalService, Wait: int(t.Wait / time.Second)}
}

// labMeasureCodes are the failures a measurement can report.
var labMeasureCodes = []string{"unreachable", "no_response", "upload_failed", "cancelled"}

func (m *LabMeasurement) validate() error {
	if m == nil {
		return nil
	}
	ok := idPattern.MatchString(m.ID) && (m.Code == "" || one(m.Code, labMeasureCodes...)) && len(m.Metrics.UploadSeries) <= 64 && len(m.Metrics.DownloadSeries) <= 64
	within := func(v float64) { ok = ok && v >= 0 && v <= 1e6 }
	for _, v := range []*float64{m.Metrics.SetupMS, m.Metrics.RTTMS, m.Metrics.RTTMinMS, m.Metrics.RTTMaxMS, m.Metrics.JitterMS, m.Metrics.UploadMbps, m.Metrics.DownloadMbps, m.Metrics.Stability, m.Metrics.LossPercent, m.Metrics.UDPRTTMS, m.Metrics.CPUEntrance, m.Metrics.CPUDestination} {
		if v != nil {
			within(*v)
		}
	}
	for _, v := range append(append([]float64{}, m.Metrics.UploadSeries...), m.Metrics.DownloadSeries...) {
		within(v)
	}
	if !ok {
		return errors.New("invalid lab measurement")
	}
	return nil
}

// labMeter is the Agent's measuring side: one order at a time, its result
// kept until the Controller has taken it.
type labMeter struct {
	mu     sync.Mutex
	id     string
	result *LabMeasurement
	cancel context.CancelFunc
}

func (m *labMeter) start(ctx context.Context, o LabMeasure) {
	ctx, cancel := context.WithTimeout(ctx, labMeasureLimit)
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	m.id, m.result, m.cancel = o.ID, nil, cancel
	m.mu.Unlock()
	go func() {
		defer cancel()
		out := LabMeasurement{ID: o.ID}
		if e := o.validate(); e != nil {
			out.Code = "unreachable"
		} else {
			metrics, e := measureLab(ctx, o.target())
			out.Metrics = metrics
			if e != nil {
				out.Code = e.Error()
				if !one(out.Code, labMeasureCodes...) {
					out.Code = "cancelled"
				}
			}
		}
		m.mu.Lock()
		if m.id == o.ID {
			m.result = &out
		}
		m.mu.Unlock()
	}()
}

// get returns a finished result that still has to be delivered.
func (m *labMeter) get() *LabMeasurement {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.result
}

// sent drops a result the Controller has acknowledged.
func (m *labMeter) sent(r *LabMeasurement) {
	m.mu.Lock()
	if r != nil && m.result == r {
		m.result = nil
	}
	m.mu.Unlock()
}

// labAgent is an Agent's part in the lab: the responder of an exit and the
// meter of an entrance.
type labAgent struct {
	responder labResponder
	meter     labMeter
}

// labOffer is a responder request waiting for its Agent.
type labOffer struct {
	offer     LabOffer
	delivered bool
	state     *LabResponderState
}

// labOrder is a measurement waiting for the entrance's Agent.
type labOrder struct {
	order     LabMeasure
	delivered bool
	result    *LabMeasurement
}

// labMeasure runs the exit's responder and measures through the path on the
// entrance. A demo Hub simulates the numbers instead.
func (h *Hub) labMeasure(ctx context.Context, r LabResult, entrance, exit string, offer LabOffer, target labTarget) (LabMetrics, error) {
	if h.labSimulate != nil {
		return h.labSimulate(r)
	}
	stop, e := h.labRespond(ctx, exit, offer)
	defer stop()
	if e != nil {
		return LabMetrics{}, e
	}
	if entrance == "local" {
		measure, cancel := context.WithTimeout(ctx, labMeasureLimit)
		defer cancel()
		return measureLab(measure, target)
	}
	return h.labMeasureRemote(ctx, entrance, target.order())
}

// labRespond starts the responder on the exit (this server or an Agent) and
// waits until it listens. stop ends what it started.
func (h *Hub) labRespond(ctx context.Context, exit string, offer LabOffer) (stop func(), e error) {
	wait, cancel := context.WithTimeout(ctx, labResponderStart)
	defer cancel()
	var state func() *LabResponderState
	if exit == "local" {
		local, quit := context.WithCancel(context.Background())
		responder := &labResponder{}
		responder.start(local, offer)
		state, stop = responder.get, quit
	} else {
		h.mu.Lock()
		h.labOffers[exit] = &labOffer{offer: offer}
		h.mu.Unlock()
		state = func() *LabResponderState {
			h.mu.Lock()
			defer h.mu.Unlock()
			if o := h.labOffers[exit]; o != nil {
				return o.state
			}
			return nil
		}
		stop = func() {
			h.mu.Lock()
			delete(h.labOffers, exit)
			h.mu.Unlock()
		}
	}
	for {
		if s := state(); s != nil {
			switch s.State {
			case "listening":
				return stop, nil
			case "failed", "done":
				return stop, fmt.Errorf("responder_failed")
			}
		}
		select {
		case <-wait.Done():
			return stop, fmt.Errorf("responder_timeout")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// labMeasureRemote hands the measurement to the entrance's Agent.
func (h *Hub) labMeasureRemote(ctx context.Context, entrance string, order LabMeasure) (LabMetrics, error) {
	h.mu.Lock()
	h.labOrders[entrance] = &labOrder{order: order}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.labOrders, entrance)
		h.mu.Unlock()
	}()
	wait, cancel := context.WithTimeout(ctx, labMeasureLimit+labDeliver)
	defer cancel()
	for {
		h.mu.Lock()
		o := h.labOrders[entrance]
		var result *LabMeasurement
		if o != nil {
			result = o.result
		}
		h.mu.Unlock()
		if result != nil {
			if result.Code != "" {
				return result.Metrics, errors.New(result.Code)
			}
			return result.Metrics, nil
		}
		select {
		case <-wait.Done():
			return LabMetrics{}, errors.New("entrance_timeout")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// labAckLocked attaches pending lab orders to a work reply and records what
// the Agent reports about earlier ones. The caller holds h.mu.
func (h *Hub) labAckLocked(node string, in workRequest, out *workReply) {
	if o := h.labOffers[node]; o != nil {
		if in.Lab != nil && in.Lab.ID == o.offer.ID {
			s := *in.Lab
			o.state = &s
		}
		if !o.delivered {
			offer := o.offer
			out.Lab = &offer
			o.delivered = true
		}
		out.NextSeconds = 1
	}
	if o := h.labOrders[node]; o != nil {
		if in.Measured != nil && in.Measured.ID == o.order.ID {
			r := *in.Measured
			o.result = &r
		}
		if !o.delivered {
			order := o.order
			out.Measure = &order
			o.delivered = true
		}
		out.NextSeconds = 1
	}
}
