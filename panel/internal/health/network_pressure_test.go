package health

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestQueueAndCorePressure(t *testing.T) {
	stat := "cpu 1 0 0 0 0 0 0 0\ncpu0 1 0 0 0 0 0 0 0\ncpu5 0 0 0 0 0 0 1 0\n"
	q := "0 a c\n0 0 0\n"
	h := HostSampler{read: func(p string) ([]byte, error) {
		switch p {
		case "/proc/stat":
			return []byte(stat), nil
		case "/proc/net/softnet_stat":
			return []byte(q), nil
		}
		return nil, errors.New("missing")
	}}
	sample := func() *HostSnapshot { return h.Sample(time.Now()) }
	if n := sample().Network; n.Peak != nil || n.Dropped != nil {
		t.Fatal(n)
	}
	stat = "cpu 2 0 0 9 0 0 1 0\ncpu0 1 0 0 9 0 0 1 0\ncpu5 0 0 0 3 0 0 8 0"
	q = "0 b f\n0 3 2\n"
	snap := sample()
	n := snap.Network
	if *n.Core != 5 || *n.Peak != 70 || *n.Dropped != 4 || *n.Squeezed != 5 || !slices.Contains(snap.Hints, "coreSoftIRQ") || !slices.Contains(snap.Hints, "backlogDrops") {
		t.Fatal(n, snap.Hints)
	}
	for _, bad := range []string{"0 a 0\n0 5 6", "0 f f", "0 bad z", ""} {
		q = bad
		if sample().Network.Dropped != nil {
			t.Fatal(bad)
		}
	}
	stat = ""
	sample()
	stat = "cpu 3 0 0 0 0 0 0 0\ncpu5 0 0 0 5 0 0 10 0"
	if sample().Network.Peak != nil {
		t.Fatal("gap")
	}
}
