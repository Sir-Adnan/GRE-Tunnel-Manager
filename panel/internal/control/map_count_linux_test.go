package control

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestMapCountBoundaries(t *testing.T) {
	for _, b := range [][]byte{nil, {1, 0, 0, 0}, {1, 0, 0, 0, 8, 0, 1, 0}, {1, 0, 0, 0, 0, 0, 1, 0}} {
		if _, ok := countBatch(b, "bad"); ok {
			t.Fatal(b)
		}
	}
	if _, e := countMemory(context.Background(), "unowned", 1); e == nil {
		t.Fatal("unowned map")
	}
}

// The isolated namespace harness can supply a synthetic named map.
func TestMapCountNamespace(t *testing.T) {
	name := os.Getenv("GTM_TEST_NFT_MAP")
	if name == "" {
		t.Skip("isolated map fixture required")
	}
	want, err := strconv.Atoi(os.Getenv("GTM_TEST_NFT_COUNT"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	got, err := countMemory(ctx, name, 262144)
	if err != nil || got != want {
		t.Fatal(got, want, err)
	}
	runtime.ReadMemStats(&after)
	t.Log(got, time.Since(start), after.TotalAlloc-before.TotalAlloc, "bytes allocated")
}
