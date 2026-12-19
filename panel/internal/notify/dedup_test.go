package notify

import (
	"testing"
	"time"
)

func TestExternalSignalDedupPreservesHistory(t *testing.T) {
	c := New()
	c.data.Settings = Settings{Language: "en", Kinds: []string{KindUnstable, KindDown}, Webhook: Webhook{Enabled: true, URL: "https://example.com"}}
	now := time.Now()
	emit := func(kind, detail string, d time.Duration) string {
		return c.Emit(Event{Time: now.Add(d), Kind: kind, Owner: "F000001", Detail: detail}).Delivery
	}
	if emit(KindUnstable, "a", 0) != DeliveryPending || emit(KindUnstable, "a", time.Minute) != "" || emit(KindUnstable, "b", time.Minute) != DeliveryPending || emit(KindUnstable, "a", 10*time.Minute) != DeliveryPending {
		t.Fatal(c.View())
	}
	if emit(KindDown, "a", 11*time.Minute) == "" || emit(KindDown, "a", 12*time.Minute) == "" {
		t.Fatal("outages must not be silenced")
	}
	c.SetQuiet([]string{"F000001"})
	if emit(KindUnstable, "c", 20*time.Minute) != "" || len(c.View().Events) != 7 {
		t.Fatal(c.View())
	}
}
