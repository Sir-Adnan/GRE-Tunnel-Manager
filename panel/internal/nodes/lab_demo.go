package nodes

import (
	"fmt"
	"strings"
	"time"
)

// labSimulated gives the demo plausible, repeatable numbers per method.
func labSimulated(r LabResult) (LabMetrics, error) {
	time.Sleep(1500 * time.Millisecond)
	seed := digest([]byte(r.Node + r.Candidate))
	n := func(i int) float64 { return float64(seed[i]%16) / 15 }
	if r.Kind == "direct" {
		up := 0.4 + n(0)
		m := LabMetrics{SetupMS: round(70+20*n(1), 1), RTTMS: round(68+10*n(2), 1), JitterMS: round(2+3*n(3), 1), UploadMbps: round(up, 2), DownloadMbps: round(180+60*n(4), 2), UploadStalled: true}
		m.UploadSeries = []float64{up * 4, up, 0, 0, 0, 0, 0, 0}
		return m, nil
	}
	if strings.HasSuffix(r.Candidate, ":quic") {
		return LabMetrics{}, fmt.Errorf("unreachable")
	}
	base := map[string]float64{"gre": 300, "backhaul": 230, "gost": 220, "rathole": 150, "frp": 140}[r.Kind]
	up, down := base*(0.7+0.4*n(5)), base*(0.8+0.4*n(6))
	m := LabMetrics{SetupMS: round(80+60*n(7), 1), RTTMS: round(70+12*n(8), 1), RTTMinMS: round(66, 1), RTTMaxMS: round(90+20*n(9), 1), JitterMS: round(1+6*n(10), 1), UploadMbps: round(up, 2), DownloadMbps: round(down, 2), Stability: round(0.75+0.2*n(11), 2)}
	for i := 0; i < 20; i++ {
		f := 0.85 + 0.3*float64((int(seed[i%32])+i)%10)/10
		m.UploadSeries = append(m.UploadSeries, *round(up*f, 2))
		m.DownloadSeries = append(m.DownloadSeries, *round(down*f, 2))
	}
	if r.Protocol == "both" {
		m.LossPercent, m.UDPRTTMS = round(float64(int(seed[12])%4), 1), round(72+10*n(13), 1)
	}
	if r.Kind != "gre" {
		m.CPUEntrance, m.CPUDestination = round(8+30*n(14), 1), round(6+25*n(15), 1)
	}
	return m, nil
}
