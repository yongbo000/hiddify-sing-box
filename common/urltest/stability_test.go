package urltest

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func historyWith(now time.Time, results ...uint16) *adapter.URLTestHistory {
	var stats *adapter.URLTestStats
	var last uint16
	for i, delay := range results {
		at := now.Add(time.Duration(i-len(results)) * time.Minute)
		ok := delay != 0
		stats = RecordProbe(stats, ok, delay, delay*2, at)
		if ok {
			last = delay
		}
	}
	return &adapter.URLTestHistory{Time: now, Delay: last, Stats: stats}
}

func TestRecordProbeKeepsBoundedWindowAndDoesNotMutate(t *testing.T) {
	now := time.Now()
	var stats *adapter.URLTestStats
	for i := 0; i < StabilityWindow+5; i++ {
		previous := stats
		var previousLen int
		if previous != nil {
			previousLen = len(previous.Samples)
		}
		stats = RecordProbe(stats, true, 100, 200, now)
		if previous != nil && len(previous.Samples) != previousLen {
			t.Fatal("RecordProbe mutated its input")
		}
	}
	if len(stats.Samples) != StabilityWindow {
		t.Fatalf("window = %d, want %d", len(stats.Samples), StabilityWindow)
	}
}

func TestSummarizeStableVersusLossy(t *testing.T) {
	now := time.Now()
	// Fast but lossy: 80ms when it works, 3 of 10 probes failed.
	lossy := Summarize(historyWith(now, 80, 0, 85, 80, 0, 90, 80, 0, 82, 80), now)
	// Slower but stable: 150ms, never failed.
	stable := Summarize(historyWith(now, 150, 155, 150, 148, 152, 150, 151, 149, 150, 150), now)

	if lossy.SuccessRate > 0.71 || lossy.SuccessRate < 0.69 {
		t.Fatalf("lossy success rate = %v, want 0.7", lossy.SuccessRate)
	}
	if lossy.Eligible {
		t.Fatal("a node failing 30% of probes must not be eligible")
	}
	if !stable.Eligible || stable.SuccessRate != 1 {
		t.Fatalf("stable summary = %+v, want eligible with 100%%", stable)
	}
	if stable.Score >= lossy.Score {
		t.Fatalf("stable score %d must beat lossy score %d", stable.Score, lossy.Score)
	}
}

func TestSummarizeJitterAndMedian(t *testing.T) {
	now := time.Now()
	summary := Summarize(historyWith(now, 100, 100, 400, 100, 100), now)
	if summary.MedianDelay != 100 {
		t.Fatalf("median = %d, want 100", summary.MedianDelay)
	}
	// Totals are 2x delays: 200,200,800,200,200 -> median 200, MAD 120.
	if summary.Jitter != 120 {
		t.Fatalf("jitter = %d, want 120", summary.Jitter)
	}
}

func TestSummarizeDropsStaleSamples(t *testing.T) {
	now := time.Now()
	stats := RecordProbe(nil, false, 0, 0, now.Add(-2*StabilitySampleMaxAge))
	stats = RecordProbe(stats, true, 100, 200, now)
	summary := Summarize(&adapter.URLTestHistory{Time: now, Delay: 100, Stats: stats}, now)
	if summary.Samples != 1 || summary.SuccessRate != 1 {
		t.Fatalf("summary = %+v, want the stale failure ignored", summary)
	}
}

func TestDownAndRecovery(t *testing.T) {
	now := time.Now()
	stats := RecordProbe(nil, true, 100, 200, now)
	stats = RecordProbe(stats, false, 0, 0, now)
	if stats.Down {
		t.Fatal("one failure must not confirm down")
	}
	stats = RecordProbe(stats, false, 0, 0, now)
	if !stats.Down {
		t.Fatal("two consecutive failures must confirm down")
	}
	stats = RecordProbe(stats, true, 100, 200, now)
	if !stats.Down {
		t.Fatal("one success must keep the node in probation")
	}
	stats = RecordProbe(stats, true, 100, 200, now)
	if stats.Down {
		t.Fatal("two consecutive successes must recover the node")
	}
}

func TestRecordPassiveFailureNeverConfirmsAlone(t *testing.T) {
	stats := RecordPassiveFailure(nil)
	if stats == nil || stats.Down || stats.ConsecutiveFailures != 1 {
		t.Fatalf("stats = %+v, want suspicion only", stats)
	}
	if RecordPassiveFailure(stats) != nil {
		t.Fatal("a second passive failure must not escalate")
	}
}
