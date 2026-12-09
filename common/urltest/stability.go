package urltest

import (
	"sort"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// Stability-first selection parameters.
//
// Probing stays at one lightweight probe per outbound per monitoring cycle;
// stability is inferred from the accumulated window instead of extra probes.
const (
	// StabilityWindow is the number of recent probes kept per outbound
	// (~100 minutes at the default 5-minute probe interval).
	StabilityWindow = 20
	// StabilitySampleMaxAge drops samples that no longer describe the current
	// network (e.g. persisted from yesterday, or from another WiFi).
	StabilitySampleMaxAge = 12 * time.Hour
	// FailureThreshold consecutive failures confirm an outbound as down.
	FailureThreshold = 2
	// RecoverySuccesses consecutive successes are required before a down
	// outbound may be automatically selected again (probation).
	RecoverySuccesses = 2
	// MinSuccessRate is the minimal success rate over the window for an
	// outbound to take part in automatic selection.
	MinSuccessRate = 0.9
	// failurePenaltyMs is added to the score per 100% failure rate.
	failurePenaltyMs = 1000
)

const timeoutDelay = 65535

// RecordProbe appends a probe result to a copy of stats and updates the
// consecutive counters / down state. It never mutates the input.
func RecordProbe(stats *adapter.URLTestStats, ok bool, delay, total uint16, now time.Time) *adapter.URLTestStats {
	next := stats.Clone()
	if next == nil {
		next = &adapter.URLTestStats{}
	}
	sample := adapter.URLTestSample{At: now.Unix(), OK: ok}
	if ok {
		sample.Delay = delay
		sample.Total = total
	}
	next.Samples = append(next.Samples, sample)
	if overflow := len(next.Samples) - StabilityWindow; overflow > 0 {
		next.Samples = append([]adapter.URLTestSample(nil), next.Samples[overflow:]...)
	}
	if ok {
		next.ConsecutiveFailures = 0
		if next.ConsecutiveSuccesses < 255 {
			next.ConsecutiveSuccesses++
		}
		if next.Down && next.ConsecutiveSuccesses >= RecoverySuccesses {
			next.Down = false
		}
	} else {
		next.ConsecutiveSuccesses = 0
		if next.ConsecutiveFailures < 255 {
			next.ConsecutiveFailures++
		}
		if next.ConsecutiveFailures >= FailureThreshold {
			next.Down = true
		}
	}
	return next
}

// RecordPassiveFailure registers a real-traffic failure (e.g. a dial error)
// as a suspicion only: it can bring the outbound one step closer to being
// confirmed down, but never confirms it on its own. The follow-up probe
// decides. Returns nil when nothing changed.
func RecordPassiveFailure(stats *adapter.URLTestStats) *adapter.URLTestStats {
	if stats != nil && (stats.Down || stats.ConsecutiveFailures > 0) {
		return nil
	}
	next := stats.Clone()
	if next == nil {
		next = &adapter.URLTestStats{}
	}
	next.ConsecutiveFailures = 1
	next.ConsecutiveSuccesses = 0
	return next
}

// StabilitySummary is the derived view of an outbound's stability.
type StabilitySummary struct {
	Samples      int
	Successes    int
	SuccessRate  float64 // 0..1, 1 when there are no samples
	MedianDelay  uint16  // median RTT of successful samples (ms)
	Jitter       uint16  // mean absolute deviation of handshake-inclusive durations (ms)
	Score        uint32  // lower is better
	Down         bool
	Valid        bool // latest delay is usable (not 0 / timeout)
	Eligible     bool // may be selected automatically under the stability policy
	LastSampleAt int64
}

// Summarize computes the stability summary of a history entry. A history
// without stats (e.g. no monitoring service) degrades to delay-only.
func Summarize(history *adapter.URLTestHistory, now time.Time) StabilitySummary {
	var summary StabilitySummary
	if history == nil {
		return summary
	}
	summary.Valid = history.Delay > 0 && history.Delay < timeoutDelay
	stats := history.Stats
	if stats != nil {
		summary.Down = stats.Down
	}

	var delays, totals []uint16
	if stats != nil {
		minAt := now.Add(-StabilitySampleMaxAge).Unix()
		for _, sample := range stats.Samples {
			if sample.At < minAt {
				continue
			}
			summary.Samples++
			if sample.At > summary.LastSampleAt {
				summary.LastSampleAt = sample.At
			}
			if !sample.OK {
				continue
			}
			summary.Successes++
			if sample.Delay > 0 && sample.Delay < timeoutDelay {
				delays = append(delays, sample.Delay)
			}
			total := sample.Total
			if total == 0 {
				total = sample.Delay
			}
			if total > 0 && total < timeoutDelay {
				totals = append(totals, total)
			}
		}
	}

	if summary.Samples > 0 {
		summary.SuccessRate = float64(summary.Successes) / float64(summary.Samples)
	} else {
		summary.SuccessRate = 1
		// Without a stability window (no monitoring service), the latest
		// probe time stands in for the newest sample.
		if !history.Time.IsZero() {
			summary.LastSampleAt = history.Time.Unix()
		}
	}
	if len(delays) > 0 {
		summary.MedianDelay = median(delays)
	} else if summary.Valid {
		summary.MedianDelay = history.Delay
	}
	if len(totals) > 1 {
		summary.Jitter = meanAbsDeviation(totals)
	}

	if summary.MedianDelay > 0 {
		failRate := 1 - summary.SuccessRate
		summary.Score = uint32(summary.MedianDelay) + uint32(summary.Jitter) + uint32(failRate*failurePenaltyMs+0.5)
	} else {
		summary.Score = ^uint32(0)
	}
	summary.Eligible = summary.Valid && !summary.Down && summary.SuccessRate >= MinSuccessRate-1e-9
	return summary
}

func median(values []uint16) uint16 {
	sorted := append([]uint16(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return uint16((uint32(sorted[mid-1]) + uint32(sorted[mid])) / 2)
}

func meanAbsDeviation(values []uint16) uint16 {
	center := uint32(median(values))
	var sum uint64
	for _, value := range values {
		v := uint32(value)
		if v > center {
			sum += uint64(v - center)
		} else {
			sum += uint64(center - v)
		}
	}
	return uint16(sum / uint64(len(values)))
}
