package monitoring

import (
	"testing"
	"time"
)

func TestHealthSeriesBucketsRawProbes(t *testing.T) {
	store := newHealthStore()
	base := time.Unix(1_800_000_000, 0).Truncate(time.Hour)
	// 3 probes in the first 15 minutes: 100ms, failure, 200ms.
	store.record("a", base.Add(1*time.Minute), true, 100, 300)
	store.record("a", base.Add(6*time.Minute), false, 0, 0)
	store.record("a", base.Add(11*time.Minute), true, 200, 300)
	// 1 probe in the next 15 minutes.
	store.record("a", base.Add(20*time.Minute), true, 150, 150)

	now := base.Add(30 * time.Minute)
	series := store.series("a", base, 15*time.Minute, now)
	if len(series.Points) != 2 {
		t.Fatalf("points = %d, want 2", len(series.Points))
	}
	first := series.Points[0]
	if first.Probes != 3 || first.Successes != 2 || first.AvgDelay != 150 || first.MinDelay != 100 || first.MaxDelay != 200 {
		t.Fatalf("first bucket = %+v", first)
	}
	if series.Total.Probes != 4 || series.Total.Successes != 3 {
		t.Fatalf("total = %+v, want 4 probes / 3 successes", series.Total)
	}
}

func TestHealthRollupAndRetention(t *testing.T) {
	store := newHealthStore()
	start := time.Unix(1_800_000_000, 0).Truncate(time.Hour)
	// Probe every 5 minutes for 8 days.
	var last time.Time
	for at := start; at.Before(start.Add(8 * 24 * time.Hour)); at = at.Add(5 * time.Minute) {
		store.record("a", at, true, 100, 100)
		last = at
	}
	log := store.logs["a"]
	if len(log.raw) > healthRawCap {
		t.Fatalf("raw = %d, want <= %d", len(log.raw), healthRawCap)
	}
	if oldest := log.raw[0].At; oldest < last.Add(-healthRawRetention).Unix() {
		t.Fatalf("raw keeps probes older than %v", healthRawRetention)
	}
	if len(log.buckets) == 0 || len(log.buckets) > healthBucketCap {
		t.Fatalf("buckets = %d, want 1..%d", len(log.buckets), healthBucketCap)
	}
	if oldest := log.buckets[0].Start; oldest+3600 <= last.Add(-healthRetention).Unix() {
		t.Fatal("buckets keep data older than the retention")
	}
	// A whole hour rolled up from 12 probes.
	if b := log.buckets[len(log.buckets)/2]; b.Probes != 12 || b.Successes != 12 {
		t.Fatalf("hourly bucket = %+v, want 12 probes", b)
	}

	// The 7-day series spans rolled-up and raw data without gaps.
	series := store.series("a", last.Add(-7*24*time.Hour), time.Hour, last)
	if len(series.Points) < 7*24-1 {
		t.Fatalf("7d hourly points = %d, want ~168", len(series.Points))
	}
	for _, point := range series.Points {
		if point.Successes != point.Probes || point.AvgDelay != 100 {
			t.Fatalf("unexpected point %+v", point)
		}
	}
}

func TestHealthPersistenceRoundTrip(t *testing.T) {
	store := newHealthStore()
	now := time.Now()
	store.record("a", now.Add(-30*time.Hour), true, 100, 120)
	store.record("a", now.Add(-time.Minute), false, 0, 0)
	store.record("gone", now.Add(-time.Minute), true, 50, 50)

	keep := func(tag string) bool { return tag != "gone" }
	content, ok := store.marshal(keep)
	if !ok {
		t.Fatal("marshal reported nothing to save")
	}
	restored := newHealthStore()
	if err := restored.unmarshal(content, keep, now); err != nil {
		t.Fatal(err)
	}
	if _, exists := restored.logs["gone"]; exists {
		t.Fatal("history of removed outbounds must not be restored")
	}
	series := restored.series("a", now.Add(-48*time.Hour), time.Hour, now)
	if series.Total.Probes != 2 || series.Total.Successes != 1 {
		t.Fatalf("restored total = %+v, want 2 probes / 1 success", series.Total)
	}
}

func TestHealthIgnoresLocalOutageAndSyntheticProbes(t *testing.T) {
	m := newTestMonitoring(t, "a", "b")
	m.outbounds["split-wg"] = &outboundState{outbound: skipURLTestOutbound{newFakeOutbound("split-wg")}, groupTags: []string{}}
	m.confirmDelay = time.Hour

	succeed(m, "split-wg", 1) // synthetic: not recorded
	fail(m, "a")              // no evidence: local outage, not recorded
	succeed(m, "b", 150)      // recorded
	fail(m, "a")              // attributed: recorded

	since := time.Now().Add(-time.Hour)
	for _, series := range m.HealthHistory([]string{"a", "b", "split-wg"}, since, time.Hour) {
		want := map[string]int32{"a": 1, "b": 1, "split-wg": 0}[series.Tag]
		if series.Total.Probes != want {
			t.Fatalf("%s probes = %d, want %d", series.Tag, series.Total.Probes, want)
		}
	}
}

func TestHealthRecordsSplitTunnelProbesWhenURLConfigured(t *testing.T) {
	m := newTestMonitoring(t, "a")
	m.splitTunnelURL = "https://internal.example"
	m.outbounds["split-wg"] = &outboundState{outbound: skipURLTestOutbound{newFakeOutbound("split-wg")}, groupTags: []string{}}
	m.confirmDelay = time.Hour

	succeed(m, "split-wg", 35)
	succeed(m, "a", 120)
	fail(m, "split-wg")

	since := time.Now().Add(-time.Hour)
	series := m.HealthHistory([]string{"split-wg"}, since, time.Hour)
	if len(series) != 1 {
		t.Fatalf("HealthHistory len = %d, want 1", len(series))
	}
	if series[0].Total.Probes != 2 || series[0].Total.Successes != 1 {
		t.Fatalf("split-wg total = %+v, want 2 probes / 1 success", series[0].Total)
	}
	if series[0].Total.AvgDelay != 35 {
		t.Fatalf("split-wg avgDelay = %d, want 35", series[0].Total.AvgDelay)
	}
}
