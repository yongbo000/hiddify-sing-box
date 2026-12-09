package monitoring

import (
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// Long-term per-outbound health history, independent from the short
// stability window used for selection.
//
//   - raw probes are kept for healthRawRetention;
//   - older probes are rolled up into hourly buckets kept for healthRetention.
//
// Memory is bounded: ~24h of 5-minute probes (+ confirmation/manual probes,
// capped) and 7*24 hourly buckets per outbound, i.e. a few KB per node.
const (
	healthRawRetention = 24 * time.Hour
	healthRetention    = 7 * 24 * time.Hour
	healthRawCap       = 600
	healthBucketCap    = 7*24 + 2
	healthCacheKey     = "outbound_health_history"
	healthSaveInterval = 15 * time.Minute
)

// healthProbe is one raw probe. Delay < 0 marks a failed probe.
type healthProbe struct {
	At    int64 // unix seconds
	Delay int32 // ms, -1 when failed
	Total int32 // handshake-inclusive ms, 0 when unknown/failed
}

// healthBucket aggregates the probes of one hour.
type healthBucket struct {
	Start     int64 // unix seconds, hour aligned
	Probes    int32
	Successes int32
	SumDelay  int64
	MinDelay  int32
	MaxDelay  int32
	SumJitter int64 // sum over successes of |total - median(total)|
}

type healthLog struct {
	raw     []healthProbe
	buckets []healthBucket
}

type healthStore struct {
	mu    sync.Mutex
	logs  map[string]*healthLog
	dirty bool
	saved time.Time
}

func newHealthStore() *healthStore {
	return &healthStore{logs: make(map[string]*healthLog)}
}

// record appends a probe result and rolls up/prunes old data.
func (s *healthStore) record(tag string, at time.Time, ok bool, delay, total uint16) {
	probe := healthProbe{At: at.Unix(), Delay: -1}
	if ok {
		probe.Delay = int32(delay)
		probe.Total = int32(total)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	log := s.logs[tag]
	if log == nil {
		log = &healthLog{}
		s.logs[tag] = log
	}
	log.raw = append(log.raw, probe)
	log.compact(at)
	s.dirty = true
}

// compact moves raw probes older than healthRawRetention (or beyond the raw
// cap) into hourly buckets and drops data older than healthRetention.
func (l *healthLog) compact(now time.Time) {
	rawCutoff := now.Add(-healthRawRetention).Unix()
	split := 0
	for split < len(l.raw) && l.raw[split].At < rawCutoff {
		split++
	}
	if overflow := len(l.raw) - healthRawCap; overflow > split {
		split = overflow
	}
	if split > 0 {
		l.rollup(l.raw[:split])
		l.raw = append([]healthProbe(nil), l.raw[split:]...)
	}
	cutoff := now.Add(-healthRetention).Unix()
	drop := 0
	for drop < len(l.buckets) && l.buckets[drop].Start+3600 <= cutoff {
		drop++
	}
	if overflow := len(l.buckets) - healthBucketCap; overflow > drop {
		drop = overflow
	}
	if drop > 0 {
		l.buckets = append([]healthBucket(nil), l.buckets[drop:]...)
	}
}

func (l *healthLog) rollup(probes []healthProbe) {
	byHour := make(map[int64][]healthProbe)
	var hours []int64
	for _, probe := range probes {
		hour := probe.At - probe.At%3600
		if _, ok := byHour[hour]; !ok {
			hours = append(hours, hour)
		}
		byHour[hour] = append(byHour[hour], probe)
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
	for _, hour := range hours {
		bucket := aggregate(hour, byHour[hour])
		if n := len(l.buckets); n > 0 && l.buckets[n-1].Start == hour {
			l.buckets[n-1] = mergeBuckets(l.buckets[n-1], bucket)
		} else {
			l.buckets = append(l.buckets, bucket)
			sort.Slice(l.buckets, func(i, j int) bool { return l.buckets[i].Start < l.buckets[j].Start })
		}
	}
}

func aggregate(start int64, probes []healthProbe) healthBucket {
	bucket := healthBucket{Start: start}
	var totals []int32
	for _, probe := range probes {
		bucket.Probes++
		if probe.Delay < 0 {
			continue
		}
		bucket.Successes++
		bucket.SumDelay += int64(probe.Delay)
		if bucket.Successes == 1 || probe.Delay < bucket.MinDelay {
			bucket.MinDelay = probe.Delay
		}
		if probe.Delay > bucket.MaxDelay {
			bucket.MaxDelay = probe.Delay
		}
		total := probe.Total
		if total <= 0 {
			total = probe.Delay
		}
		totals = append(totals, total)
	}
	if len(totals) > 1 {
		sorted := append([]int32(nil), totals...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		center := sorted[len(sorted)/2]
		for _, total := range totals {
			diff := total - center
			if diff < 0 {
				diff = -diff
			}
			bucket.SumJitter += int64(diff)
		}
	}
	return bucket
}

func mergeBuckets(a, b healthBucket) healthBucket {
	merged := healthBucket{
		Start:     a.Start,
		Probes:    a.Probes + b.Probes,
		Successes: a.Successes + b.Successes,
		SumDelay:  a.SumDelay + b.SumDelay,
		SumJitter: a.SumJitter + b.SumJitter,
		MaxDelay:  max(a.MaxDelay, b.MaxDelay),
	}
	switch {
	case a.Successes == 0:
		merged.MinDelay = b.MinDelay
	case b.Successes == 0:
		merged.MinDelay = a.MinDelay
	default:
		merged.MinDelay = min(a.MinDelay, b.MinDelay)
	}
	return merged
}

// HealthPoint is one aggregated point of a health series.
type HealthPoint struct {
	Start     int64 // unix seconds
	Probes    int32
	Successes int32
	AvgDelay  int32 // ms over successful probes, 0 when none
	MinDelay  int32
	MaxDelay  int32
	Jitter    int32 // ms, mean absolute deviation of handshake-inclusive time
}

// HealthSeries is the health history of one outbound.
type HealthSeries struct {
	Tag    string
	Points []HealthPoint
	Total  HealthPoint // aggregate over the whole requested range
}

// series aggregates tag's history since `since` into buckets of `step`.
func (s *healthStore) series(tag string, since time.Time, step time.Duration, now time.Time) HealthSeries {
	if step < time.Minute {
		step = time.Minute
	}
	stepSec := int64(step / time.Second)
	sinceSec := since.Unix()
	result := HealthSeries{Tag: tag}

	s.mu.Lock()
	log := s.logs[tag]
	var raw []healthProbe
	var buckets []healthBucket
	if log != nil {
		log.compact(now)
		raw = append(raw, log.raw...)
		buckets = append(buckets, log.buckets...)
	}
	s.mu.Unlock()

	acc := make(map[int64]*healthBucket)
	var keys []int64
	add := func(key int64, bucket healthBucket) {
		existing, ok := acc[key]
		if !ok {
			bucket.Start = key
			acc[key] = &bucket
			keys = append(keys, key)
			return
		}
		merged := mergeBuckets(*existing, bucket)
		merged.Start = key
		*existing = merged
	}
	for _, bucket := range buckets {
		if bucket.Start+3600 <= sinceSec {
			continue
		}
		key := bucket.Start - bucket.Start%stepSec
		add(key, bucket)
	}
	rawByKey := make(map[int64][]healthProbe)
	var rawKeys []int64
	for _, probe := range raw {
		if probe.At < sinceSec {
			continue
		}
		key := probe.At - probe.At%stepSec
		if _, ok := rawByKey[key]; !ok {
			rawKeys = append(rawKeys, key)
		}
		rawByKey[key] = append(rawByKey[key], probe)
	}
	for _, key := range rawKeys {
		add(key, aggregate(key, rawByKey[key]))
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	var total healthBucket
	for i, key := range keys {
		bucket := *acc[key]
		result.Points = append(result.Points, toPoint(bucket))
		if i == 0 {
			total = bucket
		} else {
			total = mergeBuckets(total, bucket)
		}
	}
	total.Start = sinceSec
	result.Total = toPoint(total)
	return result
}

func toPoint(bucket healthBucket) HealthPoint {
	point := HealthPoint{
		Start:     bucket.Start,
		Probes:    bucket.Probes,
		Successes: bucket.Successes,
		MinDelay:  bucket.MinDelay,
		MaxDelay:  bucket.MaxDelay,
	}
	if bucket.Successes > 0 {
		point.AvgDelay = int32(bucket.SumDelay / int64(bucket.Successes))
		point.Jitter = int32(bucket.SumJitter / int64(bucket.Successes))
	}
	return point
}

func (s *healthStore) tags() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	tags := make([]string, 0, len(s.logs))
	for tag := range s.logs {
		tags = append(tags, tag)
	}
	return tags
}

// Persistence uses compact arrays to keep the cache blob small:
// raw = [[at, delay, total], ...], buckets = [[start, probes, successes,
// sumDelay, min, max, sumJitter], ...].
type healthLogJSON struct {
	Raw     [][3]int64 `json:"r,omitempty"`
	Buckets [][7]int64 `json:"b,omitempty"`
}

func (s *healthStore) marshal(keep func(tag string) bool) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil, false
	}
	out := make(map[string]healthLogJSON, len(s.logs))
	for tag, log := range s.logs {
		if keep != nil && !keep(tag) {
			continue
		}
		var encoded healthLogJSON
		for _, probe := range log.raw {
			encoded.Raw = append(encoded.Raw, [3]int64{probe.At, int64(probe.Delay), int64(probe.Total)})
		}
		for _, bucket := range log.buckets {
			encoded.Buckets = append(encoded.Buckets, [7]int64{bucket.Start, int64(bucket.Probes), int64(bucket.Successes), bucket.SumDelay, int64(bucket.MinDelay), int64(bucket.MaxDelay), bucket.SumJitter})
		}
		out[tag] = encoded
	}
	content, err := json.Marshal(out)
	if err != nil {
		return nil, false
	}
	return content, true
}

func (s *healthStore) markSaved(at time.Time) {
	s.mu.Lock()
	s.dirty = false
	s.saved = at
	s.mu.Unlock()
}

func (s *healthStore) shouldSave(now time.Time, force bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return false
	}
	return force || s.saved.IsZero() || now.Sub(s.saved) >= healthSaveInterval
}

func (s *healthStore) unmarshal(content []byte, keep func(tag string) bool, now time.Time) error {
	var decoded map[string]healthLogJSON
	if err := json.Unmarshal(content, &decoded); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for tag, encoded := range decoded {
		if keep != nil && !keep(tag) {
			continue
		}
		log := &healthLog{}
		for _, item := range encoded.Raw {
			log.raw = append(log.raw, healthProbe{At: item[0], Delay: int32(item[1]), Total: int32(item[2])})
		}
		for _, item := range encoded.Buckets {
			log.buckets = append(log.buckets, healthBucket{Start: item[0], Probes: int32(item[1]), Successes: int32(item[2]), SumDelay: item[3], MinDelay: int32(item[4]), MaxDelay: int32(item[5]), SumJitter: item[6]})
		}
		sort.Slice(log.raw, func(i, j int) bool { return log.raw[i].At < log.raw[j].At })
		sort.Slice(log.buckets, func(i, j int) bool { return log.buckets[i].Start < log.buckets[j].Start })
		log.compact(now)
		s.logs[tag] = log
	}
	return nil
}

// ---- OutboundMonitoring integration ----

func (m *OutboundMonitoring) healthLogStore() *healthStore {
	m.healthOnce.Do(func() {
		if m.health == nil {
			m.health = newHealthStore()
		}
	})
	return m.health
}

// recordHealth logs a probe that describes the node itself. Synthetic
// successes (split-tunnel WireGuard) and failures caused by a local outage
// are not recorded.
func (m *OutboundMonitoring) recordHealth(tag string, at time.Time, ok bool, delay, total uint16) {
	m.healthLogStore().record(tag, at, ok, delay, total)
}

// HealthHistory returns per-outbound health series since `since`, bucketed by
// `step`. When tags is empty, all outbounds with history are returned.
func (m *OutboundMonitoring) HealthHistory(tags []string, since time.Time, step time.Duration) []HealthSeries {
	store := m.healthLogStore()
	if len(tags) == 0 {
		tags = store.tags()
	}
	now := time.Now()
	result := make([]HealthSeries, 0, len(tags))
	for _, tag := range tags {
		result = append(result, store.series(tag, since, step, now))
	}
	return result
}

func (m *OutboundMonitoring) isKnownOutbound(tag string) bool {
	_, ok := m.outbounds[tag]
	return ok
}

func (m *OutboundMonitoring) saveHealth(force bool) {
	if m.cache == nil {
		return
	}
	store := m.healthLogStore()
	now := time.Now()
	if !store.shouldSave(now, force) {
		return
	}
	content, ok := store.marshal(m.isKnownOutbound)
	if !ok {
		return
	}
	if err := m.cache.SaveBinary(healthCacheKey, &adapter.SavedBinary{LastUpdated: now, Content: content}); err != nil {
		m.logger.Error("failed to save outbound health history: ", err)
		return
	}
	store.markSaved(now)
}

func (m *OutboundMonitoring) loadHealth() {
	if m.cache == nil {
		return
	}
	saved := m.cache.LoadBinary(healthCacheKey)
	if saved == nil {
		return
	}
	if err := m.healthLogStore().unmarshal(saved.Content, m.isKnownOutbound, time.Now()); err != nil {
		m.logger.Error("failed to load outbound health history: ", err)
	}
}
