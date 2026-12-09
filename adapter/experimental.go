package adapter

import (
	"bytes"
	"context"
	"encoding/binary"
	"time"

	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/common/varbin"
)

type ClashServer interface {
	LifecycleService
	ConnectionTracker
	Mode() string
	ModeList() []string
	SetModeUpdateHook(hook *observable.Subscriber[struct{}])
	HistoryStorage() URLTestHistoryStorage
}

// IpInfo holds optional geolocation data reported by external IP checkers.
// The slim build no longer performs those lookups, but the type is kept here so
// existing protobuf/JSON clients that read the field keep compiling.
type IpInfo struct {
	IP          string  `json:"ip"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	ASN         int     `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
	PostalCode  string  `json:"postal_code,omitempty"`
}

func (ip *IpInfo) String() string {
	if ip == nil {
		return ""
	}
	return ip.IP + " " + ip.CountryCode
}

type URLTestHistory struct {
	Time        time.Time `json:"time"`
	Delay       uint16    `json:"delay"`
	IpInfo      *IpInfo   `json:"ipinfo"`
	IsFromCache bool      `json:"from_cache"`
	// TotalDelay is the handshake-inclusive duration (dial + TLS + first
	// response) of the latest probe. Unlike Delay (pure RTT with
	// UnifiedDelay) it reflects packet loss through retransmissions.
	TotalDelay uint16 `json:"total_delay,omitempty"`
	// Stats is the rolling stability window of this outbound. It is treated
	// as an immutable snapshot once published to a URLTestHistoryStorage:
	// writers must replace the pointer (see Clone) instead of mutating it.
	Stats *URLTestStats `json:"stats,omitempty"`
}

// URLTestSample is one probe result kept in the stability window.
type URLTestSample struct {
	At    int64  `json:"at"`          // unix seconds
	OK    bool   `json:"ok"`          // probe succeeded
	Delay uint16 `json:"d,omitempty"` // RTT (ms)
	Total uint16 `json:"t,omitempty"` // handshake-inclusive duration (ms)
}

// URLTestStats is the per-outbound stability state used for
// stability-first automatic selection.
type URLTestStats struct {
	Samples              []URLTestSample `json:"samples,omitempty"`
	ConsecutiveFailures  uint8           `json:"-"`
	ConsecutiveSuccesses uint8           `json:"-"`
	// Down marks an outbound whose failure was confirmed by consecutive
	// failed probes. It stays out of automatic selection until it recovers
	// with consecutive successful probes (probation).
	Down bool `json:"-"`
}

// Clone returns a deep copy (nil-safe).
func (s *URLTestStats) Clone() *URLTestStats {
	if s == nil {
		return nil
	}
	cloned := *s
	cloned.Samples = append([]URLTestSample(nil), s.Samples...)
	return &cloned
}

type URLTestHistoryStorage interface {
	SetHook(hook *observable.Subscriber[struct{}])
	LoadURLTestHistory(tag string) *URLTestHistory
	DeleteURLTestHistory(tag string)
	StoreURLTestHistory(tag string, history *URLTestHistory) *URLTestHistory
	AddOnlyIpToHistory(tag string, history *URLTestHistory)
	Close() error
}

type V2RayServer interface {
	LifecycleService
	StatsService() ConnectionTracker
}

type CacheFile interface {
	LifecycleService

	StoreFakeIP() bool
	FakeIPStorage

	StoreRDRC() bool
	RDRCStore

	StoreWARPConfig() bool

	LoadMode() string
	StoreMode(mode string) error
	LoadSelected(group string) string
	StoreSelected(group string, selected string) error
	LoadGroupExpand(group string) (isExpand bool, loaded bool)
	StoreGroupExpand(group string, expand bool) error
	LoadRuleSet(tag string) *SavedBinary
	SaveRuleSet(tag string, set *SavedBinary) error
	LoadBinary(tag string) *SavedBinary
	SaveBinary(tag string, set *SavedBinary) error
}

type SavedBinary struct {
	Content     []byte
	LastUpdated time.Time
	LastEtag    string
}

func (s *SavedBinary) MarshalBinary() ([]byte, error) {
	var buffer bytes.Buffer
	err := binary.Write(&buffer, binary.BigEndian, uint8(1))
	if err != nil {
		return nil, err
	}
	err = varbin.Write(&buffer, binary.BigEndian, s.Content)
	if err != nil {
		return nil, err
	}
	err = binary.Write(&buffer, binary.BigEndian, s.LastUpdated.Unix())
	if err != nil {
		return nil, err
	}
	err = varbin.Write(&buffer, binary.BigEndian, s.LastEtag)
	if err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func (s *SavedBinary) UnmarshalBinary(data []byte) error {
	reader := bytes.NewReader(data)
	var version uint8
	err := binary.Read(reader, binary.BigEndian, &version)
	if err != nil {
		return err
	}
	err = varbin.Read(reader, binary.BigEndian, &s.Content)
	if err != nil {
		return err
	}
	var lastUpdated int64
	err = binary.Read(reader, binary.BigEndian, &lastUpdated)
	if err != nil {
		return err
	}
	s.LastUpdated = time.Unix(lastUpdated, 0)
	err = varbin.Read(reader, binary.BigEndian, &s.LastEtag)
	if err != nil {
		return err
	}
	return nil
}

type OutboundGroup interface {
	Outbound
	Now() string
	All() []string
}

type URLTestGroup interface {
	OutboundGroup
	URLTest(ctx context.Context) (map[string]uint16, error)
}

func OutboundTag(detour Outbound) string {
	if group, isGroup := detour.(OutboundGroup); isGroup {
		return group.Now()
	}
	return detour.Tag()
}
