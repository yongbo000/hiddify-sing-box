package monitoring

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"

	M "github.com/sagernet/sing/common/metadata"
)

// The exit-IP lookup is deliberately tiny and dependency-free: a couple of
// plain HTTPS GETs through the already-established outbound. It must never
// depend on a DNS resolution of its own before the tunnel is usable, hence the
// IP-literal Cloudflare trace provider is tried first.
const (
	ipLookupTotalTimeout   = 6 * time.Second
	ipLookupAttemptTimeout = 3 * time.Second
	ipRefreshInterval      = 10 * time.Minute
	ipLookupMaxBodyBytes   = 4096
)

// ipLookupProvider is one HTTPS endpoint used to discover the exit IP.
type ipLookupProvider struct {
	url   string
	parse func(body []byte) (*adapter.IpInfo, error)
}

// defaultIPProviders is tried in order until one yields a valid result.
//
//  1. https://1.1.1.1/cdn-cgi/trace — an IP literal, so no DNS lookup is
//     needed. Works on VLESS Reality and on full-tunnel WireGuard even during
//     early startup. Also returns the country code (`loc=`).
//  2. https://cp.cloudflare.com/cdn-cgi/trace — same payload, for IPv6-only
//     networks or nodes where the 1.1.1.1 IP literal is filtered.
//  3. https://api.ipify.org — independent, non-Cloudflare plain-text fallback.
//  4. https://icanhazip.com — second plain-text IPv4/IPv6 fallback.
var defaultIPProviders = []ipLookupProvider{
	{url: "https://1.1.1.1/cdn-cgi/trace", parse: parseCloudflareTrace},
	{url: "https://cp.cloudflare.com/cdn-cgi/trace", parse: parseCloudflareTrace},
	{url: "https://api.ipify.org", parse: parsePlainTextIP},
	{url: "https://icanhazip.com", parse: parsePlainTextIP},
}

// FetchIPInfo resolves the real exit IP (and country code when available) by
// issuing a single lightweight HTTPS GET through detour.
func FetchIPInfo(ctx context.Context, detour N.Dialer) (*adapter.IpInfo, error) {
	return fetchIPInfo(ctx, detour, defaultIPProviders, nil)
}

// fetchIPInfo tries providers sequentially. tlsConfigOverride, when non-nil,
// replaces the default TLS config (used by tests against httptest servers).
func fetchIPInfo(ctx context.Context, detour N.Dialer, providers []ipLookupProvider, tlsConfigOverride *tls.Config) (*adapter.IpInfo, error) {
	if detour == nil {
		return nil, errors.New("ip lookup: nil detour")
	}
	var lastErr error
	for _, provider := range providers {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, ipLookupAttemptTimeout)
		ipInfo, err := fetchIPFromProvider(attemptCtx, detour, provider, tlsConfigOverride)
		cancel()
		if err == nil && ipInfo != nil && ipInfo.IP != "" {
			return ipInfo, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	if lastErr == nil {
		lastErr = errors.New("ip lookup: no provider succeeded")
	}
	return nil, lastErr
}

func fetchIPFromProvider(ctx context.Context, detour N.Dialer, provider ipLookupProvider, tlsConfigOverride *tls.Config) (*adapter.IpInfo, error) {
	parsedURL, err := url.Parse(provider.url)
	if err != nil {
		return nil, err
	}
	hostname := parsedURL.Hostname()
	port := parsedURL.Port()
	if port == "" {
		switch parsedURL.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return nil, errors.New("ip lookup: unsupported scheme " + parsedURL.Scheme)
		}
	}

	var tlsCfg *tls.Config
	if tlsConfigOverride != nil {
		tlsCfg = tlsConfigOverride.Clone()
	} else {
		tlsCfg = &tls.Config{
			ServerName: hostname,
			Time:       ntp.TimeFuncFromContext(ctx),
			RootCAs:    adapter.RootPoolFromContext(ctx),
		}
	}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = hostname
	}

	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			return detour.DialContext(dialCtx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
		},
		TLSClientConfig:   tlsCfg,
		DisableKeepAlives: true,
		MaxIdleConns:      -1,
		ForceAttemptHTTP2: false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, provider.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", C.DefaultBrowserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("ip lookup: unexpected status " + resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, ipLookupMaxBodyBytes))
	if err != nil {
		return nil, err
	}
	return provider.parse(body)
}

// parseCloudflareTrace parses the `key=value` lines of
// https://1.1.1.1/cdn-cgi/trace, extracting `ip` and `loc`.
func parseCloudflareTrace(body []byte) (*adapter.IpInfo, error) {
	var (
		ip  string
		loc string
	)
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ip":
			ip = strings.TrimSpace(value)
		case "loc":
			loc = strings.TrimSpace(value)
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, errors.New("ip lookup: invalid ip in cloudflare trace: " + ip)
	}
	ipInfo := &adapter.IpInfo{IP: addr.String()}
	loc = strings.ToUpper(loc)
	// Cloudflare reports XX/T1 for unknown/tor exits; those are not useful
	// country codes for display.
	if len(loc) == 2 && loc != "XX" && loc != "T1" {
		ipInfo.CountryCode = loc
	}
	return ipInfo, nil
}

// parsePlainTextIP parses a body that contains nothing but an IP address.
func parsePlainTextIP(body []byte) (*adapter.IpInfo, error) {
	text := strings.TrimSpace(string(body))
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return nil, errors.New("ip lookup: invalid plain-text ip: " + text)
	}
	return &adapter.IpInfo{IP: addr.String()}, nil
}
