package dns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

var _ adapter.DNSRouter = (*Router)(nil)

const (
	// defaultBypassAttemptTimeout bounds a single DNS attempt to a transport
	// referenced by an opt-in `bypass_if_failed` rule, so a dying resolver
	// cannot burn the full C.DNSTimeout before the next rule is tried.
	defaultBypassAttemptTimeout = 4 * time.Second
	// defaultBypassCooldown is how long a failed `bypass_if_failed` transport
	// is skipped entirely, avoiding a repeated timeout on every query.
	defaultBypassCooldown = 30 * time.Second
)

type Router struct {
	ctx                   context.Context
	logger                logger.ContextLogger
	transport             adapter.DNSTransportManager
	outbound              adapter.OutboundManager
	client                adapter.DNSClient
	rules                 []adapter.DNSRule
	defaultDomainStrategy C.DomainStrategy
	dnsReverseMapping     freelru.Cache[netip.Addr, string]
	platformInterface     adapter.PlatformInterface

	bypassAttemptTimeout time.Duration
	bypassCooldown       time.Duration

	failedMu    sync.Mutex
	failedUntil map[string]time.Time
}

func NewRouter(ctx context.Context, logFactory log.Factory, options option.DNSOptions) *Router {
	router := &Router{
		ctx:                   ctx,
		logger:                logFactory.NewLogger("dns"),
		transport:             service.FromContext[adapter.DNSTransportManager](ctx),
		outbound:              service.FromContext[adapter.OutboundManager](ctx),
		rules:                 make([]adapter.DNSRule, 0, len(options.Rules)),
		defaultDomainStrategy: C.DomainStrategy(options.Strategy),
		bypassAttemptTimeout:  defaultBypassAttemptTimeout,
		bypassCooldown:        defaultBypassCooldown,
		failedUntil:           make(map[string]time.Time),
	}
	router.client = NewClient(ClientOptions{
		DisableCache:     options.DNSClientOptions.DisableCache,
		DisableExpire:    options.DNSClientOptions.DisableExpire,
		IndependentCache: options.DNSClientOptions.IndependentCache,
		CacheCapacity:    options.DNSClientOptions.CacheCapacity,
		ClientSubnet:     options.DNSClientOptions.ClientSubnet.Build(netip.Prefix{}),
		RDRC: func() adapter.RDRCStore {
			cacheFile := service.FromContext[adapter.CacheFile](ctx)
			if cacheFile == nil {
				return nil
			}
			if !cacheFile.StoreRDRC() {
				return nil
			}
			return cacheFile
		},
		Logger: router.logger,
	})
	if options.ReverseMapping {
		router.dnsReverseMapping = common.Must1(freelru.NewSharded[netip.Addr, string](1024, maphash.NewHasher[netip.Addr]().Hash32))
	}
	return router
}

func (r *Router) Initialize(rules []option.DNSRule) error {
	for i, ruleOptions := range rules {
		dnsRule, err := R.NewDNSRule(r.ctx, r.logger, ruleOptions, true)
		if err != nil {
			return E.Cause(err, "parse dns rule[", i, "]")
		}
		r.rules = append(r.rules, dnsRule)
	}
	return nil
}

func (r *Router) Start(stage adapter.StartStage) error {
	monitor := taskmonitor.New(r.logger, C.StartTimeout)
	switch stage {
	case adapter.StartStateStart:
		monitor.Start("initialize DNS client")
		r.client.Start()
		monitor.Finish()

		for i, rule := range r.rules {
			monitor.Start("initialize DNS rule[", i, "]")
			err := rule.Start()
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "initialize DNS rule[", i, "]")
			}
		}
	}
	return nil
}

func (r *Router) Close() error {
	monitor := taskmonitor.New(r.logger, C.StopTimeout)
	var err error
	for i, rule := range r.rules {
		monitor.Start("close dns rule[", i, "]")
		err = E.Append(err, rule.Close(), func(err error) error {
			return E.Cause(err, "close dns rule[", i, "]")
		})
		monitor.Finish()
	}
	return err
}

// isTransportInCooldown reports whether a `bypass_if_failed` transport failed
// recently enough that it should be skipped without any dial attempt. Expired
// entries are treated as healthy and lazily removed.
func (r *Router) isTransportInCooldown(tag string, now time.Time) bool {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	until, loaded := r.failedUntil[tag]
	if !loaded {
		return false
	}
	if now.After(until) {
		delete(r.failedUntil, tag)
		return false
	}
	return true
}

// markTransportFailed puts a `bypass_if_failed` transport in cooldown.
func (r *Router) markTransportFailed(tag string, now time.Time) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	if r.failedUntil == nil {
		r.failedUntil = make(map[string]time.Time)
	}
	r.failedUntil[tag] = now.Add(r.bypassCooldown)
}

// clearTransportFailure marks a transport healthy again after a success.
func (r *Router) clearTransportFailure(tag string) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	delete(r.failedUntil, tag)
}

// clearAllTransportFailures forgets every cooldown, used on network switches.
func (r *Router) clearAllTransportFailures() {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	r.failedUntil = make(map[string]time.Time)
}

func (r *Router) matchDNS(ctx context.Context, allowFakeIP bool, ruleIndex int, isAddressQuery bool, options *adapter.DNSQueryOptions) (adapter.DNSTransport, adapter.DNSRule, int) {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		panic("no context")
	}
	var currentRuleIndex int
	if ruleIndex != -1 {
		currentRuleIndex = ruleIndex + 1
	}
	for ; currentRuleIndex < len(r.rules); currentRuleIndex++ {
		currentRule := r.rules[currentRuleIndex]
		if currentRule.WithAddressLimit() && !isAddressQuery {
			continue
		}
		metadata.ResetRuleCache()
		if currentRule.Match(metadata) {
			displayRuleIndex := currentRuleIndex
			if displayRuleIndex != -1 {
				displayRuleIndex += displayRuleIndex + 1
			}
			ruleDescription := currentRule.String()
			if ruleDescription != "" {
				r.logger.DebugContext(ctx, "match[", displayRuleIndex, "] ", currentRule, " => ", currentRule.Action())
			} else {
				r.logger.DebugContext(ctx, "match[", displayRuleIndex, "] => ", currentRule.Action())
			}
			switch action := currentRule.Action().(type) {
			case *R.RuleActionDNSRoute:
				transport, loaded := r.transport.Transport(action.Server)
				if !loaded {
					r.logger.ErrorContext(ctx, "transport not found: ", action.Server)
					continue
				}
				isFakeIP := transport.Type() == C.DNSTypeFakeIP
				if isFakeIP && !allowFakeIP {
					continue
				}
				if action.Strategy != C.DomainStrategyAsIS {
					options.Strategy = action.Strategy
				}
				if isFakeIP || action.DisableCache {
					options.DisableCache = true
				}
				if action.RewriteTTL != nil {
					options.RewriteTTL = action.RewriteTTL
				}
				if action.ClientSubnet.IsValid() {
					options.ClientSubnet = action.ClientSubnet
				}
				if legacyTransport, isLegacy := transport.(adapter.LegacyDNSTransport); isLegacy {
					if options.Strategy == C.DomainStrategyAsIS {
						options.Strategy = legacyTransport.LegacyStrategy()
					}
					if !options.ClientSubnet.IsValid() {
						options.ClientSubnet = legacyTransport.LegacyClientSubnet()
					}
				}
				return transport, currentRule, currentRuleIndex
			case *R.RuleActionDNSRouteOptions:
				if action.Strategy != C.DomainStrategyAsIS {
					options.Strategy = action.Strategy
				}
				if action.DisableCache {
					options.DisableCache = true
				}
				if action.RewriteTTL != nil {
					options.RewriteTTL = action.RewriteTTL
				}
				if action.ClientSubnet.IsValid() {
					options.ClientSubnet = action.ClientSubnet
				}
			case *R.RuleActionReject:
				return nil, currentRule, currentRuleIndex
			case *R.RuleActionPredefined:
				return nil, currentRule, currentRuleIndex
			}
		}
	}
	return r.transport.Default(), nil, -1
}

func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {
	if len(message.Question) != 1 {
		r.logger.WarnContext(ctx, "bad question size: ", len(message.Question))
		responseMessage := mDNS.Msg{
			MsgHdr: mDNS.MsgHdr{
				Id:       message.Id,
				Response: true,
				Rcode:    mDNS.RcodeFormatError,
			},
			Question: message.Question,
		}
		return &responseMessage, nil
	}
	r.logger.DebugContext(ctx, "exchange ", FormatQuestion(message.Question[0].String()))
	var (
		response  *mDNS.Msg
		transport adapter.DNSTransport
		err       error
	)
	var metadata *adapter.InboundContext
	ctx, metadata = adapter.ExtendContext(ctx)
	metadata.Destination = M.Socksaddr{}
	metadata.QueryType = message.Question[0].Qtype
	switch metadata.QueryType {
	case mDNS.TypeA:
		metadata.IPVersion = 4
	case mDNS.TypeAAAA:
		metadata.IPVersion = 6
	}
	metadata.Domain = FqdnToDomain(message.Question[0].Name)
	if options.Transport != nil {
		transport = options.Transport
		if legacyTransport, isLegacy := transport.(adapter.LegacyDNSTransport); isLegacy {
			if options.Strategy == C.DomainStrategyAsIS {
				options.Strategy = legacyTransport.LegacyStrategy()
			}
			if !options.ClientSubnet.IsValid() {
				options.ClientSubnet = legacyTransport.LegacyClientSubnet()
			}
		}
		if options.Strategy == C.DomainStrategyAsIS {
			options.Strategy = r.defaultDomainStrategy
		}
		response, err = r.client.Exchange(ctx, transport, message, options, nil)
	} else {
		var (
			rule      adapter.DNSRule
			ruleIndex int
		)
		ruleIndex = -1
		for {
			dnsCtx := adapter.OverrideContext(ctx)
			dnsOptions := options
			transport, rule, ruleIndex = r.matchDNS(ctx, true, ruleIndex, isAddressQuery(message), &dnsOptions)
			if rule != nil {
				switch action := rule.Action().(type) {
				case *R.RuleActionReject:
					switch action.Method {
					case C.RuleActionRejectMethodDefault:
						return &mDNS.Msg{
							MsgHdr: mDNS.MsgHdr{
								Id:       message.Id,
								Rcode:    mDNS.RcodeRefused,
								Response: true,
							},
							Question: []mDNS.Question{message.Question[0]},
						}, nil
					case C.RuleActionRejectMethodDrop:
						return nil, tun.ErrDrop
					}
				case *R.RuleActionPredefined:
					return action.Response(message), nil
				}
			}

			var responseCheck func(responseAddrs []netip.Addr) bool
			if rule != nil && rule.WithAddressLimit() {
				responseCheck = func(responseAddrs []netip.Addr) bool {
					metadata.DestinationAddresses = responseAddrs
					return rule.MatchAddressLimit(metadata)
				}
			}

			if dnsOptions.Strategy == C.DomainStrategyAsIS {
				dnsOptions.Strategy = r.defaultDomainStrategy
			}
			bypassEligible := rule != nil && rule.BypassIfFailed() && ruleIndex != -1
			if bypassEligible && r.isTransportInCooldown(transport.Tag(), time.Now()) {
				r.logger.DebugContext(ctx, "skip ", transport.Tag(), " in cooldown for ", FormatQuestion(message.Question[0].String()))
				continue
			}
			attemptCtx := dnsCtx
			var attemptCancel context.CancelFunc
			if bypassEligible {
				attemptTimeout := r.bypassAttemptTimeout
				if attemptTimeout <= 0 {
					attemptTimeout = defaultBypassAttemptTimeout
				}
				attemptCtx, attemptCancel = context.WithTimeout(dnsCtx, attemptTimeout)
			}
			response, err = r.client.Exchange(attemptCtx, transport, message, dnsOptions, responseCheck)
			if attemptCancel != nil {
				attemptCancel()
			}
			var rejected bool
			var bypass bool
			if err != nil {
				if errors.Is(err, ErrResponseRejectedCached) {
					rejected = true
					r.logger.DebugContext(ctx, E.Cause(err, "response ", transport.Tag(), " rejected for ", FormatQuestion(message.Question[0].String())), " (cached)")
				} else if errors.Is(err, ErrResponseRejected) {
					rejected = true
					r.logger.DebugContext(ctx, E.Cause(err, "response ", transport.Tag(), " rejected for ", FormatQuestion(message.Question[0].String())))
				} else if len(message.Question) > 0 {
					r.logger.ErrorContext(ctx, E.Cause(err, "exchange ", transport.Tag(), " failed for ", FormatQuestion(message.Question[0].String())))
				} else {
					r.logger.ErrorContext(ctx, E.Cause(err, "exchange ", transport.Tag(), " failed for <empty query>"))
				}
				if bypassEligible {
					// A rejected response means the transport answered, so it is
					// healthy. A cancelled parent call is not the transport's fault
					// either: only a real attempt failure starts the cooldown.
					if !rejected && ctx.Err() == nil {
						r.markTransportFailed(transport.Tag(), time.Now())
					}
					select {
					case <-ctx.Done():
					default:
						bypass = true
					}
				}
			} else if bypassEligible {
				r.clearTransportFailure(transport.Tag())
			}
			if responseCheck != nil && rejected {
				continue
			}
			if bypass {
				continue
			}

			break
		}
	}
	if err != nil {
		return nil, err
	}
	if r.dnsReverseMapping != nil && len(message.Question) > 0 && response != nil && len(response.Answer) > 0 {
		if transport == nil || transport.Type() != C.DNSTypeFakeIP {
			for _, answer := range response.Answer {
				switch record := answer.(type) {
				case *mDNS.A:
					r.dnsReverseMapping.AddWithLifetime(M.AddrFromIP(record.A), FqdnToDomain(record.Hdr.Name), time.Duration(record.Hdr.Ttl)*time.Second)
				case *mDNS.AAAA:
					r.dnsReverseMapping.AddWithLifetime(M.AddrFromIP(record.AAAA), FqdnToDomain(record.Hdr.Name), time.Duration(record.Hdr.Ttl)*time.Second)
				}
			}
		}
	}
	return response, nil
}

func (r *Router) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	var (
		responseAddrs []netip.Addr
		err           error
	)
	printResult := func() {
		if err == nil && len(responseAddrs) == 0 {
			err = E.New("empty result")
		}
		if err != nil {
			if errors.Is(err, ErrResponseRejectedCached) {
				r.logger.DebugContext(ctx, "response rejected for ", domain, " (cached)")
			} else if errors.Is(err, ErrResponseRejected) {
				r.logger.DebugContext(ctx, "response rejected for ", domain)
			} else {
				r.logger.ErrorContext(ctx, E.Cause(err, "lookup failed for ", domain))
			}
		}
		if err != nil {
			err = E.Cause(err, "lookup ", domain)
		}
	}
	r.logger.DebugContext(ctx, "lookup domain ", domain)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Destination = M.Socksaddr{}
	metadata.Domain = FqdnToDomain(domain)
	if options.Transport != nil {
		transport := options.Transport
		if legacyTransport, isLegacy := transport.(adapter.LegacyDNSTransport); isLegacy {
			if options.Strategy == C.DomainStrategyAsIS {
				options.Strategy = r.defaultDomainStrategy
			}
			if !options.ClientSubnet.IsValid() {
				options.ClientSubnet = legacyTransport.LegacyClientSubnet()
			}
		}
		if options.Strategy == C.DomainStrategyAsIS {
			options.Strategy = r.defaultDomainStrategy
		}
		// If the caller pinned a transport (e.g. DefaultDomainResolver = dns-direct),
		// honour any matching bypass_if_failed rules (such as proxyServerDomainDNSRules)
		// so a failing primary direct resolver still fails over to its fallback.
		hasFailoverRule := r.hasBypassRuleForTransport(ctx, transport.Tag())
		if !hasFailoverRule {
			responseAddrs, err = r.client.Lookup(ctx, transport, domain, options, nil)
		} else {
			if !r.isTransportInCooldown(transport.Tag(), time.Now()) {
				attemptTimeout := r.bypassAttemptTimeout
				if attemptTimeout <= 0 {
					attemptTimeout = defaultBypassAttemptTimeout
				}
				attemptCtx, attemptCancel := context.WithTimeout(ctx, attemptTimeout)
				responseAddrs, err = r.client.Lookup(attemptCtx, transport, domain, options, nil)
				attemptCancel()
				if err == nil && len(responseAddrs) > 0 {
					r.clearTransportFailure(transport.Tag())
					goto response
				}
				if ctx.Err() == nil {
					r.markTransportFailed(transport.Tag(), time.Now())
				}
			}
			// Fall through to rule-based failover when the pinned primary failed or is in cooldown.
			options.Transport = nil
		}
	}
	if options.Transport == nil {
		var (
			transport adapter.DNSTransport
			rule      adapter.DNSRule
			ruleIndex int
		)
		ruleIndex = -1
		for {
			dnsCtx := adapter.OverrideContext(ctx)
			dnsOptions := options
			transport, rule, ruleIndex = r.matchDNS(ctx, false, ruleIndex, true, &dnsOptions)
			if rule != nil {
				switch action := rule.Action().(type) {
				case *R.RuleActionReject:
					return nil, &R.RejectedError{Cause: action.Error(ctx)}
				case *R.RuleActionPredefined:
					if action.Rcode != mDNS.RcodeSuccess {
						err = RcodeError(action.Rcode)
					} else {
						for _, answer := range action.Answer {
							switch record := answer.(type) {
							case *mDNS.A:
								responseAddrs = append(responseAddrs, M.AddrFromIP(record.A))
							case *mDNS.AAAA:
								responseAddrs = append(responseAddrs, M.AddrFromIP(record.AAAA))
							}
						}
						responseAddrs = FilterBlocked(responseAddrs)

					}
					goto response
				}
			}
			var responseCheck func(responseAddrs []netip.Addr) bool
			if rule != nil && rule.WithAddressLimit() {
				responseCheck = func(responseAddrs []netip.Addr) bool {
					metadata.DestinationAddresses = responseAddrs
					return rule.MatchAddressLimit(metadata)
				}
			}
			if dnsOptions.Strategy == C.DomainStrategyAsIS {
				dnsOptions.Strategy = r.defaultDomainStrategy
			}
			bypassEligible := rule != nil && rule.BypassIfFailed() && ruleIndex != -1
			if bypassEligible && r.isTransportInCooldown(transport.Tag(), time.Now()) {
				r.logger.DebugContext(ctx, "skip ", transport.Tag(), " in cooldown for lookup ", domain)
				continue
			}
			attemptCtx := dnsCtx
			var attemptCancel context.CancelFunc
			if bypassEligible {
				attemptTimeout := r.bypassAttemptTimeout
				if attemptTimeout <= 0 {
					attemptTimeout = defaultBypassAttemptTimeout
				}
				attemptCtx, attemptCancel = context.WithTimeout(dnsCtx, attemptTimeout)
			}
			responseAddrs, err = r.client.Lookup(attemptCtx, transport, domain, dnsOptions, responseCheck)
			if attemptCancel != nil {
				attemptCancel()
			}
			if err != nil {
				rejected := errors.Is(err, ErrResponseRejected) || errors.Is(err, ErrResponseRejectedCached)
				if bypassEligible {
					if !rejected && ctx.Err() == nil {
						r.markTransportFailed(transport.Tag(), time.Now())
					}
					if ctx.Err() == nil {
						continue
					}
				}
				if responseCheck != nil && rejected {
					continue
				}
			} else if len(responseAddrs) == 0 && bypassEligible {
				if ctx.Err() == nil {
					r.markTransportFailed(transport.Tag(), time.Now())
					continue
				}
			} else if bypassEligible {
				r.clearTransportFailure(transport.Tag())
			}
			if responseCheck == nil || err == nil {
				break
			}
			printResult()
		}
	}
response:
	printResult()
	if len(responseAddrs) > 0 {
		r.logger.InfoContext(ctx, "lookup succeed for ", domain, ": ", strings.Join(F.MapToString(responseAddrs), " "))
	}
	return responseAddrs, err
}

func (r *Router) hasBypassRuleForTransport(ctx context.Context, transportTag string) bool {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		return false
	}
	for _, rule := range r.rules {
		if !rule.BypassIfFailed() {
			continue
		}
		if routeAction, ok := rule.Action().(*R.RuleActionDNSRoute); ok && routeAction.Server == transportTag {
			if rule.Match(metadata) {
				return true
			}
		}
	}
	return false
}

func isAddressQuery(message *mDNS.Msg) bool {
	for _, question := range message.Question {
		if question.Qtype == mDNS.TypeA || question.Qtype == mDNS.TypeAAAA || question.Qtype == mDNS.TypeHTTPS {
			return true
		}
	}
	return false
}

func (r *Router) ClearCache() {
	r.client.ClearCache()
	if r.platformInterface != nil {
		r.platformInterface.ClearDNSCache()
	}
}

func (r *Router) LookupReverseMapping(ip netip.Addr) (string, bool) {
	if r.dnsReverseMapping == nil {
		return "", false
	}
	domain, loaded := r.dnsReverseMapping.Get(ip)
	return domain, loaded
}

// ResetNetwork drops every cached answer and closes the cached transport
// sockets (UDP/h2/h3) after a network change. It deliberately does NOT call
// platformInterface.ClearDNSCache(): on iOS that path used to call
// setTunnelNetworkSettings(nil), which tears the tunnel down and makes the
// system re-assert the VPN connection. Resetting the sing-box caches is
// sufficient and side-effect free.
func (r *Router) ResetNetwork() {
	r.client.ClearCache()
	r.clearAllTransportFailures()
	for _, transport := range r.transport.Transports() {
		transport.Reset()
	}
	r.logger.Info("dns: reset network caches and transports")
}
