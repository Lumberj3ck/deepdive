package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var safeBelt = map[string]NS_RR{
	"a.root-servers.net.": {
		ip: net.ParseIP("198.41.0.4"),
		NS: dns.NS{
			Hdr: dns.RR_Header{
				Name:   ".",
				Rrtype: dns.TypeNS,
				Class:  dns.ClassINET,
			},
			Ns: "a.root-servers.net.",
		},
	},
	"b.root-servers.net.": {
		ip: net.ParseIP("199.9.14.201"),
		NS: dns.NS{
			Hdr: dns.RR_Header{
				Name:   ".",
				Rrtype: dns.TypeNS,
				Class:  dns.ClassINET,
			},
			Ns: "b.root-servers.net.",
		},
	},
	"c.root-servers.net.": {
		ip: net.ParseIP("192.33.4.12"),
		NS: dns.NS{
			Hdr: dns.RR_Header{
				Name:   ".",
				Rrtype: dns.TypeNS,
				Class:  dns.ClassINET,
			},
			Ns: "c.root-servers.net.",
		},
	},
}

func rootHintsForServer(address string) (map[string]NS_RR, error) {
	ip := net.ParseIP(address)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("root server must be an IPv4 address: %q", address)
	}

	const name = "a.root."
	return map[string]NS_RR{
		name: {
			ip: append(net.IP(nil), ip...),
			NS: dns.NS{
				Hdr: dns.RR_Header{
					Name:   ".",
					Rrtype: dns.TypeNS,
					Class:  dns.ClassINET,
				},
				Ns: name,
			},
		},
	}, nil
}

var notFoundErr = fmt.Errorf("Couldn't find any answers for given query")

type Resolver struct {
	logger       *slog.Logger
	Cache        *Cache
	History      *RequestHistory
	DomainPolicy *DomainPolicy
	Metrics      *resolverMetrics
	queryFn      func(context.Context, dns.Question, string) (*dns.Msg, error)
}

const (
	retries               = 2
	maxReferralIterations = 64
	maxResolveDepth       = 16
	maxParallelQueries    = 4
	maxAnswerCacheEntries = 10_000

	// Clients keep an answer for its TTL and can't be told to drop it, so
	// these TTLs, in seconds, bound how long a policy change takes to reach
	// them. The server's own cache keeps the original TTLs.
	blockedResponseTTL = 5
	maxClientTTL       = 30
)

var dataTruncatedErr = errors.New("Udp datagram truncated, retry with tcp")
var serverNoRespErr = fmt.Errorf("Server didn't respond after %d retries ", retries)

const udpNet = "udp"
const tcpNet = "tcp"

func NewResolver() *Resolver {
	return &Resolver{logger: slog.Default(), Cache: NewCache(), History: nil, DomainPolicy: nil}
}

func (r *Resolver) queryQ(ctx context.Context, q dns.Question, server string, net string) (*dns.Msg, error) {
	msg := new(dns.Msg)
	c := new(dns.Client)
	c.Net = net

	msg.Question = append(msg.Question, q)
	r.logger.Debug(q.String(), "To: ", server)

	r.logger.Info(fmt.Sprintf("Doing %s query to %s with %s", net, server, q.Name))
	if net == udpNet {
		msg.SetEdns0(1232, false)
		for range retries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			resp, err := r.exchangeUpstream(ctx, c, msg, server, net, q)

			if err != nil {
				r.logger.Warn("Got err during dns query request: ", "err", err)
				continue
			}

			if resp.Truncated {
				return &dns.Msg{}, dataTruncatedErr
			}

			return resp, nil
		}
	} else {
		resp, err := r.exchangeUpstream(ctx, c, msg, server, net, q)
		return resp, err
	}

	return &dns.Msg{}, serverNoRespErr
}

func (r *Resolver) exchangeUpstream(ctx context.Context, client *dns.Client, msg *dns.Msg, server, network string, q dns.Question) (*dns.Msg, error) {
	started := time.Now()
	if r.Metrics != nil {
		r.Metrics.upstreamInFlight.WithLabelValues(network).Inc()
		defer r.Metrics.upstreamInFlight.WithLabelValues(network).Dec()
	}
	resp, err := exchangeDNS(ctx, client, msg, server+":53")
	duration := time.Since(started)
	r.recordRequest("upstream", network, server, q, responseResult(resp, err), duration)
	if r.Metrics != nil {
		r.Metrics.upstreamQueries.WithLabelValues(network, upstreamResult(resp, err)).Inc()
		r.Metrics.upstreamDuration.WithLabelValues(network).Observe(duration.Seconds())
	}
	return resp, err
}

func exchangeDNS(ctx context.Context, client *dns.Client, msg *dns.Msg, address string) (*dns.Msg, error) {
	conn, err := client.DialContext(ctx, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		// ExchangeWithConnContext only applies deadlines; closing interrupts an active read immediately.
		_ = conn.Close()
	})
	defer stopCancel()

	resp, _, err := client.ExchangeWithConnContext(ctx, msg, conn)
	return resp, err
}

func (r *Resolver) recordRequest(direction, network, peer string, q dns.Question, result string, duration time.Duration) {
	if r.History == nil {
		return
	}
	qtype := dns.TypeToString[q.Qtype]
	if qtype == "" {
		qtype = strconv.Itoa(int(q.Qtype))
	}
	r.History.Add(RequestEvent{
		At:        time.Now(),
		Direction: direction,
		Network:   network,
		Peer:      peer,
		Name:      q.Name,
		QType:     qtype,
		Result:    result,
		Duration:  duration,
	})
}

func responseResult(resp *dns.Msg, err error) string {
	if err != nil {
		return err.Error()
	}
	if resp == nil {
		return "empty response"
	}
	result := dns.RcodeToString[resp.Rcode]
	if resp.Truncated {
		result += " (truncated)"
	}
	return result
}

// NS_RR.Hdr.Name -- is actuall ownership of this refference
type NS_RR struct {
	ip           net.IP
	ttlExpiresAt int64
	ipExpiresAt  int64
	dns.NS
}

func cloneNSRR(rr NS_RR) NS_RR {
	rr.ip = append(net.IP(nil), rr.ip...)
	return rr
}

func containsSoa(ns []dns.RR) bool {
	for _, rr := range ns {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

type Zone = string
type Cache struct {
	store       map[Zone]map[string]NS_RR
	mu          sync.RWMutex
	answerStore map[string]Answer
	answerMu    sync.Mutex
}

type Answer struct {
	ttl int64
	m   *dns.Msg
}

func canonicalDNSName(name string) (string, bool) {
	name = dns.CanonicalName(name)
	_, valid := dns.IsDomainName(name)
	return name, valid
}

func NewCache() *Cache {
	return &Cache{
		store:       make(map[Zone]map[string]NS_RR),
		mu:          sync.RWMutex{},
		answerMu:    sync.Mutex{},
		answerStore: make(map[string]Answer),
	}
}

func (c *Cache) PushZoneEntry(zone string, ns_names map[string]NS_RR) {
	zone, valid := canonicalDNSName(zone)
	if !valid {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	entries := make(map[string]NS_RR, len(ns_names))
	for name, rr := range ns_names {
		name, valid = canonicalDNSName(name)
		if !valid {
			continue
		}
		rr.Hdr.Name = zone
		rr.Ns, valid = canonicalDNSName(rr.Ns)
		if !valid {
			continue
		}
		entries[name] = cloneNSRR(rr)
	}
	c.store[zone] = entries
}

func (c *Cache) PushRREntry(zone string, ns_name string, ns_rr NS_RR) {
	zone, valid := canonicalDNSName(zone)
	if !valid {
		return
	}
	ns_name, valid = canonicalDNSName(ns_name)
	if !valid {
		return
	}
	ns_rr.Hdr.Name = zone
	ns_rr.Ns = ns_name
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.store[zone]; !ok {
		c.store[zone] = map[string]NS_RR{}
	}

	now := time.Now().Unix()
	if ns_rr.ttlExpiresAt == 0 && ns_rr.Hdr.Ttl > 0 {
		ns_rr.ttlExpiresAt = now + int64(ns_rr.Hdr.Ttl)
	}
	if ns_rr.ip != nil && ns_rr.ipExpiresAt == 0 && ns_rr.Hdr.Ttl > 0 {
		ns_rr.ipExpiresAt = now + int64(ns_rr.Hdr.Ttl)
	}
	c.store[zone][ns_name] = cloneNSRR(ns_rr)
}

func (c *Cache) PushAnswerMsg(queryKey string, msg *dns.Msg) {
	c.answerMu.Lock()
	defer c.answerMu.Unlock()
	var ansTtl uint32
	var set bool

	if msg == nil {
		return
	}

	for _, rr := range msg.Ns {
		if !set {
			ansTtl = rr.Header().Ttl
			set = true
		}
		if rr, ok := rr.(*dns.SOA); ok {
			ansTtl = min(ansTtl, min(rr.Header().Ttl, rr.Minttl))
		}
		ansTtl = min(ansTtl, rr.Header().Ttl)
	}

	for _, rr := range msg.Extra {
		if _, ok := rr.(*dns.OPT); ok {
			continue
		}
		if !set {
			ansTtl = rr.Header().Ttl
			set = true
			continue
		}
		ansTtl = min(ansTtl, rr.Header().Ttl)
	}

	for _, rr := range msg.Answer {
		if !set {
			ansTtl = rr.Header().Ttl
			set = true
			continue
		}
		ansTtl = min(ansTtl, rr.Header().Ttl)
	}
	if !set || ansTtl == 0 {
		return
	}

	now := time.Now().Unix()
	if _, exists := c.answerStore[queryKey]; !exists && len(c.answerStore) >= maxAnswerCacheEntries {
		var evictKey string
		var evictExpiresAt int64
		foundEviction := false
		for key, answer := range c.answerStore {
			if answer.ttl <= now {
				delete(c.answerStore, key)
				continue
			}
			if !foundEviction || answer.ttl < evictExpiresAt || answer.ttl == evictExpiresAt && key < evictKey {
				evictKey = key
				evictExpiresAt = answer.ttl
				foundEviction = true
			}
		}
		if len(c.answerStore) >= maxAnswerCacheEntries && foundEviction {
			delete(c.answerStore, evictKey)
		}
	}

	c.answerStore[queryKey] = Answer{
		now + int64(ansTtl),
		msg.Copy(),
	}
}

func (c *Cache) GetAnswer(msg *dns.Msg) (*dns.Msg, bool) {
	c.answerMu.Lock()
	defer c.answerMu.Unlock()
	if len(msg.Question) == 0 {
		return nil, false
	}
	q := msg.Question[0].String()
	ret, ok := c.answerStore[q]
	t := time.Now().Unix()

	if ok {
		cached := ret.m.Copy()
		if t >= ret.ttl {
			delete(c.answerStore, q)
			return nil, false
		}

		for _, rr := range cached.Answer {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl := ret.ttl - t
				rr.Header().Ttl = uint32(max(int64(0), ttl))
			}
		}
		var extr []dns.RR
		for _, rr := range cached.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl := ret.ttl - t
				rr.Header().Ttl = uint32(max(int64(0), ttl))
				extr = append(extr, rr)
			}
		}
		cached.Extra = extr
		for _, rr := range cached.Ns {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl := ret.ttl - t
				rr.Header().Ttl = uint32(max(int64(0), ttl))
			}
		}
		return cached, ok
	} else {
		return nil, false
	}
}

func (c *Cache) answerEntryCount() int {
	c.answerMu.Lock()
	defer c.answerMu.Unlock()

	now := time.Now().Unix()
	count := 0
	for key, answer := range c.answerStore {
		if answer.ttl <= now {
			delete(c.answerStore, key)
			continue
		}
		count++
	}
	return count
}

func (c *Cache) delegationEntryCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now().Unix()
	count := 0
	for zone := range c.store {
		c.removeExpiredLocked(zone, now)
		count += len(c.store[zone])
	}
	return count
}

func (c *Cache) GetZoneRR(zone string) (map[string]NS_RR, bool) {
	zone = dns.CanonicalName(zone)
	c.mu.Lock()
	defer c.mu.Unlock()

	z, ok := c.store[zone]
	if !ok {
		return nil, false
	}

	c.removeExpiredLocked(zone, time.Now().Unix())
	z, ok = c.store[zone]
	if !ok {
		return nil, false
	}

	entries := make(map[string]NS_RR, len(z))
	for name, rr := range z {
		entries[name] = cloneNSRR(rr)
	}
	return entries, true
}

func (c *Cache) GetNsRR(zone string, ns_name string) (NS_RR, bool) {
	zone = dns.CanonicalName(zone)
	ns_name = dns.CanonicalName(ns_name)
	c.mu.Lock()
	defer c.mu.Unlock()

	c.removeExpiredLocked(zone, time.Now().Unix())

	z, ok := c.store[zone]
	if !ok {
		return NS_RR{}, false
	}

	nsrr, ok := z[ns_name]
	return cloneNSRR(nsrr), ok
}

func (c *Cache) CleanEntry(zone string, ns_name string) error {
	zone = dns.CanonicalName(zone)
	ns_name = dns.CanonicalName(ns_name)
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.store[zone]; !ok {
		return fmt.Errorf("zone to clean doesn't exist")
	}

	delete(c.store[zone], ns_name)
	if len(c.store[zone]) == 0 {
		delete(c.store, zone)
	}
	return nil
}

func (c *Cache) removeZoneIfNoEndpoints(zone string) bool {
	zone = dns.CanonicalName(zone)
	c.mu.Lock()
	defer c.mu.Unlock()
	entries, exists := c.store[zone]
	if !exists {
		return true
	}
	for _, rr := range entries {
		if rr.ip != nil {
			return false
		}
	}
	delete(c.store, zone)
	return true
}

func (c *Cache) updateNsAddress(zone string, ns_name string, ip net.IP, ttl uint32) bool {
	zone = dns.CanonicalName(zone)
	ns_name = dns.CanonicalName(ns_name)
	c.mu.Lock()
	defer c.mu.Unlock()

	entries, ok := c.store[zone]
	if !ok {
		return false
	}

	rr, ok := entries[ns_name]
	if !ok {
		return false
	}

	rr.ip = append(net.IP(nil), ip...)
	rr.ipExpiresAt = time.Now().Unix() + int64(ttl)
	entries[ns_name] = rr
	return true
}

func (c *Cache) getClosestZone(name string) string {
	name, valid := canonicalDNSName(name)
	if !valid {
		return "."
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	var clossestZone string
	var currMatch int
	now := time.Now().Unix()

	for zone := range c.store {
		c.removeExpiredLocked(zone, now)
		if _, ok := c.store[zone]; !ok {
			continue
		}

		m := dns.CompareDomainName(zone, name)
		if dns.IsSubDomain(zone, name) && m >= currMatch {
			clossestZone = zone
			currMatch = m
		}
	}

	if len(clossestZone) == 0 {
		clossestZone = "."
	}
	return clossestZone
}

func (c *Cache) removeExpiredLocked(zone string, now int64) {
	entries, ok := c.store[zone]
	if !ok {
		return
	}

	hadEntries := len(entries) > 0
	for name, rr := range entries {
		if rr.ttlExpiresAt != 0 && rr.ttlExpiresAt <= now {
			delete(entries, name)
			continue
		}

		if rr.ip != nil && rr.ipExpiresAt != 0 && rr.ipExpiresAt <= now {
			rr.ip = nil
			rr.ipExpiresAt = 0
			entries[name] = rr
		}
	}

	if hadEntries && len(entries) == 0 {
		delete(c.store, zone)
	}
}

type Delegation struct {
	servers []NS_RR
}

func newDelegation(servers []NS_RR) *Delegation {
	return &Delegation{
		servers: servers,
	}
}

var ErrNoKnownNsEndpoint = fmt.Errorf("No, known ns endpoints available.")
var ErrNoNsRefferences = fmt.Errorf("All Ns refferences visited")
var ErrServerNotReachable = fmt.Errorf("Server not reachable")
var ErrReferralLimitExceeded = fmt.Errorf("referral iteration limit exceeded")
var ErrResolveDepthExceeded = fmt.Errorf("resolution depth limit exceeded")

func (r *Resolver) GetNextServer(zone string, servers map[string]NS_RR, visited map[string]bool) (net.IP, string, error) {
	var serverIP net.IP
	var nsDomainName string
	for domainName, server_RR := range servers {
		if visited[domainName] {
			continue
		}
		if server_RR.ip != nil {
			serverIP = server_RR.ip
			nsDomainName = domainName
			break
		}
	}

	if serverIP != nil {
		return serverIP, nsDomainName, nil
	}

	for domainName, server_RR := range servers {
		if visited[domainName] {
			continue
		}

		if server_RR.ip == nil {
			return nil, server_RR.Ns, ErrNoKnownNsEndpoint
		}
	}
	return nil, "", ErrNoNsRefferences
}

func (r *Resolver) queryQWithRetry(ctx context.Context, q dns.Question, serverIP string) (*dns.Msg, error) {
	if r.queryFn != nil {
		return r.queryFn(ctx, q, serverIP)
	}

	resp, err := r.queryQ(ctx, q, serverIP, udpNet)
	r.logger.Info("Received after udp", "err", err)

	if errors.Is(err, dataTruncatedErr) || errors.Is(err, serverNoRespErr) {
		resp, err = r.queryQ(ctx, q, serverIP, tcpNet)

		if err != nil {
			// Grab next nameserver refference if available
			return nil, ErrServerNotReachable
		}
	}
	return resp, err
}

type nameServerEndpoint struct {
	name string
	ip   net.IP
}

type nameServerQueryResult struct {
	name string
	resp *dns.Msg
	err  error
}

func (r *Resolver) queryNameServers(ctx context.Context, q dns.Question, endpoints []nameServerEndpoint) (<-chan nameServerQueryResult, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	results := make(chan nameServerQueryResult, len(endpoints))
	jobs := make(chan nameServerEndpoint, len(endpoints))
	for _, endpoint := range endpoints {
		jobs <- endpoint
	}
	close(jobs)

	workerCount := min(len(endpoints), maxParallelQueries)
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case endpoint, ok := <-jobs:
					if !ok {
						return
					}
					resp, err := r.queryQWithRetry(ctx, q, endpoint.ip.String())
					select {
					case results <- nameServerQueryResult{name: endpoint.name, resp: resp, err: err}:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	go func() {
		workers.Wait()
		close(results)
	}()
	return results, cancel
}

func (r *Resolver) handleRefferences(q dns.Question, depth int) (*dns.Msg, error) {
	return r.handleRefferencesContext(context.Background(), q, depth)
}

func (r *Resolver) handleRefferencesContext(ctx context.Context, q dns.Question, depth int) (*dns.Msg, error) {
	zone := r.Cache.getClosestZone(q.Name)

	if zone == "." {
		r.Cache.PushZoneEntry(".", safeBelt)
	}

	var visited = make(map[string]bool)
	r.logger.Debug("Got closest zone", "zone", zone)
	servers, _ := r.Cache.GetZoneRR(zone)

	for range maxReferralIterations {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		endpoints := make([]nameServerEndpoint, 0, len(servers))
		unresolved := make([]string, 0, len(servers))
		for name, server := range servers {
			if visited[name] {
				continue
			}
			if server.ip == nil {
				unresolved = append(unresolved, name)
				continue
			}
			visited[name] = true
			endpoints = append(endpoints, nameServerEndpoint{name: name, ip: append(net.IP(nil), server.ip...)})
		}

		if len(endpoints) == 0 {
			if len(unresolved) == 0 {
				return nil, fmt.Errorf("Failed to resolve NS refferences")
			}

			nsName := unresolved[0]
			// Break circular in-bailiwick lookups by forcing the address lookup through the parent zone.
			// for example cache:
			// zone cvut.cz
			// ns 	ns.cvut.cz
			// ip 	none
			// Try to resolve cvut.cz, figure that we need to resolve ns.cvut.cz, it is fine up to moment
			// when they have shared cache and ns.cvut.cz tries to ask closest zone which is again cvut.cz
			if dns.IsSubDomain(dns.CanonicalName(zone), dns.CanonicalName(nsName)) && !r.Cache.removeZoneIfNoEndpoints(zone) {
				visited[nsName] = true
				servers, _ = r.Cache.GetZoneRR(zone)
				continue
			}

			resp, err := r.resolveQContext(ctx, dns.Question{Name: nsName, Qtype: dns.TypeA, Qclass: dns.ClassINET}, depth+1)
			if err != nil {
				r.logger.Warn("Got err during resolve of NS: ", "ns", nsName, "err", err)
				visited[nsName] = true
				continue
			}
			if resp == nil {
				visited[nsName] = true
				continue
			}

			for _, rr := range resp.Answer {
				a, ok := rr.(*dns.A)
				if !ok {
					continue
				}
				server := servers[nsName]
				server.ip = append(net.IP(nil), a.A...)
				server.ipExpiresAt = time.Now().Unix() + int64(a.Hdr.Ttl)
				servers[nsName] = server
				r.Cache.updateNsAddress(zone, nsName, a.A, a.Hdr.Ttl)
			}
			if servers[nsName].ip == nil {
				visited[nsName] = true
			}
			continue
		}

		results, cancel := r.queryNameServers(ctx, q, endpoints)
		for result := range results {
			if result.err != nil {
				if !errors.Is(result.err, context.Canceled) {
					r.logger.Info("Skipping server, because of the err", "server", result.name, "err", result.err)
				}
				continue
			}
			resp := result.resp
			if resp == nil {
				continue
			}
			if resp.Rcode == dns.RcodeNameError && resp.Authoritative {
				cancel()
				return resp, nil
			}

			if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
				r.logger.Debug("Found response answer", "resp", resp)
				cancel()
				return resp, nil
			}

			// NODATA means the name exists, but the requested record type does not.
			if resp.Rcode == dns.RcodeSuccess && resp.Authoritative && containsSoa(resp.Ns) {
				cancel()
				return resp, nil
			}

			gluedRefferences := map[string]NS_RR{}
			for _, extr := range resp.Extra {
				extraRR, ok := extr.(*dns.A)
				if !ok {
					continue
				}

				extraName := dns.CanonicalName(extr.Header().Name)
				for _, rr := range resp.Ns {
					nsRR, ok := rr.(*dns.NS)
					if !ok {
						continue
					}

					nsName := dns.CanonicalName(nsRR.Ns)
					zoneName := dns.CanonicalName(nsRR.Hdr.Name)
					if nsName == extraName {
						ns := *nsRR
						ns.Hdr.Name = zoneName
						ns.Ns = nsName
						gluedRefferences[nsName] = NS_RR{
							NS:          ns,
							ip:          append(net.IP(nil), extraRR.A...),
							ipExpiresAt: time.Now().Unix() + int64(extraRR.Hdr.Ttl),
						}
					}
				}
			}

			isReferral := false
			for _, rr := range resp.Ns {
				nsRR, ok := rr.(*dns.NS)
				if !ok {
					continue
				}
				isReferral = true

				zoneName := dns.CanonicalName(nsRR.Header().Name)
				nsName := dns.CanonicalName(nsRR.Ns)
				cachedNsRR, exists := r.Cache.GetNsRR(zoneName, nsName)
				// maybe update it
				if exists && cachedNsRR.ip != nil {
					continue
				}

				cached := gluedRefferences[nsName]
				if cached.Ns == "" {
					ns := *nsRR
					ns.Hdr.Name = zoneName
					ns.Ns = nsName
					cached = NS_RR{NS: ns}
				}
				r.Cache.PushRREntry(zoneName, nsName, cached)
			}
			if isReferral && r.Metrics != nil {
				r.Metrics.resolutionSteps.WithLabelValues("referral").Inc()
			}

			nextZone := r.Cache.getClosestZone(q.Name)
			// figured that nextZone is not current, meaning that cache should be released
			if nextZone != zone {
				// Nameservers may legitimately serve both parent and child zones.
				visited = make(map[string]bool)
				zone = nextZone
				servers, _ = r.Cache.GetZoneRR(zone)
				cancel()
				break
			}
			// if the same server manages parrent and child keep cache and only update servers
			servers, _ = r.Cache.GetZoneRR(zone)
		}
		cancel()
	}

	return nil, ErrReferralLimitExceeded
}

func (r *Resolver) resolveQ(q dns.Question, depth int) (*dns.Msg, error) {
	queryCacheKey := q.String()
	resp, err := r.resolveQContext(context.Background(), q, depth)

	if err == nil {
		r.Cache.PushAnswerMsg(queryCacheKey, resp)
	}
	return resp, err
}

func (r *Resolver) resolveQContext(ctx context.Context, q dns.Question, depth int) (*dns.Msg, error) {
	if depth >= maxResolveDepth {
		return nil, ErrResolveDepthExceeded
	}

	answer := make([]dns.RR, 0, 10)
	visitedAliases := make(map[string]bool)
	for range 20 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := r.handleRefferencesContext(ctx, q, depth)

		if err != nil {
			return nil, err
		}
		r.logger.Debug("Referral resolution completed", "resp", resp)
		// went for cname resolution, had negative rcode gotta copy at least what we have already resolved
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
			resp.Answer = append(answer, resp.Answer...)
			return resp, nil
		}

		//analyze results
		answer = append(answer, resp.Answer...)

		if q.Qtype == dns.TypeCNAME {
			return resp, nil
		}

		var cnameTarget string
		for _, rr := range resp.Answer {
			if rr.Header().Rrtype == q.Qtype {
				resp.Answer = answer
				return resp, nil
			}
			if cname, ok := rr.(*dns.CNAME); ok && dns.CanonicalName(cname.Hdr.Name) == dns.CanonicalName(q.Name) {
				cnameTarget = dns.CanonicalName(cname.Target)
			}
		}
		if cnameTarget != "" {
			if visitedAliases[cnameTarget] {
				return nil, notFoundErr
			}
			visitedAliases[cnameTarget] = true
			if r.Metrics != nil {
				r.Metrics.resolutionSteps.WithLabelValues("cname").Inc()
			}
			q.Name = cnameTarget
			r.logger.Debug("Resolving CNAME", "target", q.Name)
			continue
		}
		resp.Answer = answer
		return resp, nil
	}

	return nil, notFoundErr
}

func (r *Resolver) handleAll(w dns.ResponseWriter, m *dns.Msg) {
	started := time.Now()
	network := metricNetwork(w.RemoteAddr().Network())
	if r.Metrics != nil {
		r.Metrics.clientInFlight.WithLabelValues(network).Inc()
		defer r.Metrics.clientInFlight.WithLabelValues(network).Dec()
	}

	msg := new(dns.Msg)
	msg.SetReply(m)
	msg.RecursionAvailable = true
	qtype := uint16(0)
	source := "invalid"
	allowed := false
	var allowedUntil time.Time

	if len(m.Question) != 1 {
		msg.Rcode = dns.RcodeFormatError
	} else {
		q := m.Question[0]
		qtype = q.Qtype
		allowed, allowedUntil = r.checkDomain(q.Name, started)
		if !allowed {
			source = "policy"
			r.setBlocked(msg, q, network)
			r.recordRequest("client", w.RemoteAddr().Network(), w.RemoteAddr().String(), q, dns.RcodeToString[dns.RcodeNameError], time.Since(started))
		} else if cachedAns, ok := r.Cache.GetAnswer(msg); ok {
			source = "cache"
			if r.Metrics != nil {
				r.Metrics.answerCacheLookups.WithLabelValues("hit").Inc()
			}
			slog.Info("Got direct from cache")
			msg.Answer = append(msg.Answer, cachedAns.Answer...)
			msg.Rcode = cachedAns.Rcode
			msg.Ns = cachedAns.Ns
			msg.Extra = cachedAns.Extra
			r.recordRequest("client", w.RemoteAddr().Network(), w.RemoteAddr().String(), q, dns.RcodeToString[msg.Rcode], time.Since(started))
		} else {
			source = "recursion"
			if r.Metrics != nil {
				r.Metrics.answerCacheLookups.WithLabelValues("miss").Inc()
			}
			resp, err := r.resolveQ(q, 0)
			// Recursion can take seconds, so the policy may have changed or a
			// temporary allowance may have ended since the first check.
			allowed, allowedUntil = r.checkDomain(q.Name, time.Now())
			result := dns.RcodeToString[dns.RcodeServerFailure]
			if !allowed {
				source = "policy"
				r.setBlocked(msg, q, network)
				result = dns.RcodeToString[dns.RcodeNameError]
			} else if err != nil {
				source = "error"
				msg.Rcode = dns.RcodeServerFailure
				slog.Error("Got err during resolve: ", "err", err)
				if r.Metrics != nil {
					r.Metrics.resolutionErrors.WithLabelValues(resolutionErrorReason(err)).Inc()
				}
			} else {
				msg.Rcode = resp.Rcode
				msg.Answer = append(msg.Answer, resp.Answer...)
				msg.Ns = append(msg.Ns, resp.Ns...)
				for _, rr := range resp.Extra {
					if rr.Header().Rrtype != dns.TypeOPT {
						msg.Extra = append(msg.Extra, rr)
					}
				}
				result = dns.RcodeToString[resp.Rcode]
			}
			r.recordRequest("client", w.RemoteAddr().Network(), w.RemoteAddr().String(), q, result, time.Since(started))
		}
	}

	if allowed {
		maxTTL := clientTTL(allowedUntil, time.Now())
		msg.Answer = capTTL(msg.Answer, maxTTL)
		msg.Ns = capTTL(msg.Ns, maxTTL)
		msg.Extra = capTTL(msg.Extra, maxTTL)
	}

	size := uint16(dns.MinMsgSize)
	if opt := m.IsEdns0(); opt != nil {
		size = max(size, opt.UDPSize())
		msg.SetEdns0(size, false)
	}
	if w.RemoteAddr().Network() == "udp" {
		msg.Truncate(int(size))
	}
	if msg.Truncated && r.Metrics != nil {
		r.Metrics.clientTruncated.WithLabelValues(network).Inc()
	}
	r.Metrics.observeClient(network, qtype, msg.Rcode, source, started, msg.Len())
	if err := w.WriteMsg(msg); err != nil {
		slog.Error("WriteMsg failed: ", "err: ", err)
	}
}

// setBlocked turns msg into the NXDOMAIN reply for a domain the policy blocks.
func (r *Resolver) setBlocked(msg *dns.Msg, q dns.Question, network string) {
	msg.Rcode = dns.RcodeNameError
	msg.Ns = append(msg.Ns, &dns.SOA{
		Hdr:     dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: blockedResponseTTL},
		Ns:      "ns.deepdive.invalid.",
		Mbox:    "hostmaster.deepdive.invalid.",
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  blockedResponseTTL,
	})
	if r.Metrics != nil {
		r.Metrics.policyBlockedQueries.WithLabelValues(network, metricQType(q.Qtype)).Inc()
	}
}

// clientTTL returns the longest TTL an allowed answer may have at now. A
// domain that is only allowed until some time must not outlive that in client
// caches; until is zero when the domain isn't blocked at all.
func clientTTL(until, now time.Time) uint32 {
	if until.IsZero() {
		return maxClientTTL
	}
	// Clamp before converting: a negative float would wrap to a huge TTL.
	remaining := math.Ceil(until.Sub(now).Seconds())
	return uint32(min(max(remaining, 0), maxClientTTL))
}

func (r *Resolver) checkDomain(domain string, now time.Time) (bool, time.Time) {
	if r.DomainPolicy == nil {
		return true, time.Time{}
	}
	return r.DomainPolicy.Check(domain, now)
}

// capTTL returns rrs with every TTL above maxTTL lowered to it. Records are
// copied, never modified, because they may be shared with the cache.
func capTTL(rrs []dns.RR, maxTTL uint32) []dns.RR {
	if len(rrs) == 0 {
		return rrs
	}
	capped := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeOPT && rr.Header().Ttl > maxTTL {
			rr = dns.Copy(rr)
			rr.Header().Ttl = maxTTL
		}
		capped[i] = rr
	}
	return capped
}
