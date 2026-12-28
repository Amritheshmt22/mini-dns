package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// RootServers holds the IPv4 addresses of a few of the thirteen root name
// servers. A resolver needs nothing else to start: every name on the internet
// can be reached from here by following referrals down the tree.
var RootServers = []string{
	"198.41.0.4",    // a.root-servers.net
	"192.33.4.12",   // c.root-servers.net
	"199.7.91.13",   // d.root-servers.net
	"192.5.5.241",   // f.root-servers.net
	"192.58.128.30", // j.root-servers.net
}

var (
	ErrNXDomain   = errors.New("name does not exist")
	ErrNoData     = errors.New("name exists but has no records of that type")
	ErrNoReferral = errors.New("server sent neither an answer nor a referral")
)

// DNSError names the query that failed.
type DNSError struct {
	Name string
	Type Type
	Err  error
}

func (e *DNSError) Error() string { return fmt.Sprintf("%s %s: %v", FQDN(e.Name), e.Type, e.Err) }
func (e *DNSError) Unwrap() error { return e.Err }

// Hop is one step of an iterative lookup, recorded so the resolution can be
// printed as a chain instead of a black box.
type Hop struct {
	Step    int
	Server  string
	Zone    string
	Kind    string
	Detail  string
	Elapsed time.Duration
}

// Result is a finished lookup.
type Result struct {
	Name      string
	Type      Type
	Records   []RR
	Chain     []RR
	Hops      []Hop
	Queries   int
	FromCache bool
	Truncated bool
	Elapsed   time.Duration
}

// Resolver performs iterative lookups. The zero value works: it uses
// RootServers, a five second timeout, and no cache.
type Resolver struct {
	Roots      []string
	Timeout    time.Duration
	Cache      *Cache
	Trace      io.Writer
	MaxSteps   int
	Port       int // port for servers named without one; zero means 53
	queries    int64
	tcpRetries int64
}

func (r *Resolver) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return 5 * time.Second
}

func (r *Resolver) roots() []string {
	if len(r.Roots) > 0 {
		return r.Roots
	}
	return RootServers
}

func (r *Resolver) maxSteps() int {
	if r.MaxSteps > 0 {
		return r.MaxSteps
	}
	return 24
}

func randomID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}

// exchange sends one message and reads one reply.
func (r *Resolver) exchange(server string, m *Message, useTCP bool) (*Message, error) {
	network := "udp"
	if useTCP {
		network = "tcp"
	}
	d := net.Dialer{Timeout: r.timeout()}
	conn, err := d.Dial(network, serverAddr(server, r.port()))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(r.timeout())); err != nil {
		return nil, err
	}
	pkt, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if !useTCP {
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return UnpackMessage(buf[:n])
	}
	// DNS over TCP frames each message with a two byte length prefix.
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed, uint16(len(pkt)))
	copy(framed[2:], pkt)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return UnpackMessage(resp)
}

// queryAny asks each server in turn until one gives a usable reply. Servers
// that time out, refuse, or fail are skipped, which is what makes a resolver
// survive one dead root server.
func (r *Resolver) queryAny(servers []string, name string, t Type, rd bool) (*Message, string, error) {
	var lastErr error
	for _, server := range servers {
		m := NewQuery(name, t, rd)
		var resp *Message
		var err error
		// One retry per server: UDP loses packets, and a single lost reply
		// should not fail a lookup when the name has only one name server.
		for attempt := 0; attempt < 2; attempt++ {
			atomic.AddInt64(&r.queries, 1)
			resp, err = r.exchange(server, m, false)
			if err == nil {
				break
			}
		}
		if err != nil {
			lastErr = fmt.Errorf("asking %s: %w", server, err)
			continue
		}
		if resp.Header.ID != m.Header.ID {
			lastErr = fmt.Errorf("asking %s: reply id %d does not match query id %d", server, resp.Header.ID, m.Header.ID)
			continue
		}
		if resp.Header.Rcode == RcodeServFail || resp.Header.Rcode == RcodeRefused || resp.Header.Rcode == RcodeFormErr {
			lastErr = fmt.Errorf("asking %s: %s", server, RcodeString(resp.Header.Rcode))
			continue
		}
		return resp, server, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no servers to ask")
	}
	return nil, "", lastErr
}

func (r *Resolver) port() int {
	if r.Port > 0 {
		return r.Port
	}
	return 53
}

// serverAddr turns "8.8.8.8" into "8.8.8.8:53" and leaves "127.0.0.1:5353"
// alone, so tests can point the resolver at a server on another port.
func serverAddr(server string, port int) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, strconv.Itoa(port))
}

func isSubdomain(name, zone string) bool {
	if zone == "" {
		return true
	}
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// recordsFor returns the records in a section whose owner is name and whose
// type matches, which is how a direct answer is picked out of a reply.
func recordsFor(section []RR, name string, t Type) []RR {
	var out []RR
	for _, rr := range section {
		if Canonical(rr.Name) == name && rr.Type == t {
			out = append(out, rr)
		}
	}
	return out
}

func findSOA(section []RR) *RDataSOA {
	for _, rr := range section {
		if rr.Type == TypeSOA {
			if soa, ok := rr.Data.(RDataSOA); ok {
				return &soa
			}
		}
	}
	return nil
}

// negativeTTL is how long a "does not exist" answer may be cached: the SOA
// minimum, capped by the SOA record's own TTL.
func negativeTTL(resp *Message) uint32 {
	soa := findSOA(resp.Authority)
	if soa == nil {
		return 60
	}
	ttl := soa.Minimum
	for _, rr := range resp.Authority {
		if rr.Type == TypeSOA && rr.TTL < ttl {
			ttl = rr.TTL
		}
	}
	if ttl > 10800 {
		ttl = 10800
	}
	return ttl
}

// Resolve looks a name up from the root servers, following referrals.
func (r *Resolver) Resolve(name string, t Type) (*Result, error) {
	start := time.Now()
	qname := Canonical(name)
	res := &Result{Name: qname, Type: t}

	if r.Cache != nil {
		if rrs, negErr, ok := r.Cache.Get(qname, t); ok {
			res.FromCache = true
			res.Elapsed = time.Since(start)
			if negErr != nil {
				return res, &DNSError{Name: qname, Type: t, Err: negErr}
			}
			res.Records = rrs
			return res, nil
		}
	}

	records, hops, err := r.walk(qname, t, 0)
	// A CNAME is followed by a second walk, so the steps arrive in order but
	// each walk numbers its own; renumber them as one chain.
	for i := range hops {
		hops[i].Step = i + 1
	}
	res.Hops = hops
	res.Records = records
	res.Queries = int(atomic.LoadInt64(&r.queries))
	res.Truncated = atomic.LoadInt64(&r.tcpRetries) > 0
	res.Elapsed = time.Since(start)
	if err != nil {
		return res, err
	}
	if r.Cache != nil {
		var direct []RR
		for _, rr := range records {
			if rr.Type == t {
				direct = append(direct, rr)
			}
		}
		if len(direct) > 0 {
			r.Cache.Put(qname, t, direct, 60)
		}
	}
	return res, nil
}

// walk asks servers down the delegation chain until the answer appears. depth
// counts how many CNAMEs and NS lookups deep this call is, which keeps a
// hostile or broken zone from recursing forever.
func (r *Resolver) walk(name string, t Type, depth int) ([]RR, []Hop, error) {
	if depth > 8 {
		return nil, nil, &DNSError{Name: name, Type: t, Err: errors.New("lookup nested more than 8 levels deep")}
	}
	servers := append([]string{}, r.roots()...)
	zone := ""
	seen := make(map[string]bool)
	var hops []Hop

	for step := 0; step < r.maxSteps(); step++ {
		key := zone + "|" + strings.Join(servers, ",")
		if seen[key] {
			return nil, hops, &DNSError{Name: name, Type: t, Err: fmt.Errorf("delegation loop, came back to %q", FQDN(zone))}
		}
		seen[key] = true

		t0 := time.Now()
		resp, server, err := r.queryAny(servers, name, t, false)
		if err != nil {
			return nil, hops, &DNSError{Name: name, Type: t, Err: err}
		}
		elapsed := time.Since(t0)

		if resp.Header.Truncated {
			atomic.AddInt64(&r.tcpRetries, 1)
			atomic.AddInt64(&r.queries, 1)
			resp, err = r.exchange(server, NewQuery(name, t, false), true)
			if err != nil {
				return nil, hops, &DNSError{Name: name, Type: t, Err: fmt.Errorf("reply was truncated and the TCP retry failed: %w", err)}
			}
			elapsed = time.Since(t0)
		}

		if resp.Header.Rcode == RcodeNXDomain {
			hops = append(hops, Hop{Step: len(hops) + 1, Server: server, Zone: FQDN(zone), Kind: "nxdomain", Detail: FQDN(name) + " does not exist", Elapsed: elapsed})
			if r.Cache != nil {
				r.Cache.PutNegative(name, t, ErrNXDomain, negativeTTL(resp))
			}
			return nil, hops, &DNSError{Name: name, Type: t, Err: ErrNXDomain}
		}

		direct := recordsFor(resp.Answers, name, t)
		var cname *RR
		if t != TypeCNAME {
			for i := range resp.Answers {
				if Canonical(resp.Answers[i].Name) == name && resp.Answers[i].Type == TypeCNAME {
					cname = &resp.Answers[i]
					break
				}
			}
		}

		if cname != nil && len(direct) == 0 {
			named, ok := cname.Data.(RDataName)
			if !ok {
				return nil, hops, &DNSError{Name: name, Type: t, Err: errors.New("CNAME record with no target name")}
			}
			target := Canonical(named.Target)
			hops = append(hops, Hop{Step: len(hops) + 1, Server: server, Zone: FQDN(zone), Kind: "cname", Detail: fmt.Sprintf("%s is an alias for %s", FQDN(name), FQDN(target)), Elapsed: elapsed})
			if r.Cache != nil {
				r.Cache.Put(name, TypeCNAME, []RR{*cname}, 60)
			}
			// Many servers already include the target's records in the same
			// answer; use them and skip a second walk.
			if inMessage := recordsFor(resp.Answers, target, t); len(inMessage) > 0 {
				return append([]RR{*cname}, inMessage...), hops, nil
			}
			rest, subHops, err := r.walk(target, t, depth+1)
			hops = append(hops, subHops...)
			if err != nil {
				return nil, hops, err
			}
			return append([]RR{*cname}, rest...), hops, nil
		}

		if len(direct) > 0 {
			hops = append(hops, Hop{Step: len(hops) + 1, Server: server, Zone: FQDN(zone), Kind: "answer", Detail: fmt.Sprintf("%d %s record(s)", len(direct), t), Elapsed: elapsed})
			return direct, hops, nil
		}

		nextZone, nextServers, ok, err := r.followReferral(resp, name, zone, depth)
		if err != nil {
			return nil, hops, &DNSError{Name: name, Type: t, Err: err}
		}
		if ok {
			hops = append(hops, Hop{Step: len(hops) + 1, Server: server, Zone: FQDN(zone), Kind: "referral", Detail: fmt.Sprintf("delegated %s to %s (%d server(s))", FQDN(nextZone), shortList(nextServers), len(nextServers)), Elapsed: elapsed})
			zone, servers = nextZone, nextServers
			continue
		}

		if soa := findSOA(resp.Authority); soa != nil {
			hops = append(hops, Hop{Step: len(hops) + 1, Server: server, Zone: FQDN(zone), Kind: "nodata", Detail: FQDN(name) + " exists but has no " + t.String() + " records", Elapsed: elapsed})
			if r.Cache != nil {
				r.Cache.PutNegative(name, t, ErrNoData, negativeTTL(resp))
			}
			return nil, hops, &DNSError{Name: name, Type: t, Err: ErrNoData}
		}

		return nil, hops, &DNSError{Name: name, Type: t, Err: ErrNoReferral}
	}
	return nil, hops, &DNSError{Name: name, Type: t, Err: errors.New("gave up after too many steps")}
}

func shortList(servers []string) string {
	if len(servers) <= 2 {
		return strings.Join(servers, ", ")
	}
	return strings.Join(servers[:2], ", ") + ", ..."
}

// followReferral reads a delegation out of the authority section and turns it
// into the next set of servers to ask. Glue records save a second lookup; when
// a zone omits them (which is common for name servers outside the parent zone)
// the name server names are resolved first.
func (r *Resolver) followReferral(resp *Message, qname, curZone string, depth int) (zone string, servers []string, ok bool, err error) {
	var bestLabels = -1
	var nsNames []string
	for _, rr := range resp.Authority {
		if rr.Type != TypeNS {
			continue
		}
		owner := Canonical(rr.Name)
		if !isSubdomain(qname, owner) {
			continue
		}
		named, isName := rr.Data.(RDataName)
		if !isName {
			continue
		}
		labels := strings.Count(owner, ".")
		switch {
		case labels > bestLabels:
			bestLabels = labels
			zone = owner
			nsNames = []string{Canonical(named.Target)}
		case labels == bestLabels && owner == zone:
			nsNames = append(nsNames, Canonical(named.Target))
		}
	}
	if len(nsNames) == 0 {
		return "", nil, false, nil
	}

	glue := make(map[string][]string)
	for _, rr := range resp.Additional {
		if rr.Type != TypeA {
			continue
		}
		if a, isA := rr.Data.(RDataA); isA {
			owner := Canonical(rr.Name)
			glue[owner] = append(glue[owner], a.IP.String())
		}
	}
	for _, ns := range nsNames {
		servers = append(servers, glue[ns]...)
	}
	if len(servers) > 0 {
		return zone, servers, true, nil
	}

	if depth >= 2 {
		return "", nil, false, fmt.Errorf("no glue for %s and already %d levels deep", FQDN(zone), depth)
	}
	for _, ns := range nsNames {
		rrs, _, walkErr := r.walk(ns, TypeA, depth+1)
		if walkErr != nil {
			continue
		}
		for _, rr := range rrs {
			if a, isA := rr.Data.(RDataA); isA {
				servers = append(servers, a.IP.String())
			}
		}
		if len(servers) > 0 {
			return zone, servers, true, nil
		}
	}
	return "", nil, false, fmt.Errorf("no glue for %s and its name servers could not be resolved", FQDN(zone))
}

// ResolveViaStub asks one recursive server to do the work, which is what a
// normal stub resolver on a laptop does. It exists so the iterative path can be
// compared against a well known public resolver.
func (r *Resolver) ResolveViaStub(server, name string, t Type) (*Result, error) {
	start := time.Now()
	qname := Canonical(name)
	m := NewQuery(qname, t, true)
	atomic.AddInt64(&r.queries, 1)
	resp, err := r.exchange(server, m, false)
	if err != nil {
		return nil, &DNSError{Name: qname, Type: t, Err: err}
	}
	if resp.Header.Truncated {
		atomic.AddInt64(&r.queries, 1)
		resp, err = r.exchange(server, m, true)
		if err != nil {
			return nil, &DNSError{Name: qname, Type: t, Err: err}
		}
	}
	res := &Result{Name: qname, Type: t, Queries: 1, Elapsed: time.Since(start)}
	if resp.Header.Rcode == RcodeNXDomain {
		return res, &DNSError{Name: qname, Type: t, Err: ErrNXDomain}
	}
	direct := recordsFor(resp.Answers, qname, t)
	if len(direct) == 0 {
		if soa := findSOA(resp.Authority); soa != nil {
			return res, &DNSError{Name: qname, Type: t, Err: ErrNoData}
		}
		return res, &DNSError{Name: qname, Type: t, Err: ErrNoData}
	}
	res.Records = direct
	return res, nil
}
