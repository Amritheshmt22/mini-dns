package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer is a tiny name server with one role in a fake zone tree. The tree
// uses three loopback addresses so that each delegation really does hand the
// resolver a different server, which is the only way to exercise the walk
// honestly. Each role answers only what its zone would answer.
type fakeServer struct {
	ip       string
	addr     string
	role     string
	port     int
	udp      net.PacketConn
	tcp      net.Listener
	queries  int64
	truncate int32
}

func newFakeServer(t *testing.T, ip, role string, port int) *fakeServer {
	t.Helper()
	udp, err := net.ListenPacket("udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("listen udp on %s: %v", ip, err)
	}
	_, portStr, _ := net.SplitHostPort(udp.LocalAddr().String())
	p, _ := strconv.Atoi(portStr)
	addr := net.JoinHostPort(ip, portStr)
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen tcp on %s: %v", addr, err)
	}
	f := &fakeServer{ip: ip, addr: addr, role: role, port: p, udp: udp, tcp: tcp, truncate: 1}
	go f.serveUDP()
	go f.serveTCP()
	t.Cleanup(func() {
		udp.Close()
		tcp.Close()
	})
	return f
}

func soaRR(zone string) RR {
	return RR{Name: zone, Type: TypeSOA, Class: ClassINET, TTL: 60, Data: RDataSOA{
		MName: "ns." + zone, RName: "hostmaster." + zone,
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 604800, Minimum: 30,
	}}
}

func nsRR(zone, target string) RR {
	return RR{Name: zone, Type: TypeNS, Class: ClassINET, TTL: 172800, Data: RDataName{Target: target}}
}

func addrRR(name, ip string) RR {
	return RR{Name: name, Type: TypeA, Class: ClassINET, TTL: 60, Data: RDataA{IP: net.ParseIP(ip).To4()}}
}

// answer plays one role in the fake tree.
//
//	127.0.0.1  root      knows only that .test exists
//	127.0.0.2  test.     hosts ns.test, delegates example.test with no glue
//	127.0.0.4  auth      hosts other.test and example.test
func (f *fakeServer) answer(q Question) *Message {
	name := Canonical(q.Name)
	resp := &Message{Header: Header{Response: true}}
	addReferral := func(zone, target string, glue []RR) {
		resp.Authority = []RR{nsRR(zone, target)}
		resp.Additional = glue
	}
	switch f.role {
	case "root":
		if name == "test" || strings.HasSuffix(name, ".test") {
			addReferral("test", "ns.test", []RR{addrRR("ns.test", "127.0.0.2")})
		} else {
			resp.Header.Rcode = RcodeNXDomain
		}
	case "tld":
		switch {
		case name == "ns.test":
			resp.Answers = []RR{addrRR("ns.test", "127.0.0.2")}
		case name == "other.test" || strings.HasSuffix(name, ".other.test"):
			addReferral("other.test", "ns.other.test", []RR{addrRR("ns.other.test", "127.0.0.4")})
		case name == "example.test" || strings.HasSuffix(name, ".example.test"):
			// Delegated to a name server in a sibling zone, so there is no glue
			// and the resolver has to look that name server up itself.
			addReferral("example.test", "ns.other.test", nil)
		case name == "missing.test":
			resp.Header.Rcode = RcodeNXDomain
			resp.Authority = []RR{soaRR("example.test")}
		case name == "nodata.test":
			resp.Authority = []RR{soaRR("example.test")}
		default:
			resp.Header.Rcode = RcodeNXDomain
		}
	case "auth":
		switch name {
		case "ns.other.test":
			resp.Answers = []RR{addrRR("ns.other.test", "127.0.0.4")}
		case "www.example.test":
			resp.Answers = []RR{addrRR("www.example.test", "192.0.2.55")}
		case "alias.example.test":
			resp.Answers = []RR{{Name: "alias.example.test", Type: TypeCNAME, Class: ClassINET, TTL: 60, Data: RDataName{Target: "www.example.test"}}}
		default:
			resp.Authority = []RR{soaRR("example.test")}
		}
	}
	return resp
}

func (f *fakeServer) reply(query *Message) []byte {
	if len(query.Questions) == 0 {
		return nil
	}
	resp := f.answer(query.Questions[0])
	resp.Header.ID = query.Header.ID
	resp.Questions = query.Questions
	wire, err := resp.Pack()
	if err != nil {
		return nil
	}
	return wire
}

func (f *fakeServer) serveUDP() {
	buf := make([]byte, 1500)
	for {
		n, from, err := f.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		atomic.AddInt64(&f.queries, 1)
		query, err := UnpackMessage(buf[:n])
		if err != nil || len(query.Questions) == 0 {
			continue
		}
		// Pretend the answer is too big for UDP once, so the resolver has to
		// retry over TCP.
		if Canonical(query.Questions[0].Name) == "www.example.test" && atomic.CompareAndSwapInt32(&f.truncate, 1, 0) {
			truncated := &Message{Header: Header{ID: query.Header.ID, Response: true, Truncated: true}, Questions: query.Questions}
			if w, err := truncated.Pack(); err == nil {
				f.udp.WriteTo(w, from)
				continue
			}
		}
		wire := f.reply(query)
		if wire == nil {
			continue
		}
		f.udp.WriteTo(wire, from)
	}
}

func (f *fakeServer) serveTCP() {
	for {
		conn, err := f.tcp.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			buf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			atomic.AddInt64(&f.queries, 1)
			query, err := UnpackMessage(buf)
			if err != nil || len(query.Questions) == 0 {
				return
			}
			wire := f.reply(query)
			if wire == nil {
				return
			}
			framed := make([]byte, 2+len(wire))
			binary.BigEndian.PutUint16(framed, uint16(len(wire)))
			copy(framed[2:], wire)
			c.Write(framed)
		}(conn)
	}
}

// startTree brings up the three servers and returns a resolver pointed at the
// fake root.
func startTree(t *testing.T) *Resolver {
	t.Helper()
	root := newFakeServer(t, "127.0.0.1", "root", 0)
	newFakeServer(t, "127.0.0.2", "tld", root.port)
	newFakeServer(t, "127.0.0.4", "auth", root.port)
	return &Resolver{Roots: []string{root.addr}, Port: root.port, Timeout: 2 * time.Second}
}

func TestIterativeResolutionWithGluelessDelegation(t *testing.T) {
	r := startTree(t)
	res, err := r.Resolve("www.example.test", TypeA)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(res.Records) != 1 {
		t.Fatalf("got %d records, want 1", len(res.Records))
	}
	if got := res.Records[0].Data.String(); got != "192.0.2.55" {
		t.Errorf("address = %s, want 192.0.2.55", got)
	}
	referrals := 0
	for _, h := range res.Hops {
		if h.Kind == "referral" {
			referrals++
		}
	}
	if referrals < 2 {
		t.Errorf("got %d referrals, expected the walk to pass through at least two delegations", referrals)
	}
	if res.Queries < 4 {
		t.Errorf("only %d queries, expected the glueless name server to cost extra lookups", res.Queries)
	}
}

func TestCNAMEIsFollowed(t *testing.T) {
	r := startTree(t)
	res, err := r.Resolve("alias.example.test", TypeA)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	var sawCNAME, sawA bool
	for _, rr := range res.Records {
		switch rr.Type {
		case TypeCNAME:
			sawCNAME = true
		case TypeA:
			sawA = true
		}
	}
	if !sawCNAME || !sawA {
		t.Errorf("records = %v, want both the CNAME and the address it points at", res.Records)
	}
}

func TestNXDomain(t *testing.T) {
	r := startTree(t)
	_, err := r.Resolve("missing.test", TypeA)
	if !errors.Is(err, ErrNXDomain) {
		t.Fatalf("err = %v, want ErrNXDomain", err)
	}
}

func TestNoData(t *testing.T) {
	r := startTree(t)
	_, err := r.Resolve("nodata.test", TypeTXT)
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("err = %v, want ErrNoData", err)
	}
}

func TestTruncatedReplyRetriesOverTCP(t *testing.T) {
	r := startTree(t)
	res, err := r.Resolve("www.example.test", TypeA)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !res.Truncated {
		t.Error("the resolver did not notice the truncated reply")
	}
	if len(res.Records) != 1 {
		t.Errorf("got %d records after the TCP retry, want 1", len(res.Records))
	}
}

func TestSecondLookupComesFromCache(t *testing.T) {
	r := startTree(t)
	r.Cache = NewCache(16)
	if _, err := r.Resolve("www.example.test", TypeA); err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	before := atomic.LoadInt64(&r.queries)
	res, err := r.Resolve("www.example.test", TypeA)
	if err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if !res.FromCache {
		t.Error("second lookup was not answered from the cache")
	}
	if after := atomic.LoadInt64(&r.queries); after != before {
		t.Errorf("cache hit still sent %d queries", after-before)
	}
}

func TestNegativeAnswerIsCached(t *testing.T) {
	r := startTree(t)
	r.Cache = NewCache(16)
	if _, err := r.Resolve("missing.test", TypeA); !errors.Is(err, ErrNXDomain) {
		t.Fatalf("first lookup err = %v, want ErrNXDomain", err)
	}
	before := atomic.LoadInt64(&r.queries)
	if _, err := r.Resolve("missing.test", TypeA); !errors.Is(err, ErrNXDomain) {
		t.Fatalf("second lookup err = %v, want the cached ErrNXDomain", err)
	}
	if after := atomic.LoadInt64(&r.queries); after != before {
		t.Errorf("cached negative answer still sent %d queries", after-before)
	}
}

// The live tests below need the real internet. Run with -short to skip them.

func TestLiveExampleCom(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the internet")
	}
	r := &Resolver{Timeout: 5 * time.Second}
	res, err := r.Resolve("example.com", TypeA)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(res.Records) == 0 {
		t.Fatal("no addresses for example.com")
	}
	for _, rr := range res.Records {
		if rr.Type != TypeA {
			t.Errorf("got a %s record, want A", rr.Type)
		}
	}
	if len(res.Hops) < 2 {
		t.Errorf("only %d hops, expected at least the root and the TLD", len(res.Hops))
	}
}

func TestLiveMX(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the internet")
	}
	r := &Resolver{Timeout: 5 * time.Second}
	res, err := r.Resolve("gmail.com", TypeMX)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(res.Records) == 0 {
		t.Fatal("no MX records for gmail.com")
	}
	for _, rr := range res.Records {
		mx, ok := rr.Data.(RDataMX)
		if !ok {
			t.Fatalf("rdata %T is not MX", rr.Data)
		}
		if mx.Host == "" {
			t.Error("MX record with an empty host")
		}
	}
}

func TestLiveNXDomain(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the internet")
	}
	r := &Resolver{Timeout: 5 * time.Second}
	_, err := r.Resolve("no-such-name-4f9c2a.example.com", TypeA)
	if !errors.Is(err, ErrNXDomain) {
		t.Fatalf("err = %v, want ErrNXDomain", err)
	}
}
