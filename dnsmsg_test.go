package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The fixtures in testdata were captured from live servers by
// testdata/capture.py, so these tests decode bytes this program never wrote.

// fixtures reads testdata/fixtures.hex into a map of name to raw bytes.
var fixtures = func() map[string][]byte {
	file, err := os.Open("testdata/fixtures.hex")
	if err != nil {
		panic(err)
	}
	defer file.Close()
	out := make(map[string][]byte)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, hexBytes, ok := strings.Cut(line, " ")
		if !ok {
			panic("bad fixture line: " + name)
		}
		data, err := hex.DecodeString(strings.TrimSpace(hexBytes))
		if err != nil {
			panic("bad hex for " + name + ": " + err.Error())
		}
		out[name] = data
	}
	return out
}()

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, ok := fixtures[name]
	if !ok {
		t.Fatalf("no fixture named %s in testdata/fixtures.hex", name)
	}
	return b
}

// timeAfter bounds the wait in the pointer loop test.
func timeAfter() <-chan time.Time { return time.After(2 * time.Second) }

func unpack(t *testing.T, name string) *Message {
	t.Helper()
	m, err := UnpackMessage(load(t, name))
	if err != nil {
		t.Fatalf("unpacking %s: %v", name, err)
	}
	return m
}

func TestUnpackARecords(t *testing.T) {
	m := unpack(t, "example_com_a")
	if m.Header.Rcode != RcodeNoError {
		t.Errorf("rcode = %s, want NOERROR", RcodeString(m.Header.Rcode))
	}
	if !m.Header.Response {
		t.Error("QR bit not set on a response")
	}
	if len(m.Questions) != 1 || Canonical(m.Questions[0].Name) != "example.com" || m.Questions[0].Type != TypeA {
		t.Fatalf("question = %+v, want example.com A", m.Questions)
	}
	if len(m.Answers) != 2 {
		t.Fatalf("got %d answers, want 2", len(m.Answers))
	}
	for _, rr := range m.Answers {
		if rr.Type != TypeA || rr.Class != ClassINET {
			t.Errorf("record %+v is not an IN A record", rr)
		}
		a, ok := rr.Data.(RDataA)
		if !ok {
			t.Fatalf("rdata %T is not RDataA", rr.Data)
		}
		if a.IP.To4() == nil {
			t.Errorf("address %v is not IPv4", a.IP)
		}
		if rr.TTL == 0 {
			t.Error("TTL is zero on a live answer")
		}
	}
}

func TestUnpackMX(t *testing.T) {
	m := unpack(t, "gmail_com_mx")
	if len(m.Answers) != 5 {
		t.Fatalf("got %d answers, want 5", len(m.Answers))
	}
	prefs := map[uint16]bool{}
	for _, rr := range m.Answers {
		mx, ok := rr.Data.(RDataMX)
		if !ok {
			t.Fatalf("rdata %T is not RDataMX", rr.Data)
		}
		prefs[mx.Preference] = true
		if mx.Host == "" {
			t.Error("MX record with an empty host")
		}
	}
	for _, want := range []uint16{5, 10, 20, 30, 40} {
		if !prefs[want] {
			t.Errorf("no MX record with preference %d", want)
		}
	}
}

// The com NS answer is the interesting one: the first name server name is
// written out in full and every later one is a two byte compression pointer
// back into it. If pointers are not followed, the targets come back empty.
func TestUnpackCompressedNS(t *testing.T) {
	m := unpack(t, "com_ns")
	if len(m.Answers) != 13 {
		t.Fatalf("got %d answers, want 13", len(m.Answers))
	}
	seen := map[string]bool{}
	for _, rr := range m.Answers {
		ns, ok := rr.Data.(RDataName)
		if !ok {
			t.Fatalf("rdata %T is not RDataName", rr.Data)
		}
		if ns.Target == "" {
			t.Fatal("compressed name server target decoded to an empty string")
		}
		seen[ns.Target] = true
	}
	if len(seen) != 13 {
		t.Errorf("got %d distinct name servers, want 13", len(seen))
	}
}

func TestUnpackSOA(t *testing.T) {
	m := unpack(t, "example_com_soa")
	if len(m.Answers) != 1 {
		t.Fatalf("got %d answers, want 1", len(m.Answers))
	}
	soa, ok := m.Answers[0].Data.(RDataSOA)
	if !ok {
		t.Fatalf("rdata %T is not RDataSOA", m.Answers[0].Data)
	}
	if soa.MName == "" || soa.RName == "" {
		t.Errorf("SOA names are empty: %+v", soa)
	}
	if soa.Serial == 0 {
		t.Error("SOA serial is zero")
	}
	if soa.Minimum == 0 {
		t.Error("SOA minimum is zero, which would make negative caching pointless")
	}
}

func TestUnpackCNAMEWithPointer(t *testing.T) {
	m := unpack(t, "www_github_com_cname")
	if len(m.Answers) != 1 {
		t.Fatalf("got %d answers, want 1", len(m.Answers))
	}
	cname, ok := m.Answers[0].Data.(RDataName)
	if !ok {
		t.Fatalf("rdata %T is not RDataName", m.Answers[0].Data)
	}
	if Canonical(cname.Target) != "github.com" {
		t.Errorf("CNAME target = %q, want github.com", cname.Target)
	}
}

func TestUnpackTruncated(t *testing.T) {
	m := unpack(t, "google_com_txt_truncated")
	if !m.Header.Truncated {
		t.Error("TC bit not set, so the resolver would trust an empty answer")
	}
	if len(m.Answers) != 0 {
		t.Errorf("got %d answers in a truncated reply", len(m.Answers))
	}
}

func TestUnpackRootReferral(t *testing.T) {
	m := unpack(t, "root_referral")
	if len(m.Authority) != 13 {
		t.Errorf("got %d authority records, want 13 NS records", len(m.Authority))
	}
	glue := 0
	for _, rr := range m.Additional {
		if rr.Type == TypeA {
			glue++
		}
	}
	if glue == 0 {
		t.Error("no glue addresses decoded from a root referral")
	}
}

func TestUnpackNXDomain(t *testing.T) {
	m := unpack(t, "nxdomain")
	if m.Header.Rcode != RcodeNXDomain {
		t.Fatalf("rcode = %s, want NXDOMAIN", RcodeString(m.Header.Rcode))
	}
	if findSOA(m.Authority) == nil {
		t.Error("NXDOMAIN answer carries no SOA, so it could not be cached negatively")
	}
	if got := negativeTTL(m); got == 0 {
		t.Error("negative TTL is zero")
	}
}

func TestUnpackNegativeWithoutAnswers(t *testing.T) {
	m := unpack(t, "negative_soa")
	if len(m.Answers) != 0 {
		t.Errorf("got %d answers, want none", len(m.Answers))
	}
	if findSOA(m.Authority) == nil {
		t.Error("no SOA in authority, so this would look like a broken reply rather than NODATA")
	}
}

func TestPackRoundTrip(t *testing.T) {
	m := &Message{
		Header:    Header{ID: 0x1234, Response: true, Authoritative: true, RecursionDesired: true},
		Questions: []Question{{Name: "example.com", Type: TypeA, Class: ClassINET}},
		Answers: []RR{
			{Name: "example.com", Type: TypeA, Class: ClassINET, TTL: 300, Data: RDataA{IP: net.ParseIP("192.0.2.1").To4()}},
			{Name: "example.com", Type: TypeAAAA, Class: ClassINET, TTL: 300, Data: RDataAAAA{IP: net.ParseIP("2001:db8::1")}},
			{Name: "www.example.com", Type: TypeCNAME, Class: ClassINET, TTL: 60, Data: RDataName{Target: "example.com"}},
			{Name: "example.com", Type: TypeMX, Class: ClassINET, TTL: 60, Data: RDataMX{Preference: 10, Host: "mail.example.com"}},
			{Name: "example.com", Type: TypeTXT, Class: ClassINET, TTL: 60, Data: RDataTXT{Texts: []string{"v=spf1 -all", "second string"}}},
			{Name: "example.com", Type: TypeSOA, Class: ClassINET, TTL: 60, Data: RDataSOA{MName: "ns1.example.com", RName: "hostmaster.example.com", Serial: 7, Refresh: 3600, Retry: 600, Expire: 604800, Minimum: 300}},
			{Name: "example.com", Type: TypeNS, Class: ClassINET, TTL: 60, Data: RDataName{Target: "ns1.example.com"}},
		},
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	back, err := UnpackMessage(wire)
	if err != nil {
		t.Fatalf("unpack of our own message: %v", err)
	}
	if back.Header.ID != 0x1234 || !back.Header.Response || !back.Header.Authoritative || !back.Header.RecursionDesired {
		t.Errorf("header did not survive the round trip: %+v", back.Header)
	}
	if len(back.Answers) != len(m.Answers) {
		t.Fatalf("got %d answers back, want %d", len(back.Answers), len(m.Answers))
	}
	for i := range m.Answers {
		want, got := m.Answers[i], back.Answers[i]
		if Canonical(want.Name) != Canonical(got.Name) || want.Type != got.Type || want.TTL != got.TTL {
			t.Errorf("record %d header changed: %+v -> %+v", i, want, got)
		}
		if want.Data.String() != got.Data.String() {
			t.Errorf("record %d rdata changed: %q -> %q", i, want.Data.String(), got.Data.String())
		}
	}
}

// A 512 byte reply has to be packed with compression, otherwise a name server
// set like com's does not fit and gets truncated.
func TestPackCompressesRepeatedSuffixes(t *testing.T) {
	var rrs []RR
	for i := 0; i < 13; i++ {
		rrs = append(rrs, RR{
			Name:  "com",
			Type:  TypeNS,
			Class: ClassINET,
			TTL:   172800,
			Data:  RDataName{Target: string(rune('a'+i)) + ".gtld-servers.net"},
		})
	}
	m := &Message{Header: Header{ID: 1, Response: true}, Answers: rrs}
	wire, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	uncompressed := 12
	for _, rr := range rrs {
		uncompressed += 2 + len("com") + 10 + 2 + len(rr.Data.(RDataName).Target) + 2
	}
	if len(wire) >= uncompressed {
		t.Errorf("packed size %d is not smaller than the uncompressed %d", len(wire), uncompressed)
	}
	if len(wire) > 512 {
		t.Errorf("packed size %d exceeds a 512 byte UDP reply", len(wire))
	}
	back, err := UnpackMessage(wire)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(back.Answers) != 13 {
		t.Fatalf("got %d answers back, want 13", len(back.Answers))
	}
	if got := back.Answers[12].Data.(RDataName).Target; got != "m.gtld-servers.net" {
		t.Errorf("last target = %q, want m.gtld-servers.net", got)
	}
}

func TestPointerLoopIsRejected(t *testing.T) {
	// Header with one question, whose name is a pointer to itself at offset 12.
	b := make([]byte, 18)
	binary.BigEndian.PutUint16(b[4:], 1)
	b[12] = 0xC0
	b[13] = 0x0C
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := UnpackMessage(b); err == nil {
			t.Error("a self-referencing compression pointer was accepted")
		}
	}()
	select {
	case <-done:
	case <-timeAfter():
		t.Fatal("parser hung on a compression pointer loop")
	}
}

func TestForwardPointerIsRejected(t *testing.T) {
	// A pointer that jumps forward can never terminate, so it is refused.
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[4:], 1)
	b[12] = 0xC0
	b[13] = 0x10
	if _, err := UnpackMessage(b); err == nil {
		t.Error("a forward compression pointer was accepted")
	}
}

func TestBadRdataLength(t *testing.T) {
	m := &Message{
		Header:    Header{ID: 1, Response: true},
		Questions: []Question{{Name: "example.com", Type: TypeA, Class: ClassINET}},
		Answers:   []RR{{Name: "example.com", Type: TypeA, Class: ClassINET, TTL: 60, Data: RDataA{IP: net.ParseIP("192.0.2.1").To4()}}},
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	// Lie about the rdata length: the last two bytes before the address are the
	// rdlength field, so bump it from 4 to 5.
	rdlenAt := len(wire) - 6
	binary.BigEndian.PutUint16(wire[rdlenAt:], 5)
	wire = append(wire, 0)
	if _, err := UnpackMessage(wire); err == nil {
		t.Error("an A record claiming five bytes of rdata was accepted")
	}
}

func TestShortMessageIsRejected(t *testing.T) {
	if _, err := UnpackMessage([]byte{1, 2, 3, 4, 5}); err == nil {
		t.Error("a five byte message was accepted")
	}
	if _, err := UnpackMessage(nil); err == nil {
		t.Error("an empty message was accepted")
	}
}

func TestParseType(t *testing.T) {
	cases := map[string]Type{"a": TypeA, "AAAA": TypeAAAA, "mx": TypeMX, "TXT": TypeTXT, "TYPE28": TypeAAAA}
	for in, want := range cases {
		got, err := ParseType(in)
		if err != nil {
			t.Errorf("ParseType(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseType(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := ParseType("nonsense"); err == nil {
		t.Error("ParseType accepted a nonsense type")
	}
}

func TestCanonical(t *testing.T) {
	cases := map[string]string{"Example.COM.": "example.com", "example.com": "example.com", " example.com ": "example.com"}
	for in, want := range cases {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}
