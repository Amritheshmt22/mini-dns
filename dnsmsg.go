package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Type is a DNS record type from RFC 1035 and the RFCs that extended it.
type Type uint16

const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypePTR   Type = 12
	TypeMX    Type = 15
	TypeTXT   Type = 16
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeOPT   Type = 41
	TypeANY   Type = 255
)

// ClassINET is the only class a resolver ever asks about in practice.
const ClassINET uint16 = 1

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA",
	TypePTR: "PTR", TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA",
	TypeSRV: "SRV", TypeOPT: "OPT", TypeANY: "ANY",
}

func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

// ParseType turns "aaaa" or "28" into a Type.
func ParseType(s string) (Type, error) {
	up := strings.ToUpper(strings.TrimSpace(s))
	for t, name := range typeNames {
		if name == up {
			return t, nil
		}
	}
	var n uint16
	if _, err := fmt.Sscanf(up, "TYPE%d", &n); err == nil {
		return Type(n), nil
	}
	return 0, fmt.Errorf("unknown record type %q", s)
}

// Response codes. The low four bits of the flags word carry these.
const (
	RcodeNoError  uint8 = 0
	RcodeFormErr  uint8 = 1
	RcodeServFail uint8 = 2
	RcodeNXDomain uint8 = 3
	RcodeNotImp   uint8 = 4
	RcodeRefused  uint8 = 5
)

func RcodeString(c uint8) string {
	switch c {
	case RcodeNoError:
		return "NOERROR"
	case RcodeFormErr:
		return "FORMERR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeNotImp:
		return "NOTIMP"
	case RcodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", c)
}

// Header is the 12-byte fixed part every DNS message starts with.
type Header struct {
	ID                 uint16
	Response           bool
	Opcode             uint8
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	Rcode              uint8
	QDCount            uint16
	ANCount            uint16
	NSCount            uint16
	ARCount            uint16
}

// Question is one entry of the question section.
type Question struct {
	Name  string
	Type  Type
	Class uint16
}

// RData holds the type-specific body of a resource record.
type RData interface {
	String() string
}

type RDataA struct{ IP net.IP }
type RDataAAAA struct{ IP net.IP }

// RDataName is used by NS, CNAME and PTR: a record whose body is a domain name.
type RDataName struct{ Target string }

type RDataMX struct {
	Preference uint16
	Host       string
}

type RDataTXT struct{ Texts []string }

type RDataSOA struct {
	MName   string
	RName   string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32
}

// RDataRaw keeps record types this resolver does not interpret.
type RDataRaw struct{ Data []byte }

func (d RDataA) String() string    { return d.IP.String() }
func (d RDataAAAA) String() string { return d.IP.String() }
func (d RDataName) String() string { return d.Target }
func (d RDataMX) String() string   { return fmt.Sprintf("%d %s", d.Preference, d.Host) }

func (d RDataTXT) String() string {
	parts := make([]string, len(d.Texts))
	for i, t := range d.Texts {
		parts[i] = fmt.Sprintf("%q", t)
	}
	return strings.Join(parts, " ")
}

func (d RDataSOA) String() string {
	return fmt.Sprintf("%s %s %d %d %d %d %d", d.MName, d.RName, d.Serial, d.Refresh, d.Retry, d.Expire, d.Minimum)
}

func (d RDataRaw) String() string { return fmt.Sprintf("\\# %d", len(d.Data)) }

// RR is one resource record.
type RR struct {
	Name  string
	Type  Type
	Class uint16
	TTL   uint32
	Data  RData
}

func (rr RR) String() string {
	return fmt.Sprintf("%s\t%d\tIN\t%s\t%s", FQDN(rr.Name), rr.TTL, rr.Type, rr.Data.String())
}

// Message is a whole DNS message: header, question, and the three record sections.
type Message struct {
	Header     Header
	Questions  []Question
	Answers    []RR
	Authority  []RR
	Additional []RR
}

// FQDN adds the trailing dot dig shows, for display only.
func FQDN(name string) string {
	if name == "" || name == "." {
		return "."
	}
	return strings.TrimSuffix(name, ".") + "."
}

// Canonical lowercases a name and drops any trailing dot, so map keys and
// comparisons do not depend on case or a stray dot.
func Canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

var (
	errShort       = errors.New("dns: message truncated")
	errPointerLoop = errors.New("dns: compression pointer loop")
)

// maxPointerHops bounds how many compression pointers one name may follow.
const maxPointerHops = 64

type parser struct {
	buf []byte
	off int
}

func (p *parser) uint16() (uint16, error) {
	if p.off+2 > len(p.buf) {
		return 0, errShort
	}
	v := binary.BigEndian.Uint16(p.buf[p.off:])
	p.off += 2
	return v, nil
}

func (p *parser) uint32() (uint32, error) {
	if p.off+4 > len(p.buf) {
		return 0, errShort
	}
	v := binary.BigEndian.Uint32(p.buf[p.off:])
	p.off += 4
	return v, nil
}

// name reads a domain name, following compression pointers. A pointer must
// point backwards, which is what stops a looped message from hanging the parser.
func (p *parser) name() (string, error) {
	labels := make([]string, 0, 4)
	off := p.off
	end := -1
	for hops := 0; hops < maxPointerHops; hops++ {
		if off >= len(p.buf) {
			return "", errShort
		}
		l := int(p.buf[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			p.off = end
			return strings.Join(labels, "."), nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(p.buf) {
				return "", errShort
			}
			ptr := int(p.buf[off]&0x3F)<<8 | int(p.buf[off+1])
			if end < 0 {
				end = off + 2
			}
			if ptr >= off {
				return "", fmt.Errorf("dns: compression pointer at %d points forward to %d", off, ptr)
			}
			off = ptr
		case l&0xC0 != 0:
			return "", fmt.Errorf("dns: unsupported label type 0x%02x", l)
		default:
			if off+1+l > len(p.buf) {
				return "", errShort
			}
			labels = append(labels, string(p.buf[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", errPointerLoop
}

func (p *parser) question() (Question, error) {
	name, err := p.name()
	if err != nil {
		return Question{}, err
	}
	t, err := p.uint16()
	if err != nil {
		return Question{}, err
	}
	c, err := p.uint16()
	if err != nil {
		return Question{}, err
	}
	return Question{Name: name, Type: Type(t), Class: c}, nil
}

func (p *parser) rdata(rtype Type, rdlen int) (RData, error) {
	if p.off+rdlen > len(p.buf) {
		return nil, errShort
	}
	start := p.off
	end := start + rdlen
	switch rtype {
	case TypeA:
		if rdlen != 4 {
			return nil, fmt.Errorf("dns: A record with %d bytes of rdata", rdlen)
		}
		ip := net.IPv4(p.buf[start], p.buf[start+1], p.buf[start+2], p.buf[start+3])
		p.off = end
		return RDataA{IP: ip}, nil
	case TypeAAAA:
		if rdlen != 16 {
			return nil, fmt.Errorf("dns: AAAA record with %d bytes of rdata", rdlen)
		}
		ip := make(net.IP, 16)
		copy(ip, p.buf[start:end])
		p.off = end
		return RDataAAAA{IP: ip}, nil
	case TypeNS, TypeCNAME, TypePTR:
		name, err := p.name()
		if err != nil {
			return nil, err
		}
		if p.off != end {
			return nil, fmt.Errorf("dns: %s rdata length %d does not match name of %d bytes", rtype, rdlen, p.off-start)
		}
		return RDataName{Target: name}, nil
	case TypeMX:
		pref, err := p.uint16()
		if err != nil {
			return nil, err
		}
		name, err := p.name()
		if err != nil {
			return nil, err
		}
		if p.off != end {
			return nil, fmt.Errorf("dns: MX rdata length %d does not match", rdlen)
		}
		return RDataMX{Preference: pref, Host: name}, nil
	case TypeTXT:
		var texts []string
		for p.off < end {
			n := int(p.buf[p.off])
			p.off++
			if p.off+n > end {
				return nil, fmt.Errorf("dns: TXT string runs past rdata")
			}
			texts = append(texts, string(p.buf[p.off:p.off+n]))
			p.off += n
		}
		return RDataTXT{Texts: texts}, nil
	case TypeSOA:
		mname, err := p.name()
		if err != nil {
			return nil, err
		}
		rname, err := p.name()
		if err != nil {
			return nil, err
		}
		soa := RDataSOA{MName: mname, RName: rname}
		for _, f := range []*uint32{&soa.Serial, &soa.Refresh, &soa.Retry, &soa.Expire, &soa.Minimum} {
			v, err := p.uint32()
			if err != nil {
				return nil, err
			}
			*f = v
		}
		if p.off != end {
			return nil, fmt.Errorf("dns: SOA rdata length %d does not match", rdlen)
		}
		return soa, nil
	default:
		data := make([]byte, rdlen)
		copy(data, p.buf[start:end])
		p.off = end
		return RDataRaw{Data: data}, nil
	}
}

func (p *parser) rr() (RR, error) {
	name, err := p.name()
	if err != nil {
		return RR{}, err
	}
	t, err := p.uint16()
	if err != nil {
		return RR{}, err
	}
	c, err := p.uint16()
	if err != nil {
		return RR{}, err
	}
	ttl, err := p.uint32()
	if err != nil {
		return RR{}, err
	}
	rdlen, err := p.uint16()
	if err != nil {
		return RR{}, err
	}
	data, err := p.rdata(Type(t), int(rdlen))
	if err != nil {
		return RR{}, fmt.Errorf("record %s %s: %w", name, Type(t), err)
	}
	return RR{Name: name, Type: Type(t), Class: c, TTL: ttl, Data: data}, nil
}

// UnpackMessage decodes a DNS message from the wire.
func UnpackMessage(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	p := &parser{buf: b}
	// The first two bytes are the transaction id, the next two are the flags.
	// Reading the flags from the id by mistake makes every reply look like a
	// random response code, which is exactly the bug this line used to have.
	flags := binary.BigEndian.Uint16(b[2:4])
	m := &Message{}
	m.Header.ID = binary.BigEndian.Uint16(b[0:2])
	m.Header.Response = flags&0x8000 != 0
	m.Header.Opcode = uint8((flags >> 11) & 0x0F)
	m.Header.Authoritative = flags&0x0400 != 0
	m.Header.Truncated = flags&0x0200 != 0
	m.Header.RecursionDesired = flags&0x0100 != 0
	m.Header.RecursionAvailable = flags&0x0080 != 0
	m.Header.Rcode = uint8(flags & 0x000F)
	p.off = 4
	counts := make([]uint16, 4)
	for i := range counts {
		v, err := p.uint16()
		if err != nil {
			return nil, err
		}
		counts[i] = v
	}
	m.Header.QDCount, m.Header.ANCount = counts[0], counts[1]
	m.Header.NSCount, m.Header.ARCount = counts[2], counts[3]

	for i := 0; i < int(counts[0]); i++ {
		q, err := p.question()
		if err != nil {
			return nil, fmt.Errorf("question %d: %w", i, err)
		}
		m.Questions = append(m.Questions, q)
	}
	sections := []*[]RR{&m.Answers, &m.Authority, &m.Additional}
	for si, sec := range sections {
		for i := 0; i < int(counts[si+1]); i++ {
			rr, err := p.rr()
			if err != nil {
				return nil, fmt.Errorf("section %d record %d: %w", si+1, i, err)
			}
			*sec = append(*sec, rr)
		}
	}
	return m, nil
}

// packer writes a message, compressing repeated name suffixes the way every
// real server does, so a long answer does not blow past 512 bytes.
type packer struct {
	buf  []byte
	comp map[string]int
}

func (p *packer) uint16(v uint16) { p.buf = binary.BigEndian.AppendUint16(p.buf, v) }
func (p *packer) uint32(v uint32) { p.buf = binary.BigEndian.AppendUint32(p.buf, v) }

func (p *packer) name(name string) {
	name = Canonical(name)
	if name == "" {
		p.buf = append(p.buf, 0)
		return
	}
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			// A malformed name we were asked to write: write it as a single
			// opaque label rather than emitting something invalid.
			p.buf = append(p.buf, 0)
			return
		}
		key := strings.Join(labels[i:], ".")
		if off, ok := p.comp[key]; ok && off < 0x4000 {
			p.buf = append(p.buf, byte(0xC0|off>>8), byte(off&0xFF))
			return
		}
		if len(p.buf) < 0x4000 {
			p.comp[key] = len(p.buf)
		}
		p.buf = append(p.buf, byte(len(label)))
		p.buf = append(p.buf, label...)
	}
	p.buf = append(p.buf, 0)
}

func (p *packer) rr(rr RR) error {
	p.name(rr.Name)
	p.uint16(uint16(rr.Type))
	p.uint16(rr.Class)
	p.uint32(rr.TTL)
	lenOff := len(p.buf)
	p.buf = append(p.buf, 0, 0)
	switch d := rr.Data.(type) {
	case RDataA:
		if len(d.IP) != 4 {
			if ip4 := d.IP.To4(); ip4 != nil {
				p.buf = append(p.buf, ip4...)
				break
			}
			return fmt.Errorf("dns: A record with a non-IPv4 address %v", d.IP)
		}
		p.buf = append(p.buf, d.IP...)
	case RDataAAAA:
		ip16 := d.IP.To16()
		if ip16 == nil {
			return fmt.Errorf("dns: AAAA record with an unusable address %v", d.IP)
		}
		p.buf = append(p.buf, ip16...)
	case RDataName:
		p.name(d.Target)
	case RDataMX:
		p.uint16(d.Preference)
		p.name(d.Host)
	case RDataTXT:
		for _, t := range d.Texts {
			if len(t) > 255 {
				return fmt.Errorf("dns: TXT string longer than 255 bytes")
			}
			p.buf = append(p.buf, byte(len(t)))
			p.buf = append(p.buf, t...)
		}
	case RDataSOA:
		p.name(d.MName)
		p.name(d.RName)
		for _, v := range []uint32{d.Serial, d.Refresh, d.Retry, d.Expire, d.Minimum} {
			p.uint32(v)
		}
	case RDataRaw:
		p.buf = append(p.buf, d.Data...)
	default:
		return fmt.Errorf("dns: cannot pack rdata of type %T", rr.Data)
	}
	n := len(p.buf) - lenOff - 2
	if n > 0xFFFF {
		return fmt.Errorf("dns: rdata too long (%d bytes)", n)
	}
	binary.BigEndian.PutUint16(p.buf[lenOff:], uint16(n))
	return nil
}

// Pack encodes a message for the wire.
func (m *Message) Pack() ([]byte, error) {
	p := &packer{comp: make(map[string]int)}
	p.uint16(m.Header.ID)
	var flags uint16
	if m.Header.Response {
		flags |= 0x8000
	}
	flags |= uint16(m.Header.Opcode&0x0F) << 11
	if m.Header.Authoritative {
		flags |= 0x0400
	}
	if m.Header.Truncated {
		flags |= 0x0200
	}
	if m.Header.RecursionDesired {
		flags |= 0x0100
	}
	if m.Header.RecursionAvailable {
		flags |= 0x0080
	}
	flags |= uint16(m.Header.Rcode & 0x0F)
	p.uint16(flags)
	p.uint16(uint16(len(m.Questions)))
	p.uint16(uint16(len(m.Answers)))
	p.uint16(uint16(len(m.Authority)))
	p.uint16(uint16(len(m.Additional)))

	for _, q := range m.Questions {
		p.name(q.Name)
		p.uint16(uint16(q.Type))
		class := q.Class
		if class == 0 {
			class = ClassINET
		}
		p.uint16(class)
	}
	for _, sec := range [][]RR{m.Answers, m.Authority, m.Additional} {
		for _, rr := range sec {
			class := rr.Class
			if class == 0 {
				class = ClassINET
			}
			if err := p.rr(RR{Name: rr.Name, Type: rr.Type, Class: class, TTL: rr.TTL, Data: rr.Data}); err != nil {
				return nil, err
			}
		}
	}
	return p.buf, nil
}

// NewQuery builds a query message. rd asks the server to recurse for us.
func NewQuery(name string, t Type, rd bool) *Message {
	m := &Message{
		Header:    Header{ID: randomID(), RecursionDesired: rd},
		Questions: []Question{{Name: Canonical(name), Type: t, Class: ClassINET}},
	}
	return m
}
