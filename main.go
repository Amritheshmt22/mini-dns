// mini-dns is a recursive DNS resolver written from scratch: it speaks the wire
// format itself and walks the delegation tree from the root servers down.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const usage = `mini-dns - a DNS resolver written from scratch

usage:
  mini-dns resolve <name> [type]    look a name up iteratively from the root servers
  mini-dns trace <name> [type]      same lookup, printing every hop of the delegation chain
  mini-dns stub <server> <name> [type]
                                    ask one recursive server to do the work

flags:
  -server <ip>     use this recursive server instead of walking from the roots
  -timeout <dur>   per-query timeout (default 5s)
  -no-cache        do not keep answers between queries
  -json            print the result as JSON
  -root <ip>       replace the root server list (repeatable)

examples:
  mini-dns resolve example.com
  mini-dns trace www.github.com
  mini-dns resolve gmail.com MX
  mini-dns stub 8.8.8.8 example.com AAAA
  mini-dns resolve doesnotexist.example.com
`

type jsonRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Class uint16 `json:"class"`
	Data  string `json:"data"`
}

type jsonHop struct {
	Step    int    `json:"step"`
	Server  string `json:"server"`
	Zone    string `json:"zone"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
	Elapsed string `json:"elapsed"`
}

type jsonResult struct {
	Name      string       `json:"name"`
	Type      string       `json:"type"`
	Records   []jsonRecord `json:"records"`
	Chain     []jsonRecord `json:"cname_chain"`
	Hops      []jsonHop    `json:"hops"`
	Queries   int          `json:"queries"`
	FromCache bool         `json:"from_cache"`
	ElapsedMS int64        `json:"elapsed_ms"`
	Error     string       `json:"error,omitempty"`
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	var (
		server  string
		timeout = 5 * time.Second
		noCache bool
		asJSON  bool
		roots   []string
		args    []string
	)

	// Flags are accepted before or after the command, because both read
	// naturally on a command line and Go's flag package alone only allows the
	// first form.
	raw := os.Args[1:]
	for i := 0; i < len(raw); i++ {
		a := raw[i]
		name, value, hasValue := strings.Cut(a, "=")
		switch name {
		case "-json", "--json":
			asJSON = true
		case "-no-cache", "--no-cache":
			noCache = true
		case "-h", "--help", "-help":
			fmt.Print(usage)
			return
		case "-server", "--server", "-timeout", "--timeout", "-root", "--root":
			if !hasValue {
				if i+1 >= len(raw) {
					fail(name + " needs a value")
				}
				i++
				value = raw[i]
			}
			switch name {
			case "-server", "--server":
				server = value
			case "-timeout", "--timeout":
				d, err := time.ParseDuration(value)
				if err != nil {
					fail("bad timeout " + value)
				}
				timeout = d
			case "-root", "--root":
				roots = append(roots, value)
			}
		default:
			if strings.HasPrefix(a, "-") {
				fail("unknown flag " + a)
			}
			args = append(args, a)
		}
	}

	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	mode := args[0]
	args = args[1:]

	r := &Resolver{Timeout: timeout}
	if len(roots) > 0 {
		r.Roots = roots
	}
	if !noCache {
		r.Cache = NewCache(1024)
	}

	var (
		res *Result
		err error
	)
	switch mode {
	case "resolve", "trace":
		if len(args) < 1 {
			fail("resolve needs a name")
		}
		t, terr := parseOptionalType(args[1:])
		if terr != nil {
			fail(terr.Error())
		}
		if server != "" {
			res, err = r.ResolveViaStub(server, args[0], t)
		} else {
			res, err = r.Resolve(args[0], t)
		}
	case "stub":
		if len(args) < 2 {
			fail("stub needs a server and a name")
		}
		t, terr := parseOptionalType(args[2:])
		if terr != nil {
			fail(terr.Error())
		}
		res, err = r.ResolveViaStub(args[0], args[1], t)
	default:
		fmt.Fprintf(os.Stderr, "mini-dns: unknown command %q\n\n%s", mode, usage)
		os.Exit(2)
	}

	if asJSON {
		out := jsonResult{Records: []jsonRecord{}, Chain: []jsonRecord{}, Hops: []jsonHop{}}
		if res != nil {
			out.Name = res.Name
			out.Type = res.Type.String()
			out.Queries = res.Queries
			out.FromCache = res.FromCache
			out.ElapsedMS = res.Elapsed.Milliseconds()
			for _, rr := range res.Records {
				out.Records = append(out.Records, toJSONRecord(rr))
			}
			for _, rr := range res.Chain {
				out.Chain = append(out.Chain, toJSONRecord(rr))
			}
			for _, h := range res.Hops {
				out.Hops = append(out.Hops, jsonHop{h.Step, h.Server, h.Zone, h.Kind, h.Detail, h.Elapsed.Round(time.Microsecond).String()})
			}
		}
		if err != nil {
			out.Error = err.Error()
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(out)
		if err != nil {
			os.Exit(1)
		}
		return
	}

	printResult(res, mode == "trace")
	if err != nil {
		var dnsErr *DNSError
		if errors.As(err, &dnsErr) && (errors.Is(err, ErrNXDomain) || errors.Is(err, ErrNoData)) {
			fmt.Fprintf(os.Stderr, "mini-dns: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "mini-dns: lookup failed: %v\n", err)
		}
		os.Exit(1)
	}
}

func parseOptionalType(args []string) (Type, error) {
	if len(args) == 0 {
		return TypeA, nil
	}
	return ParseType(args[0])
}

func toJSONRecord(rr RR) jsonRecord {
	return jsonRecord{Name: FQDN(rr.Name), Type: rr.Type.String(), TTL: rr.TTL, Class: rr.Class, Data: rr.Data.String()}
}

func fail(msg string) {
	fmt.Fprintf(os.Stderr, "mini-dns: %s\n", msg)
	os.Exit(2)
}

func printResult(res *Result, trace bool) {
	if res == nil {
		return
	}
	fmt.Printf(";; mini-dns %s %s\n", FQDN(res.Name), res.Type)
	if res.FromCache {
		fmt.Printf(";; answered from cache in %s\n", res.Elapsed.Round(time.Microsecond))
	} else {
		fmt.Printf(";; %d queries in %s\n", res.Queries, res.Elapsed.Round(time.Microsecond))
	}
	if trace {
		fmt.Println(";; delegation chain")
		for _, h := range res.Hops {
			fmt.Printf(";;  %2d. %-15s %-16s %-9s %s (%s)\n", h.Step, h.Server, h.Zone, h.Kind, h.Detail, h.Elapsed.Round(time.Microsecond))
		}
	}
	if len(res.Records) == 0 {
		fmt.Println(";; no records")
		return
	}
	fmt.Println(";; answer")
	for _, rr := range res.Records {
		fmt.Println(rr.String())
	}
}
