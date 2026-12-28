package main

import (
	"errors"
	"testing"
	"time"
)

func aRecord(name string, ttl uint32) RR {
	return RR{Name: name, Type: TypeA, Class: ClassINET, TTL: ttl, Data: RDataA{IP: []byte{192, 0, 2, 1}}}
}

func TestCacheHitAndTTLCountdown(t *testing.T) {
	c := NewCache(10)
	c.Put("example.com", TypeA, []RR{aRecord("example.com", 300)}, 60)

	got, err, ok := c.Get("EXAMPLE.COM.", TypeA)
	if !ok || err != nil {
		t.Fatalf("expected a hit, got ok=%v err=%v", ok, err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	if got[0].TTL > 300 {
		t.Errorf("TTL grew to %d on a cache hit", got[0].TTL)
	}
	if _, _, ok := c.Get("example.com", TypeMX); ok {
		t.Error("a different type came back from the cache")
	}
}

func TestCacheUsesShortestTTL(t *testing.T) {
	c := NewCache(10)
	c.Put("example.com", TypeA, []RR{aRecord("example.com", 300), aRecord("example.com", 60)}, 300)
	got, _, ok := c.Get("example.com", TypeA)
	if !ok {
		t.Fatal("expected a hit")
	}
	for _, rr := range got {
		if rr.TTL > 60 {
			t.Errorf("record TTL %d outlived the shortest TTL in the set (60)", rr.TTL)
		}
	}
}

func TestCacheExpires(t *testing.T) {
	c := NewCache(10)
	c.Put("example.com", TypeA, []RR{aRecord("example.com", 1)}, 1)
	if _, _, ok := c.Get("example.com", TypeA); !ok {
		t.Fatal("expected a hit before expiry")
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, ok := c.Get("example.com", TypeA); ok {
		t.Error("an expired entry was still served")
	}
	if c.Len() != 0 {
		t.Errorf("expired entry was not dropped, cache holds %d", c.Len())
	}
}

func TestCacheNegative(t *testing.T) {
	c := NewCache(10)
	c.PutNegative("gone.example.com", TypeA, ErrNXDomain, 30)
	records, err, ok := c.Get("gone.example.com", TypeA)
	if !ok {
		t.Fatal("expected a negative hit")
	}
	if !errors.Is(err, ErrNXDomain) {
		t.Errorf("err = %v, want ErrNXDomain", err)
	}
	if records != nil {
		t.Error("a negative entry returned records")
	}
}

func TestCacheZeroTTLIsNotStored(t *testing.T) {
	c := NewCache(10)
	c.Put("example.com", TypeA, []RR{aRecord("example.com", 0)}, 0)
	if _, _, ok := c.Get("example.com", TypeA); ok {
		t.Error("a zero TTL answer was cached")
	}
}

func TestCacheEvictsWhenFull(t *testing.T) {
	c := NewCache(2)
	c.Put("one.example.com", TypeA, []RR{aRecord("one.example.com", 300)}, 300)
	c.Put("two.example.com", TypeA, []RR{aRecord("two.example.com", 300)}, 300)
	c.Put("three.example.com", TypeA, []RR{aRecord("three.example.com", 300)}, 300)
	if n := c.Len(); n > 2 {
		t.Errorf("cache grew to %d entries with a cap of 2", n)
	}
	_, _, evicted := c.Stats()
	if evicted == 0 {
		t.Error("nothing was evicted")
	}
}

func TestCacheStats(t *testing.T) {
	c := NewCache(10)
	c.Put("example.com", TypeA, []RR{aRecord("example.com", 300)}, 300)
	c.Get("example.com", TypeA)
	c.Get("nope.example.com", TypeA)
	hits, misses, _ := c.Stats()
	if hits != 1 || misses != 1 {
		t.Errorf("hits=%d misses=%d, want 1 and 1", hits, misses)
	}
}
