package main

import (
	"sync"
	"time"
)

// cacheKey identifies one (name, type) pair. Names are stored canonically.
type cacheKey struct {
	name string
	typ  Type
}

// cacheEntry is either a positive answer (records) or a negative one (negErr).
// A negative entry remembers that the name does not exist, or has no records of
// that type, so a repeated lookup does not go back out to the network.
type cacheEntry struct {
	records []RR
	negErr  error
	expires time.Time
}

// Cache is a TTL-respecting answer cache. The zero value is not usable; call
// NewCache.
type Cache struct {
	mu      sync.Mutex
	entries map[cacheKey]*cacheEntry
	max     int
	hits    int
	misses  int
	evicted int
}

func NewCache(max int) *Cache {
	if max <= 0 {
		max = 1024
	}
	return &Cache{entries: make(map[cacheKey]*cacheEntry), max: max}
}

// Get returns a cached answer. ok is false when nothing usable is stored. When
// ok is true and err is non-nil, the cached answer was negative: the name does
// not exist or has no records of that type. Records come back with their TTLs
// reduced by the time they have spent in the cache.
func (c *Cache) Get(name string, t Type) (records []RR, err error, ok bool) {
	key := cacheKey{name: Canonical(name), typ: t}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.entries[key]
	if !found {
		c.misses++
		return nil, nil, false
	}
	remaining := time.Until(e.expires)
	if remaining <= 0 {
		delete(c.entries, key)
		c.misses++
		return nil, nil, false
	}
	c.hits++
	if e.negErr != nil {
		return nil, e.negErr, true
	}
	out := make([]RR, len(e.records))
	copy(out, e.records)
	secs := uint32(remaining / time.Second)
	for i := range out {
		if out[i].TTL > secs {
			out[i].TTL = secs
		}
	}
	return out, nil, true
}

// Put stores a positive answer for the smallest TTL in the set, which is what
// RFC 2181 section 5.2 asks for: the cache must not outlive the shortest-lived
// record it holds.
func (c *Cache) Put(name string, t Type, records []RR, fallbackTTL uint32) {
	if len(records) == 0 {
		return
	}
	ttl := records[0].TTL
	for _, rr := range records {
		if rr.TTL < ttl {
			ttl = rr.TTL
		}
	}
	if ttl == 0 {
		ttl = fallbackTTL
	}
	if ttl == 0 {
		return // a zero TTL means do not cache at all
	}
	c.store(cacheKey{name: Canonical(name), typ: t}, &cacheEntry{
		records: records,
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	})
}

// PutNegative stores a negative answer, whose lifetime comes from the SOA
// minimum of the zone that answered.
func (c *Cache) PutNegative(name string, t Type, err error, ttl uint32) {
	if ttl == 0 {
		ttl = 60
	}
	c.store(cacheKey{name: Canonical(name), typ: t}, &cacheEntry{
		negErr:  err,
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	})
}

func (c *Cache) store(key cacheKey, e *cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		c.sweepLocked()
	}
	c.entries[key] = e
}

// sweepLocked drops expired entries, and if the cache is still full, drops the
// entry that expires soonest.
func (c *Cache) sweepLocked() {
	now := time.Now()
	for k, e := range c.entries {
		if !e.expires.After(now) {
			delete(c.entries, k)
			c.evicted++
		}
	}
	if len(c.entries) < c.max {
		return
	}
	var oldestKey cacheKey
	var oldest time.Time
	first := true
	for k, e := range c.entries {
		if first || e.expires.Before(oldest) {
			oldestKey, oldest, first = k, e.expires, false
		}
	}
	if !first {
		delete(c.entries, oldestKey)
		c.evicted++
	}
}

func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *Cache) Stats() (hits, misses, evicted int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.evicted
}
