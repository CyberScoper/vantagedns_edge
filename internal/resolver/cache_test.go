package resolver

import (
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// helpers

func newQ(name string, qtype uint16) dns.Question {
	return dns.Question{Name: dns.Fqdn(name), Qtype: qtype, Qclass: dns.ClassINET}
}

func aRecord(name string, ttl uint32, ip string) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   []byte{1, 2, 3, 4}, // ip ignored for parsing here
	}
}

func makeMsg(rcode int, answers []dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.Rcode = rcode
	m.Answer = answers
	return m
}

func makeSOA(ns string, minTtl uint32) *dns.SOA {
	return &dns.SOA{
		Hdr:    dns.RR_Header{Name: dns.Fqdn(ns), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Minttl: minTtl,
	}
}

// NewCache

func TestNewCache_RejectsZeroSize(t *testing.T) {
	if _, err := NewCache(0); err == nil {
		t.Fatal("expected error for maxSize=0")
	}
}

func TestNewCache_RejectsNegativeSize(t *testing.T) {
	if _, err := NewCache(-1); err == nil {
		t.Fatal("expected error for maxSize<0")
	}
}

func TestNewCache_AcceptsPositiveSize(t *testing.T) {
	c, err := NewCache(100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c == nil {
		t.Fatal("cache must not be nil")
	}
}

// keyOf

func TestKeyOf_DistinguishesQtype(t *testing.T) {
	if keyOf(newQ("example.com", dns.TypeA)) == keyOf(newQ("example.com", dns.TypeAAAA)) {
		t.Fatal("A and AAAA must produce different keys")
	}
}

// Get / Set basic

func TestSetGet_Roundtrip(t *testing.T) {
	c, _ := NewCache(10)
	q := newQ("example.com", dns.TypeA)
	msg := makeMsg(dns.RcodeSuccess, []dns.RR{aRecord("example.com", 300, "1.2.3.4")})
	c.Set(q, msg)

	got, ok := c.Get(q)
	if !ok {
		t.Fatal("expected cached msg")
	}
	if got.Rcode != dns.RcodeSuccess {
		t.Errorf("rcode mismatch: %d", got.Rcode)
	}
}

func TestGet_MissForUnknownKey(t *testing.T) {
	c, _ := NewCache(10)
	if _, ok := c.Get(newQ("nothere.com", dns.TypeA)); ok {
		t.Fatal("expected miss")
	}
}

func TestGet_ReturnsCopy(t *testing.T) {
	// Мутация возвращённого msg не должна затронуть кэш.
	c, _ := NewCache(10)
	q := newQ("example.com", dns.TypeA)
	msg := makeMsg(dns.RcodeSuccess, []dns.RR{aRecord("example.com", 300, "1.2.3.4")})
	c.Set(q, msg)

	out1, _ := c.Get(q)
	out1.Rcode = dns.RcodeRefused

	out2, _ := c.Get(q)
	if out2.Rcode != dns.RcodeSuccess {
		t.Errorf("cache contaminated by caller mutation: %d", out2.Rcode)
	}
}

// TTL expiration

func TestSet_PositiveAnswerWithZeroTTLNotCached(t *testing.T) {
	c, _ := NewCache(10)
	q := newQ("example.com", dns.TypeA)
	msg := makeMsg(dns.RcodeSuccess, []dns.RR{aRecord("example.com", 0, "1.2.3.4")})
	c.Set(q, msg)

	if _, ok := c.Get(q); ok {
		t.Fatal("zero-TTL positive answer should not be cached")
	}
}

func TestSet_ExpiredEntryReturnsMiss(t *testing.T) {
	c, _ := NewCache(10)
	q := newQ("example.com", dns.TypeA)
	// TTL = 1 sec, имитируем истёкшее вручную через manipulating internal.
	msg := makeMsg(dns.RcodeSuccess, []dns.RR{aRecord("example.com", 1, "1.2.3.4")})
	c.Set(q, msg)

	// Принудительно сделаем entry expired.
	c.mu.Lock()
	for k := range c.entries {
		c.entries[k].expires = time.Now().Add(-1 * time.Second)
	}
	c.mu.Unlock()

	if _, ok := c.Get(q); ok {
		t.Fatal("expected miss for expired entry")
	}
}

// Negative caching (C-2)

func TestSet_NXDomainCachedEvenWithZeroTTL(t *testing.T) {
	c, _ := NewCache(10)
	q := newQ("nxdomain.example", dns.TypeA)
	msg := makeMsg(dns.RcodeNameError, nil) // NXDOMAIN
	c.Set(q, msg)

	got, ok := c.Get(q)
	if !ok {
		t.Fatal("NXDOMAIN should be negatively cached (C-2 fix)")
	}
	if got.Rcode != dns.RcodeNameError {
		t.Errorf("rcode lost: %d", got.Rcode)
	}
}

func TestSet_NoDataCached(t *testing.T) {
	// rcode=NOERROR + 0 answers = NODATA
	c, _ := NewCache(10)
	q := newQ("nodata.example", dns.TypeAAAA)
	msg := makeMsg(dns.RcodeSuccess, nil)
	c.Set(q, msg)

	if _, ok := c.Get(q); !ok {
		t.Fatal("NODATA should be negatively cached")
	}
}

func TestSet_ServfailCachedWithShortTTL(t *testing.T) {
	c, _ := NewCache(10)
	q := newQ("servfail.example", dns.TypeA)
	msg := makeMsg(dns.RcodeServerFailure, nil)
	c.Set(q, msg)

	// Должно закэшироваться с TTL=5s (servfailTTL).
	got, ok := c.Get(q)
	if !ok {
		t.Fatal("SERVFAIL должен быть закэширован short-TTL")
	}
	if got.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode lost: %d", got.Rcode)
	}

	// Проверим что expires close to now + 5s.
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, e := range c.entries {
		expectedEnd := time.Now().Add(5 * time.Second)
		if e.expires.After(expectedEnd.Add(2 * time.Second)) {
			t.Errorf("servfail TTL too long: %v vs expected ~5s", e.expires.Sub(time.Now()))
		}
	}
}

func TestSet_ServfailCappedEvenIfUpstreamSentLongTTL(t *testing.T) {
	// Гипотетически upstream возвращает SERVFAIL с TTL=300 — мы capим.
	c, _ := NewCache(10)
	q := newQ("badup.example", dns.TypeA)
	msg := makeMsg(dns.RcodeServerFailure, []dns.RR{aRecord("badup.example", 300, "1.2.3.4")})
	c.Set(q, msg)

	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, e := range c.entries {
		// Должно быть не больше 5+2s буфера
		if e.expires.Sub(time.Now()) > 10*time.Second {
			t.Errorf("servfail TTL not capped: %v", e.expires.Sub(time.Now()))
		}
	}
}

// minTTL

func TestMinTTL_PicksSmallestPositive(t *testing.T) {
	msg := makeMsg(dns.RcodeSuccess, []dns.RR{
		aRecord("a", 600, "1.1.1.1"),
		aRecord("a", 60, "1.1.1.2"),
		aRecord("a", 300, "1.1.1.3"),
	})
	if got := minTTL(msg); got != 60 {
		t.Errorf("expected 60, got %d", got)
	}
}

func TestMinTTL_EmptyAnswerReturnsZero(t *testing.T) {
	if got := minTTL(makeMsg(dns.RcodeSuccess, nil)); got != 0 {
		t.Errorf("expected 0, got %d", got)
	}
}

func TestMinTTL_UsesSOAForNegative(t *testing.T) {
	msg := makeMsg(dns.RcodeNameError, nil)
	msg.Ns = []dns.RR{makeSOA("example.com", 300)}
	if got := minTTL(msg); got != 300 {
		t.Errorf("expected 300 from SOA, got %d", got)
	}
}

func TestMinTTL_SOACapsAt3600(t *testing.T) {
	msg := makeMsg(dns.RcodeNameError, nil)
	msg.Ns = []dns.RR{makeSOA("example.com", 86400)} // 24h
	if got := minTTL(msg); got != 3600 {
		t.Errorf("SOA TTL must cap at 3600, got %d", got)
	}
}

// Eviction (грубая, "remove first random key")

func TestSet_EvictsWhenAtCap(t *testing.T) {
	c, _ := NewCache(2)
	for _, name := range []string{"a", "b", "c"} {
		q := newQ(name+".example", dns.TypeA)
		msg := makeMsg(dns.RcodeSuccess, []dns.RR{aRecord(name+".example", 300, "1.1.1.1")})
		c.Set(q, msg)
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.entries) > 2 {
		t.Errorf("cache exceeded maxSize: %d", len(c.entries))
	}
}

// Concurrent access

func TestConcurrentSetGet_NoRace(t *testing.T) {
	c, _ := NewCache(100)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			q := newQ("conc.example", dns.TypeA)
			msg := makeMsg(dns.RcodeSuccess, []dns.RR{aRecord("conc.example", 300, "1.1.1.1")})
			c.Set(q, msg)
		}(i)
		go func() {
			defer wg.Done()
			_, _ = c.Get(newQ("conc.example", dns.TypeA))
		}()
	}
	wg.Wait()
}
