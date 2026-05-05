package resolver

import (
	"fmt"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Cache — простой in-memory LRU + TTL cache для DNS-ответов.
// Ключ: (qname, qtype), значение: dns.Msg + истечение по minTTL ответа.
//
// Sprint 2: заменить на ristretto или hashicorp/golang-lru/v2 для proper LRU.
// Сейчас sync.Map — простой и потокобезопасный, но без eviction.
type Cache struct {
	mu      sync.RWMutex
	entries map[string]*entry
	maxSize int
}

type entry struct {
	msg     *dns.Msg
	expires time.Time
}

func NewCache(maxSize int) (*Cache, error) {
	if maxSize <= 0 {
		return nil, fmt.Errorf("cache size must be > 0")
	}
	return &Cache{
		entries: make(map[string]*entry, maxSize),
		maxSize: maxSize,
	}, nil
}

func keyOf(q dns.Question) string {
	return q.Name + ":" + dns.TypeToString[q.Qtype]
}

func (c *Cache) Get(q dns.Question) (*dns.Msg, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[keyOf(q)]
	if !ok {
		return nil, false
	}
	if time.Now().After(e.expires) {
		return nil, false
	}
	return e.msg.Copy(), true
}

func (c *Cache) Set(q dns.Question, msg *dns.Msg) {
	ttl := minTTL(msg)
	if ttl == 0 {
		return // не кешируем без TTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	// Грубое eviction если переполнили — Sprint 2 заменим на proper LRU
	if len(c.entries) >= c.maxSize {
		for k := range c.entries {
			delete(c.entries, k)
			break
		}
	}

	c.entries[keyOf(q)] = &entry{
		msg:     msg.Copy(),
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	}
}

func minTTL(msg *dns.Msg) uint32 {
	var min uint32 = 0
	for _, rr := range msg.Answer {
		if min == 0 || rr.Header().Ttl < min {
			min = rr.Header().Ttl
		}
	}
	return min
}
