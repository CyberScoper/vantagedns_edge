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

	// SECURITY (C-2): Negative caching — кэшируем NXDOMAIN и пустые ответы
	// с фиксированным TTL, чтобы предотвратить DNS Water Torture атаку.
	// Без negative cache каждый запрос несуществующего домена проходит
	// до upstream resolver, что позволяет исчерпать ресурсы через поток
	// случайных несуществующих поддоменов.
	const (
		negativeTTL uint32 = 60 // NXDOMAIN / NODATA — реально несуществующие
		servfailTTL uint32 = 5  // SERVFAIL — может быть transient upstream issue,
		// долго кешировать = ломать юзеру нормальные домены при глюке (c-3 fix)
		// SECURITY (cache-pollution): cap положительного TTL. Атакующий, который
		// контролирует authoritative-зону (q*.attacker.com), может выставить
		// TTL = 7 дней; каждый уникальный qname занимает слот пока не истечёт.
		// Через миллион запросов он вытесняет legit-домены и держит мусор в
		// памяти. 24h — компромисс между useful caching и attacker control.
		maxPositiveTTL uint32 = 24 * 3600
	)
	isNXDomain := msg.Rcode == dns.RcodeNameError
	isServfail := msg.Rcode == dns.RcodeServerFailure
	isNoData := msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0
	isNegative := isNXDomain || isServfail || isNoData

	if ttl == 0 {
		if !isNegative {
			return // положительный ответ без TTL — не кешируем
		}
		if isServfail {
			ttl = servfailTTL
		} else {
			ttl = negativeTTL
		}
	}
	// Даже если SERVFAIL пришёл с не-нулевым TTL — capим коротким, чтобы
	// transient upstream issue не зависал на минуту.
	if isServfail && ttl > servfailTTL {
		ttl = servfailTTL
	}
	// SECURITY (cache-pollution): cap положительного TTL независимо от того,
	// что прислал upstream. Без этого attacker-owned зона с TTL=1 неделя
	// держит свои garbage-домены в нашем кэше до eviction.
	if !isNegative && ttl > maxPositiveTTL {
		ttl = maxPositiveTTL
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// При переполнении: сначала пытаемся убрать истёкшие записи (cheap), и
	// только если ни одной — random-evict. Без expired-first pass случайное
	// удаление с равной вероятностью убивает свежий legit-ответ и
	// stale-garbage от attacker'а, что играет атакующему на руку.
	if len(c.entries) >= c.maxSize {
		now := time.Now()
		evicted := 0
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
				evicted++
				if evicted >= 16 {
					break
				}
			}
		}
		// Всё ещё переполнено — random evict один слот.
		if len(c.entries) >= c.maxSize {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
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
	// Для отрицательных ответов берём TTL из SOA записи (если есть)
	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			soaTTL := soa.Minttl
			if soaTTL > 3600 {
				soaTTL = 3600 // cap на 1 час
			}
			if min == 0 || soaTTL < min {
				min = soaTTL
			}
		}
	}
	return min
}
