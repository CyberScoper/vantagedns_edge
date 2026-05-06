// Package resolver — forwarding-резолвер.
//
// Strategy: vdns-edge форвардит запросы к локальному unbound (sidecar контейнер
// на той же ноде), который и делает реальную рекурсию. Это паттерн NextDNS:
// edge service занимается auth/filter/log, а реальное разрешение делает
// production-grade recursive resolver.
//
// Преимущества:
//   - unbound battle-tested, DNSSEC-validating, RFC-compliant
//   - меньше surface для багов в нашем коде
//   - resolver package изолирован → легко swap на own implementation позже
//
// Если unbound недоступен — fallback на configured upstream (1.1.1.1/9.9.9.9).
package resolver

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

// Resolver — DNS-resolver, форвардит к upstream'ам с fallback chain.
//
// P-8: lock-free статистика через atomic.Uint64 — никаких race condition
// между bump() и Stats() даже без lock'а.
type Resolver struct {
	upstreams []string // ["127.0.0.1:5353", "1.1.1.1:53"]
	cache     *Cache
	clientUDP *dns.Client
	clientTCP *dns.Client

	hits     atomic.Uint64
	misses   atomic.Uint64
	upErrors atomic.Uint64
}

func New(cfg config.ResolverConfig) (*Resolver, error) {
	upstreams := cfg.Upstreams
	if len(upstreams) == 0 {
		// Дефолт: локальный unbound, fallback на public DNS
		upstreams = []string{"127.0.0.1:5353", "1.1.1.1:53", "9.9.9.9:53"}
	}
	cache, err := NewCache(cfg.CacheSize)
	if err != nil {
		return nil, err
	}
	return &Resolver{
		upstreams: upstreams,
		cache:     cache,
		clientUDP: &dns.Client{Net: "udp", Timeout: 2 * time.Second},
		clientTCP: &dns.Client{Net: "tcp", Timeout: 4 * time.Second},
	}, nil
}

// Resolve — главный публичный метод. Cache-aware форвардинг.
// Возвращает (msg, duration, cached, err) — cached=true означает что ответ
// взят из локального кэша edge'а (всегда <1ms), без обращения к unbound/upstream.
func (r *Resolver) Resolve(ctx context.Context, q dns.Question) (*dns.Msg, time.Duration, bool, error) {
	start := time.Now()

	// 1. Cache lookup
	if msg, hit := r.cache.Get(q); hit {
		r.hits.Add(1)
		return msg, time.Since(start), true, nil
	}
	r.misses.Add(1)

	// 2. Forward к upstream'ам в порядке приоритета
	msg, err := r.forward(ctx, q)
	if err != nil {
		r.upErrors.Add(1)
		return nil, time.Since(start), false, err
	}

	// 3. Cache write (только если ответ не truncated)
	if !msg.Truncated {
		r.cache.Set(q, msg)
	}

	return msg, time.Since(start), false, nil
}

// forward — посылает запрос upstream'ам в порядке fallback chain.
// Первый отвечающий выигрывает. UDP сначала, TCP при truncated.
func (r *Resolver) forward(ctx context.Context, q dns.Question) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, true) // EDNS0 + DNSSEC OK

	var lastErr error
	var lastResp *dns.Msg
	for _, up := range r.upstreams {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		resp, _, err := r.clientUDP.ExchangeContext(ctx, m, up)
		if err != nil {
			lastErr = err
			continue
		}

		// Truncated → retry over TCP с тем же upstream
		if resp.Truncated {
			respTCP, _, errTCP := r.clientTCP.ExchangeContext(ctx, m, up)
			if errTCP == nil {
				resp = respTCP
			} else {
				// TCP не сработал, попробуем следующий upstream
				lastErr = errTCP
				continue
			}
		}

		// SERVFAIL / REFUSED от первого upstream'а часто означает transient
		// glitch (unbound DNSSEC validation timed out, root NS slow, etc).
		// Не отдаём клиенту такой ответ как финальный — пробуем следующий
		// upstream (1.1.1.1, 9.9.9.9). Если все вернут SERVFAIL — клиент
		// всё-таки получит SERVFAIL, но шанс recovery куда выше.
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			lastErr = fmt.Errorf("upstream %s returned %s for %s",
				up, dns.RcodeToString[resp.Rcode], q.Name)
			// Запоминаем последний неудачный resp на случай если все upstream'ы
			// одинаково SERVFAIL'ят — лучше отдать его, чем error.
			lastResp = resp
			continue
		}

		return resp, nil
	}

	// Все upstream'ы вернули SERVFAIL/REFUSED — отдаём последний такой
	// ответ клиенту (cache.Set его всё равно подрежет до 5s TTL).
	if lastResp != nil {
		return lastResp, nil
	}

	if lastErr == nil {
		lastErr = errors.New("no upstreams configured")
	}
	return nil, fmt.Errorf("all upstreams failed: %w", lastErr)
}

// Stats — текущие cache hit rate и ошибки. Снимается в metrics.
type Stats struct {
	Hits     uint64
	Misses   uint64
	UpErrors uint64
}

func (r *Resolver) Stats() Stats {
	return Stats{
		Hits:     r.hits.Load(),
		Misses:   r.misses.Load(),
		UpErrors: r.upErrors.Load(),
	}
}
