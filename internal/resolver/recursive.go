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
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

// Resolver — DNS-resolver, форвардит к upstream'ам с fallback chain.
type Resolver struct {
	upstreams []string // ["127.0.0.1:5353", "1.1.1.1:53"]
	cache     *Cache
	clientUDP *dns.Client
	clientTCP *dns.Client

	// Простая статистика
	mu        sync.Mutex
	hits      uint64
	misses    uint64
	upErrors  uint64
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
func (r *Resolver) Resolve(ctx context.Context, q dns.Question) (*dns.Msg, time.Duration, error) {
	start := time.Now()

	// 1. Cache lookup
	if msg, hit := r.cache.Get(q); hit {
		r.bump(&r.hits)
		return msg, time.Since(start), nil
	}
	r.bump(&r.misses)

	// 2. Forward к upstream'ам в порядке приоритета
	msg, err := r.forward(ctx, q)
	if err != nil {
		r.bump(&r.upErrors)
		return nil, time.Since(start), err
	}

	// 3. Cache write (только если ответ не truncated)
	if !msg.Truncated {
		r.cache.Set(q, msg)
	}

	return msg, time.Since(start), nil
}

// forward — посылает запрос upstream'ам в порядке fallback chain.
// Первый отвечающий выигрывает. UDP сначала, TCP при truncated.
func (r *Resolver) forward(ctx context.Context, q dns.Question) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, true) // EDNS0 + DNSSEC OK

	var lastErr error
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
				return respTCP, nil
			}
			// TCP не сработал, попробуем следующий upstream
			lastErr = errTCP
			continue
		}

		return resp, nil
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
	r.mu.Lock()
	defer r.mu.Unlock()
	return Stats{Hits: r.hits, Misses: r.misses, UpErrors: r.upErrors}
}

func (r *Resolver) bump(p *uint64) {
	r.mu.Lock()
	*p++
	r.mu.Unlock()
}
