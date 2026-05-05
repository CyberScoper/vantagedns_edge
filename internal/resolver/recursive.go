// Package resolver — рекурсивный DNS-резолвер.
//
// Логика iteratively-querying от root → TLD → authoritative NS, как делают
// 1.1.1.1 / unbound. На старте — простая реализация, ~30ms p99 в EU.
// В Sprint 7+ можно поменять на embedded unbound через subprocess если упрёмся.
package resolver

import (
	"context"
	"fmt"
	"time"

	"github.com/miekg/dns"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

type Resolver struct {
	cache *Cache
	roots []string // root nameserver IPs, e.g. "198.41.0.4:53" (a.root-servers.net)
}

func New(cfg config.ResolverConfig) (*Resolver, error) {
	cache, err := NewCache(cfg.CacheSize)
	if err != nil {
		return nil, err
	}
	return &Resolver{
		cache: cache,
		roots: rootHints(),
	}, nil
}

// Resolve — главный публичный метод. Вызывается из server-listeners.
// Возвращает готовый dns.Msg для возврата клиенту.
func (r *Resolver) Resolve(ctx context.Context, q dns.Question) (*dns.Msg, time.Duration, error) {
	start := time.Now()

	// 1. Cache lookup
	if msg, hit := r.cache.Get(q); hit {
		return msg, time.Since(start), nil
	}

	// 2. Iterative resolution
	msg, err := r.iterative(ctx, q, r.roots)
	if err != nil {
		return nil, time.Since(start), fmt.Errorf("iterative: %w", err)
	}

	// 3. Cache write
	r.cache.Set(q, msg)

	return msg, time.Since(start), nil
}

// iterative — упрощённая итеративная резолюция. Реальный вариант должен
// уметь: chase CNAME, follow NS referrals, validate глубину, retry на TIMEOUT,
// minimise QNAME (RFC 7816). Здесь skeleton, доработать в Sprint 2-3.
func (r *Resolver) iterative(ctx context.Context, q dns.Question, servers []string) (*dns.Msg, error) {
	c := &dns.Client{
		Net:     "udp",
		Timeout: 2 * time.Second,
	}

	for _, s := range servers {
		m := new(dns.Msg)
		m.SetQuestion(q.Name, q.Qtype)
		m.RecursionDesired = false

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		resp, _, err := c.ExchangeContext(ctx, m, s)
		if err != nil {
			continue
		}
		if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
			return resp, nil
		}
		// Got referral (NS records in Authority section) — recurse
		if len(resp.Ns) > 0 {
			referrals := extractReferralIPs(resp)
			if len(referrals) > 0 {
				return r.iterative(ctx, q, referrals)
			}
		}
		if resp.Rcode == dns.RcodeNameError {
			return resp, nil
		}
	}

	return nil, fmt.Errorf("no answer from any server")
}

// extractReferralIPs вытягивает IPv4-адреса NS из Additional секции ответа.
func extractReferralIPs(resp *dns.Msg) []string {
	out := make([]string, 0, len(resp.Extra))
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String()+":53")
		}
	}
	return out
}
