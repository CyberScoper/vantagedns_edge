package server

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns_edge/internal/filter"
	"github.com/CyberScoper/vantagedns_edge/internal/log"
)

// handle — общая обработка одного DNS-запроса для всех протоколов.
// Принимает уже распарсенный config_id (из path / SNI / etc.).
//
// Возвращает готовый response *dns.Msg.
func (s *Server) handle(ctx context.Context, configID string, req *dns.Msg) *dns.Msg {
	start := time.Now()

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = false
	resp.RecursionAvailable = true

	// SECURITY: явно отвергаем не-QUERY opcodes (UPDATE / NOTIFY / IQUERY / STATUS).
	// Мы — recursive resolver, не auth, и не должны обслуживать dynamic-update
	// или zone-notify запросы — каждый такой запрос на публичном :443/:853/:53
	// это либо misconfigured клиент, либо разведка / amplification-вектор.
	// req.Opcode хранится как 4-bit поле; QUERY == 0.
	if req.Opcode != dns.OpcodeQuery {
		resp.Rcode = dns.RcodeNotImplemented
		return resp
	}
	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	q := req.Question[0]
	// SECURITY: единственный валидный класс — IN. CH/HS — служебные
	// (CHAOS — debug-инфа об сервере), их публиковать не должны.
	if q.Qclass != dns.ClassINET {
		resp.Rcode = dns.RcodeRefused
		return resp
	}
	qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	// 1. Lookup профиля по config-id; если miss — lazy-fetch из control plane
	profile, ok := s.store.Get(configID)
	if !ok && s.syncer != nil {
		fetchCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.syncer.FetchOne(fetchCtx, configID)
		cancel()
		if err == nil {
			profile, ok = s.store.Get(configID)
		}
	}
	if !ok {
		// Неизвестный config_id → REFUSED
		resp.Rcode = dns.RcodeRefused
		s.shipper.Push(log.Event{
			Ts:           time.Now(),
			ConfigID:     configID,
			Qname:        qname,
			Qtype:        q.Qtype,
			Action:       "refused",
			ResponseCode: dns.RcodeRefused,
		})
		return resp
	}

	// 2. Filter pipeline
	r := s.pipeline.Check(profile, qname)
	if r.Action == filter.ActionBlock {
		applyBlock(resp, q)
		s.shipper.Push(log.Event{
			Ts:           time.Now(),
			ProfileID:    profile.ID,
			ConfigID:     configID,
			Qname:        qname,
			Qtype:        q.Qtype,
			Action:       "blocked",
			BlocklistID:  r.BlocklistID,
			Category:     r.Category,
			ResolutionMs: msFromDuration(time.Since(start)),
			ResponseCode: dns.RcodeSuccess,
		})
		return resp
	}

	// 3. Recursive resolution
	answer, took, cached, err := s.resolver.Resolve(ctx, q)
	if err != nil {
		s.logger.Warn("resolve failed", zap.String("qname", qname), zap.Error(err))
		resp.Rcode = dns.RcodeServerFailure
		s.shipper.Push(log.Event{
			Ts:           time.Now(),
			ProfileID:    profile.ID,
			ConfigID:     configID,
			Qname:        qname,
			Qtype:        q.Qtype,
			Action:       "servfail",
			ResolutionMs: msFromDuration(took),
			ResponseCode: dns.RcodeServerFailure,
		})
		return resp
	}

	// Перекладываем ответ в наш resp
	resp.Answer = answer.Answer
	resp.Ns = answer.Ns
	resp.Extra = answer.Extra
	resp.Rcode = answer.Rcode

	action := "allowed"
	if cached {
		action = "cached"
	} else if took < 5*time.Millisecond {
		// Edge cache miss, но upstream Unbound отдал из своего кэша.
		// Юзеру это та же скорость — отделять смысла нет, помечаем как cached.
		action = "cached"
	}
	s.shipper.Push(log.Event{
		Ts:           time.Now(),
		ProfileID:    profile.ID,
		ConfigID:     configID,
		Qname:        qname,
		Qtype:        q.Qtype,
		Action:       action,
		ResolutionMs: msFromDuration(took),
		ResponseCode: clampRcode(answer.Rcode),
	})
	return resp
}

// clampRcode сужает DNS Rcode (int, EDNS даёт до 12 бит) в uint8 с
// явным bound check. gosec (G115) флажит implicit narrowing — корректные
// rcode'ы умещаются в 0..255, аномальные плющим в SERVFAIL (2).
func clampRcode(rc int) uint8 {
	if rc < 0 || rc > 255 {
		return 2
	}
	return uint8(rc)
}

// msFromDuration — корректное округление длительности в мс. Sub-ms запросы
// (cache hits) показываем как 1ms вместо 0, чтобы UI не вводил в заблуждение
// "ping=0?". uint16 max 65535ms — для совсем медленных recurses обрезаем.
func msFromDuration(d time.Duration) uint16 {
	if d <= 0 {
		return 0
	}
	ms := d.Microseconds() / 1000
	if ms == 0 {
		return 1
	}
	if ms > 65535 {
		return 65535
	}
	return uint16(ms) // #nosec G115 — bound-checked выше
}

// recoverGoroutine — defense-in-depth обёртка для всех handler-горутин
// (DoT handleConn, DoQ handleConn / handleStream, plain DNS mux-callback).
// Без recover() panic в одном клиентском соединении валит ВЕСЬ процесс edge —
// один битый DNS-message может убить ноду. http.Server (DoH) уже recover'ит
// сам, miekg/dns тоже отчасти, но симметрия с DoT/DoQ требует явного слоя.
// Логируем panic в zap (структурно) — Sentry подхватит через свой hook,
// если он подключён в bootstrap'е.
func recoverGoroutine(logger *zap.Logger, what string) {
	if r := recover(); r != nil {
		logger.Error("goroutine panic recovered",
			zap.String("where", what),
			zap.Any("panic", r),
		)
	}
}

// applyBlock пишет в resp "domain заблокирован" — стандартный NextDNS-pattern.
// A и AAAA отвечают 0.0.0.0 / ::, остальные типы — NXDOMAIN.
func applyBlock(resp *dns.Msg, q dns.Question) {
	switch q.Qtype {
	case dns.TypeA:
		rr, _ := dns.NewRR(q.Name + " 60 IN A 0.0.0.0")
		resp.Answer = append(resp.Answer, rr)
	case dns.TypeAAAA:
		rr, _ := dns.NewRR(q.Name + " 60 IN AAAA ::")
		resp.Answer = append(resp.Answer, rr)
	default:
		resp.Rcode = dns.RcodeNameError // NXDOMAIN
	}
}
