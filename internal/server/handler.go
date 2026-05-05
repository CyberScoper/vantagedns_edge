package server

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/filter"
	"github.com/CyberScoper/vantagedns-server/edge/internal/log"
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

	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	q := req.Question[0]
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
			ResolutionMs: uint16(time.Since(start).Milliseconds()),
			ResponseCode: dns.RcodeSuccess,
		})
		return resp
	}

	// 3. Recursive resolution
	answer, took, err := s.resolver.Resolve(ctx, q)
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
			ResolutionMs: uint16(took.Milliseconds()),
			ResponseCode: dns.RcodeServerFailure,
		})
		return resp
	}

	// Перекладываем ответ в наш resp
	resp.Answer = answer.Answer
	resp.Ns = answer.Ns
	resp.Extra = answer.Extra
	resp.Rcode = answer.Rcode

	s.shipper.Push(log.Event{
		Ts:           time.Now(),
		ProfileID:    profile.ID,
		ConfigID:     configID,
		Qname:        qname,
		Qtype:        q.Qtype,
		Action:       "allowed",
		ResolutionMs: uint16(took.Milliseconds()),
		ResponseCode: uint8(answer.Rcode),
	})
	return resp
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
