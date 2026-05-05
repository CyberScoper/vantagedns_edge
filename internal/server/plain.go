package server

import (
	"context"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

// PlainServer — Plain DNS UDP/TCP listener для совместимости и self-hosted-режима.
// В production главные транспорты — DoH/DoT/DoQ. Plain :53 без шифрования
// подходит для нод за privates-перерwhokrytiyem (например, dns.vantagedns.com
// в локальной сети по вашему IP) или для self-hosted vdns-edge.
//
// На публичных edge :53 либо отключают, либо разрешают только из локальной сети,
// иначе риск амплификации (хоть и low — мы не auth).
type PlainServer struct {
	cfg    config.PlainConfig
	handle HandlerFunc
	logger *zap.Logger
	udp    *dns.Server
	tcp    *dns.Server
}

func NewPlain(cfg config.PlainConfig, handle HandlerFunc, logger *zap.Logger) *PlainServer {
	return &PlainServer{cfg: cfg, handle: handle, logger: logger}
}

func (s *PlainServer) Run(ctx context.Context) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		// Plain DNS не несёт config-id — используем default config из ENV.
		// На production это либо disabled, либо routes к default fallback profile.
		configID := "default0" // 8 chars; можно сделать конфигурируемым
		resp := s.handle(ctx, configID, req)
		_ = w.WriteMsg(resp)
	})

	s.udp = &dns.Server{Addr: s.cfg.ListenAddr, Net: "udp", Handler: mux}
	s.tcp = &dns.Server{Addr: s.cfg.ListenAddr, Net: "tcp", Handler: mux}

	s.logger.Info("Plain DNS listening (UDP+TCP)", zap.String("addr", s.cfg.ListenAddr))

	go func() {
		if err := s.udp.ListenAndServe(); err != nil {
			s.logger.Error("plain UDP", zap.Error(err))
		}
	}()
	go func() {
		if err := s.tcp.ListenAndServe(); err != nil {
			s.logger.Error("plain TCP", zap.Error(err))
		}
	}()

	<-ctx.Done()
}

func (s *PlainServer) Shutdown() {
	if s.udp != nil {
		_ = s.udp.Shutdown()
	}
	if s.tcp != nil {
		_ = s.tcp.Shutdown()
	}
}
