// Package server — DNS-listeners.
// Принимает DoH (HTTPS), DoT (TLS), DoQ (QUIC), Plain (UDP/TCP)
// и направляет в одну общую обработку: extract config-id → filter → resolve → log.
package server

import (
	"context"

	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
	"github.com/CyberScoper/vantagedns-server/edge/internal/filter"
	"github.com/CyberScoper/vantagedns-server/edge/internal/log"
	"github.com/CyberScoper/vantagedns-server/edge/internal/resolver"
	"github.com/CyberScoper/vantagedns-server/edge/internal/sync"
)

type Server struct {
	cfg      config.ServerConfig
	store    *config.Store
	pipeline *filter.Pipeline
	resolver *resolver.Resolver
	shipper  *log.Shipper
	syncer   *sync.Client // для lazy-fetch unknown config-id
	logger   *zap.Logger

	doh   *DoHServer
	dot   *DoTServer
	doq   *DoQServer
	plain *PlainServer
}

func New(
	cfg config.ServerConfig,
	store *config.Store,
	pipeline *filter.Pipeline,
	rec *resolver.Resolver,
	shipper *log.Shipper,
	syncer *sync.Client,
	logger *zap.Logger,
) *Server {
	s := &Server{
		cfg:      cfg,
		store:    store,
		pipeline: pipeline,
		resolver: rec,
		shipper:  shipper,
		syncer:   syncer,
		logger:   logger,
	}
	if cfg.DoH.Enabled {
		s.doh = NewDoH(cfg.DoH, s.handle, logger)
	}
	if cfg.DoT.Enabled {
		s.dot = NewDoT(cfg.DoT, s.handle, logger)
	}
	if cfg.DoQ.Enabled {
		s.doq = NewDoQ(cfg.DoQ, s.handle, logger)
	}
	if cfg.Plain.Enabled {
		s.plain = NewPlain(cfg.Plain, s.handle, logger)
	}
	return s
}

func (s *Server) Start(ctx context.Context) error {
	if s.doh != nil {
		go s.doh.Run(ctx)
	}
	if s.dot != nil {
		go s.dot.Run(ctx)
	}
	if s.doq != nil {
		go s.doq.Run(ctx)
	}
	if s.plain != nil {
		go s.plain.Run(ctx)
	}
	return nil
}

func (s *Server) Shutdown() {
	if s.doh != nil {
		s.doh.Shutdown()
	}
	if s.dot != nil {
		s.dot.Shutdown()
	}
	if s.doq != nil {
		s.doq.Shutdown()
	}
	if s.plain != nil {
		s.plain.Shutdown()
	}
}
