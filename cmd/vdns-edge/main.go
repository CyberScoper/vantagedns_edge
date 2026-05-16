// vdns-edge — VantageDNS edge resolver.
//
// Один статический бинарник на каждой из 10 нод.
// Принимает DoH (HTTPS), DoT (TLS), DoQ (QUIC), Plain (UDP/TCP).
// Форвардит запрос к локальному unbound, фильтрует через Bloom-filter
// blocklist'ы, async-шипит query log в control plane.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/spf13/pflag"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns_edge/internal/config"
	"github.com/CyberScoper/vantagedns_edge/internal/filter"
	"github.com/CyberScoper/vantagedns_edge/internal/log"
	"github.com/CyberScoper/vantagedns_edge/internal/metrics"
	"github.com/CyberScoper/vantagedns_edge/internal/resolver"
	"github.com/CyberScoper/vantagedns_edge/internal/server"
	"github.com/CyberScoper/vantagedns_edge/internal/sync"
)

var version = "dev"

func main() {
	var (
		configPath = pflag.String("config", "/etc/vdns-edge/config.yaml", "path to YAML config")
		showVer    = pflag.Bool("version", false, "print version and exit")
	)
	pflag.Parse()

	if *showVer {
		fmt.Printf("vdns-edge %s\n", version)
		return
	}

	logger, _ := zap.NewProduction()
	defer logger.Sync() //nolint:errcheck

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatal("load config", zap.Error(err))
	}

	logger.Info("vdns-edge starting",
		zap.String("version", version),
		zap.String("node_id", cfg.NodeID),
		zap.String("region", cfg.Region),
	)

	// Sentry — error monitoring. Молча работает в no-op режиме если DSN пуст.
	if cfg.Sentry.DSN != "" {
		if err := sentry.Init(sentry.ClientOptions{
			Dsn:              cfg.Sentry.DSN,
			Environment:      cfg.Sentry.Environment,
			Release:          "vdns-edge@" + version,
			TracesSampleRate: cfg.Sentry.TracesSampleRate,
			ServerName:       cfg.NodeID,
			BeforeSend: func(event *sentry.Event, _ *sentry.EventHint) *sentry.Event {
				event.Tags["node_id"] = cfg.NodeID
				event.Tags["region"] = cfg.Region
				return event
			},
		}); err != nil {
			logger.Warn("sentry init failed", zap.Error(err))
		} else {
			logger.Info("sentry enabled", zap.String("env", cfg.Sentry.Environment))
			defer sentry.Flush(2 * time.Second)
			defer sentry.Recover()
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local config store — гидрируется из gRPC sync stream
	store := config.NewStore()

	// MVP: hardcoded test-профиль "test1234" с включёнными блок-листами.
	// В production это приходит из control plane через gRPC.
	if cfg.Bootstrap.Enabled {
		bootstrapProfile(store, cfg.Bootstrap)
		logger.Info("bootstrap profile loaded", zap.String("config_id", cfg.Bootstrap.ConfigID))
	}

	// Bloom-filter blocklists, hot-loaded из sync stream
	filterPipe := filter.New(store)

	// MVP: на старте скачиваем default-источники синхронно (15-30 секунд).
	// В production — приходят через gRPC, без сетевого запроса на старте.
	if cfg.Bootstrap.LoadDefaultBlocklists {
		loadDefaultBlocklists(ctx, filterPipe, logger)
	}

	// Forwarding-resolver к unbound + fallback
	rec, err := resolver.New(cfg.Resolver)
	if err != nil {
		logger.Fatal("init resolver", zap.Error(err))
	}

	// Async query log shipper — батчит и пушит в /api/edge/queries
	shipper := log.NewShipper(log.Config{
		ControlPlaneURL: cfg.Sync.ControlPlaneURL,
		SharedToken:     cfg.Sync.SharedToken,
		NodeID:          cfg.NodeID,
	}, logger)

	// gRPC client → control plane (Sprint 3).
	//
	// SECURITY: каждая фоновая горутина в обёртке safeGo — без recover panic
	// в poll-loop / SSE-stream / metrics-сервере положил бы весь процесс edge
	// (а с ним десятки тысяч активных DNS-коннектов). recover тут оправдан
	// именно как defense-in-depth: компрометированный control plane не должен
	// иметь право грохнуть edge через malformed payload.
	syncer := sync.NewClient(cfg.Sync, store, filterPipe, logger)
	safeGo(logger, "syncer.Run", func() { syncer.Run(ctx) })
	safeGo(logger, "syncer.RunStream", func() { syncer.RunStream(ctx) })

	// Prometheus metrics на :9100
	safeGo(logger, "metrics.Serve", func() { metrics.Serve(cfg.Metrics.ListenAddr, logger) })

	// DNS listeners
	srv := server.New(cfg.Server, store, filterPipe, rec, shipper, syncer, logger)
	if err := srv.Start(ctx); err != nil {
		logger.Fatal("start servers", zap.Error(err))
	}

	logger.Info("vdns-edge ready",
		zap.Int("profiles", store.Count()),
		zap.Strings("upstreams", cfg.Resolver.Upstreams),
	)

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	logger.Info("shutdown signal received")

	cancel()
	srv.Shutdown()
	shipper.Flush()
	logger.Info("vdns-edge stopped cleanly")
}

// safeGo запускает фоновую горутину с recover. Без него panic в любой из
// background-горутин (sync poll, SSE stream, metrics-сервер) валит весь
// процесс — а с ним все активные DoH/DoT/DoQ-соединения на ноде.
func safeGo(logger *zap.Logger, what string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logger.Error("background goroutine panic",
					zap.String("where", what),
					zap.Any("panic", r),
				)
			}
		}()
		fn()
	}()
}

func bootstrapProfile(store *config.Store, b config.BootstrapConfig) {
	p := &config.Profile{
		ID:                 1,
		UserID:             1,
		ConfigID:           b.ConfigID,
		EnabledBlocklists:  b.EnabledBlocklists,
		ParentalCategories: nil,
		BlockSafeSearch:    false,
		CustomBlocklist:    b.CustomBlocklist,
		CustomAllowlist:    b.CustomAllowlist,
		LogRetentionDays:   1,
	}
	// SECURITY: без BuildSets() поля CustomAllowSet/CustomBlockSet остаются nil,
	// и pipeline.Check() тихо пропускает любой кастомный allow/block из
	// bootstrap-конфига — fail-open в standalone-режиме.
	p.BuildSets()
	store.Set(p)
}

func loadDefaultBlocklists(ctx context.Context, pipe *filter.Pipeline, logger *zap.Logger) {
	for _, src := range filter.DefaultSources {
		start := time.Now()
		bctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		bl, err := filter.FetchAndBuild(bctx, src, 0.001)
		cancel()
		if err != nil {
			logger.Warn("blocklist fetch failed",
				zap.String("name", src.Name),
				zap.Error(err),
			)
			continue
		}
		pipe.SetBlocklist(bl)
		logger.Info("blocklist loaded",
			zap.String("name", src.Name),
			zap.Uint32("id", src.ID),
			zap.Duration("took", time.Since(start)),
		)
	}
}
