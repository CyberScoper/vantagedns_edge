// vdns-edge — VantageDNS edge resolver.
//
// Один статический бинарник на каждой из 10 нод.
// Принимает DoH (HTTPS), DoT (TLS), DoQ (QUIC), Plain (UDP/TCP).
// Резолвит запрос рекурсивно (своя реализация), фильтрует по
// Bloom-filter blocklist'ам, пушит query log в control plane.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
	"github.com/CyberScoper/vantagedns-server/edge/internal/filter"
	"github.com/CyberScoper/vantagedns-server/edge/internal/log"
	"github.com/CyberScoper/vantagedns-server/edge/internal/metrics"
	"github.com/CyberScoper/vantagedns-server/edge/internal/resolver"
	"github.com/CyberScoper/vantagedns-server/edge/internal/server"
	"github.com/CyberScoper/vantagedns-server/edge/internal/sync"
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local config store — гидрируется из gRPC sync stream
	store := config.NewStore()

	// Bloom-filter blocklists, hot-loaded из sync stream
	filterPipe := filter.New(store)

	// Recursive resolver with in-memory cache
	rec, err := resolver.New(cfg.Resolver)
	if err != nil {
		logger.Fatal("init resolver", zap.Error(err))
	}

	// Async query log shipper — буфер + batch send to control plane
	shipper := log.NewShipper(cfg.Sync.ControlPlaneAddr, logger)

	// gRPC client → control plane: получаем config snapshot + дельты
	syncer := sync.NewClient(cfg.Sync, store, filterPipe, logger)
	go syncer.Run(ctx)

	// Prometheus metrics на :9100
	go metrics.Serve(cfg.Metrics.ListenAddr, logger)

	// DNS listeners — DoH, DoT, DoQ, Plain
	srv := server.New(cfg.Server, store, filterPipe, rec, shipper, logger)
	if err := srv.Start(ctx); err != nil {
		logger.Fatal("start servers", zap.Error(err))
	}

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
