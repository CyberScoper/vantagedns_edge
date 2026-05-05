// Package sync — gRPC client к control plane.
// Поддерживает долгоживущий stream: получает config snapshot + дельты,
// шлёт обратно heartbeat и query-log batches.
package sync

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
	"github.com/CyberScoper/vantagedns-server/edge/internal/filter"
)

const reconnectDelay = 3 * time.Second

type Client struct {
	cfg      config.SyncConfig
	store    *config.Store
	pipeline *filter.Pipeline
	logger   *zap.Logger
}

func NewClient(cfg config.SyncConfig, store *config.Store, pipeline *filter.Pipeline, logger *zap.Logger) *Client {
	return &Client{
		cfg:      cfg,
		store:    store,
		pipeline: pipeline,
		logger:   logger,
	}
}

// Run — главный цикл. Подключается, получает stream, при разрыве переподключается.
// gRPC client + protobuf реализация — Sprint 3 (когда поднимем control plane gRPC сервис).
func (c *Client) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		err := c.connectAndStream(ctx)
		if err != nil {
			c.logger.Warn("config sync stream", zap.Error(err))
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(reconnectDelay):
		}
	}
}

// connectAndStream — установить gRPC соединение, получать snapshot + deltas.
// Заглушка для Sprint 1; реальная реализация в Sprint 3.
func (c *Client) connectAndStream(ctx context.Context) error {
	c.logger.Info("would connect to control plane",
		zap.String("addr", c.cfg.ControlPlaneAddr),
	)
	// Sprint 3: создать grpc.Dial(c.cfg.ControlPlaneAddr, mTLS creds),
	// открыть stream proto.ConfigSync/Subscribe, получать ConfigUpdate
	// сообщения и вызывать c.applyUpdate(...).
	<-ctx.Done()
	return ctx.Err()
}
