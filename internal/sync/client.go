// Package sync — клиент к control plane.
//
// Sprint 3: poll-based HTTP-клиент. Каждые `poll_interval` секунд edge
// дёргает GET /api/edge/profile/<config-id> для каждого активного profile
// и обновляет local store.
//
// Sprint 4: миграция на gRPC server-stream (push-based).
//
// Также: edge может работать в standalone-режиме (Sync.ControlPlaneURL == ""),
// тогда профили только из bootstrap-конфига.
package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
	"github.com/CyberScoper/vantagedns-server/edge/internal/filter"
)

type Client struct {
	cfg      config.SyncConfig
	store    *config.Store
	pipeline *filter.Pipeline
	logger   *zap.Logger
	http     *http.Client
}

func NewClient(cfg config.SyncConfig, store *config.Store, pipeline *filter.Pipeline, logger *zap.Logger) *Client {
	return &Client{
		cfg:      cfg,
		store:    store,
		pipeline: pipeline,
		logger:   logger,
		http:     &http.Client{Timeout: 10 * time.Second},
	}
}

// Run — главный цикл. Каждый интервал тащит конфиги всех известных профилей.
// Если ControlPlaneURL пустой — работает в standalone-режиме (только bootstrap).
func (c *Client) Run(ctx context.Context) {
	if c.cfg.ControlPlaneURL == "" {
		c.logger.Info("control plane disabled — running in standalone mode")
		<-ctx.Done()
		return
	}

	interval := c.cfg.PollInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}

	c.logger.Info("config sync started (poll mode)",
		zap.String("control_plane", c.cfg.ControlPlaneURL),
		zap.Duration("interval", interval),
	)

	t := time.NewTicker(interval)
	defer t.Stop()

	// Сразу первый sync без ожидания тика
	c.syncAllKnownProfiles(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.syncAllKnownProfiles(ctx)
		}
	}
}

// edgeProfileResp — должна совпадать со схемой /api/edge/profile/<config-id>
// из backend/app/api/edge.py (EdgeProfileResp).
type edgeProfileResp struct {
	ID                     uint64   `json:"id"`
	UserID                 uint64   `json:"user_id"`
	ConfigID               string   `json:"config_id"`
	EnabledBlocklists      []uint32 `json:"enabled_blocklists"`
	ParentalCategories     []string `json:"parental_categories"`
	BlockSafeSearch        bool     `json:"block_safe_search"`
	BlockYouTubeRestricted bool     `json:"block_youtube_restricted"`
	CustomBlocklist        []string `json:"custom_blocklist"`
	CustomAllowlist        []string `json:"custom_allowlist"`
	LogRetentionDays       int      `json:"log_retention_days"`
}

// syncAllKnownProfiles — обходит все config_id в local store + bootstrap и
// запрашивает свежий snapshot. Удаление профиля из control plane = 404, тогда
// удаляем из local store.
func (c *Client) syncAllKnownProfiles(ctx context.Context) {
	configIDs := c.store.ConfigIDs()
	for _, cid := range configIDs {
		if err := c.syncOne(ctx, cid); err != nil {
			c.logger.Warn("profile sync failed",
				zap.String("config_id", cid),
				zap.Error(err),
			)
		}
	}
}

// FetchOne — публичный helper для lazy-lookup от server-handler'а.
// Используется когда DoH-запрос приходит с неизвестным config-id: попытка
// один раз сходить в control plane. Если успех — профиль добавлен в store
// и handler может его сразу использовать.
func (c *Client) FetchOne(ctx context.Context, configID string) error {
	if c.cfg.ControlPlaneURL == "" {
		return fmt.Errorf("control plane disabled")
	}
	return c.syncOne(ctx, configID)
}

func (c *Client) syncOne(ctx context.Context, configID string) error {
	url := fmt.Sprintf("%s/api/edge/profile/%s", c.cfg.ControlPlaneURL, configID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if c.cfg.SharedToken != "" {
		req.Header.Set("X-Edge-Token", c.cfg.SharedToken)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// Профиль удалён в control plane → удаляем локально
		c.store.Delete(configID)
		c.logger.Info("profile deleted upstream, removed locally", zap.String("config_id", configID))
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var p edgeProfileResp
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return fmt.Errorf("decode: %w", err)
	}

	c.store.Set(&config.Profile{
		ID:                   p.ID,
		UserID:               p.UserID,
		ConfigID:             p.ConfigID,
		EnabledBlocklists:    p.EnabledBlocklists,
		ParentalCategories:   p.ParentalCategories,
		BlockSafeSearch:      p.BlockSafeSearch,
		BlockYouTubeRestrict: p.BlockYouTubeRestricted,
		CustomBlocklist:      p.CustomBlocklist,
		CustomAllowlist:      p.CustomAllowlist,
		LogRetentionDays:     p.LogRetentionDays,
	})
	return nil
}
