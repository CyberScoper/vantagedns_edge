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
	"io"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns_edge/internal/config"
	"github.com/CyberScoper/vantagedns_edge/internal/filter"
)

// SECURITY: жёсткие потолки на payload от control plane.
//
// Threat model: control plane на dev/staging иногда крутят разные люди,
// MITM в теории возможен если SharedToken утёк. Без cap'ов скомпрометированный
// бэкенд может прислать 4GB JSON-тело → OOM на edge. Числа подобраны под
// реалистичный профиль: 128 KiB JSON, 50K custom-доменов на профиль.
const (
	maxProfileBodyBytes = 128 * 1024
	maxCustomListLen    = 50_000
)

// negEntry — запись в negative cache (config_id которых нет в control plane).
type negEntry struct {
	expires time.Time
}

// SECURITY (H-3): negative cache для config_id с ответом 404.
// Без него каждый DNS-запрос с несуществующим config_id вызывает HTTP-запрос
// к control plane → Thundering Herd / amplification DoS на backend.
const negativeCacheTTL = 60 * time.Second

// P-6: cap negative cache size. Без лимита атакующий шлёт миллион случайных
// config_id и насилует RAM edge'а. При переполнении дропаем expired-первыми,
// если все валидны — random eviction.
const negativeCacheMaxSize = 100_000

type Client struct {
	cfg      config.SyncConfig
	store    *config.Store
	pipeline *filter.Pipeline
	logger   *zap.Logger
	http     *http.Client

	negMu  sync.Mutex
	negMap map[string]negEntry // config_id → expiry
}

func NewClient(cfg config.SyncConfig, store *config.Store, pipeline *filter.Pipeline, logger *zap.Logger) *Client {
	return &Client{
		cfg:      cfg,
		store:    store,
		pipeline: pipeline,
		logger:   logger,
		http:     &http.Client{Timeout: 10 * time.Second},
		negMap:   make(map[string]negEntry),
	}
}

func (c *Client) isNegativelyCached(configID string) bool {
	c.negMu.Lock()
	defer c.negMu.Unlock()
	e, ok := c.negMap[configID]
	if !ok {
		return false
	}
	if time.Now().After(e.expires) {
		delete(c.negMap, configID)
		return false
	}
	return true
}

func (c *Client) setNegativeCache(configID string) {
	c.negMu.Lock()
	defer c.negMu.Unlock()
	// P-6: при переполнении сначала чистим expired, потом random-evict.
	if len(c.negMap) >= negativeCacheMaxSize {
		now := time.Now()
		for k, v := range c.negMap {
			if now.After(v.expires) {
				delete(c.negMap, k)
			}
		}
		// Если всё ещё переполнено — drop random ~10% (map iteration order — random).
		if len(c.negMap) >= negativeCacheMaxSize {
			toDrop := negativeCacheMaxSize / 10
			for k := range c.negMap {
				if toDrop == 0 {
					break
				}
				delete(c.negMap, k)
				toDrop--
			}
		}
	}
	c.negMap[configID] = negEntry{expires: time.Now().Add(negativeCacheTTL)}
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
	// SECURITY (H-3): пропускаем HTTP-запрос если config_id в negative cache.
	if c.isNegativelyCached(configID) {
		return fmt.Errorf("config_id %s: not found (cached)", configID)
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
	// SECURITY: bound body до maxProfileBodyBytes — без этого
	// компрометированный/MITM control plane может прислать гигабайтный
	// JSON, json.Decoder читает до EOF.
	body := io.LimitReader(resp.Body, maxProfileBodyBytes+1)

	if resp.StatusCode == http.StatusNotFound {
		// Профиль удалён или никогда не существовал в control plane.
		c.store.Delete(configID)
		// SECURITY (H-3): кэшируем 404 на negativeCacheTTL,
		// чтобы не ходить в backend на каждый запрос с этим config_id.
		c.setNegativeCache(configID)
		c.logger.Info("profile not found upstream, negative-cached",
			zap.String("config_id", configID),
			zap.Duration("ttl", negativeCacheTTL),
		)
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var p edgeProfileResp
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields() // strict: schema-drift на control plane → ошибка, не молча
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	// SECURITY: control plane должен вернуть профиль с тем ConfigID, который
	// мы запросили. Иначе скомпрометированный backend может подменить профиль
	// (например, прислать профиль user_A на запрос user_B → cross-account
	// privilege escalation в фильтрах).
	if p.ConfigID != configID {
		return fmt.Errorf("config_id mismatch: requested %q, got %q", configID, p.ConfigID)
	}
	// SECURITY: cap размеры списков. Без этого compromised control plane
	// шлёт 10M-длинный CustomBlocklist → BuildSets() allocates 10M-entry map.
	if len(p.CustomBlocklist) > maxCustomListLen {
		p.CustomBlocklist = p.CustomBlocklist[:maxCustomListLen]
	}
	if len(p.CustomAllowlist) > maxCustomListLen {
		p.CustomAllowlist = p.CustomAllowlist[:maxCustomListLen]
	}

	prof := &config.Profile{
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
	}
	// SECURITY (H-5): строим O(1)-lookup set'ы из slice'ов.
	prof.BuildSets()
	c.store.Set(prof)
	return nil
}
