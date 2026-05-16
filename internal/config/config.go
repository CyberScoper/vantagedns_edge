// Package config — config-id parsing, локальный store профилей.
//
// Edge не имеет персистентного хранилища конфига. При старте подключается к
// control plane по gRPC, получает snapshot всех активных профилей и держит
// их в памяти (sync.Map). Дельты приходят push'ем при изменении в дашборде.
package config

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// EdgeConfig — статичный конфиг ноды (не путать с user-profile).
// Загружается из /etc/vdns-edge/config.yaml.
type EdgeConfig struct {
	NodeID    string          `yaml:"node_id"` // "hel" / "vie" / ...
	Region    string          `yaml:"region"`  // "EU-North" / ...
	Server    ServerConfig    `yaml:"server"`
	Resolver  ResolverConfig  `yaml:"resolver"`
	Sync      SyncConfig      `yaml:"sync"`
	Metrics   MetricsConfig   `yaml:"metrics"`
	Bootstrap BootstrapConfig `yaml:"bootstrap"`
	Sentry    SentryConfig    `yaml:"sentry"`
}

type SentryConfig struct {
	DSN              string  `yaml:"dsn"`         // пусто = disabled
	Environment      string  `yaml:"environment"` // production / staging
	TracesSampleRate float64 `yaml:"traces_sample_rate"`
}

// BootstrapConfig — для standalone/MVP-режима. На production все профили и
// блок-листы приходят из control plane по gRPC, bootstrap.enabled=false.
type BootstrapConfig struct {
	Enabled               bool     `yaml:"enabled"`
	ConfigID              string   `yaml:"config_id"`         // 8 chars
	EnabledBlocklists     []uint32 `yaml:"enabled_blocklists"` // [1, 2, 3]
	CustomBlocklist       []string `yaml:"custom_blocklist"`
	CustomAllowlist       []string `yaml:"custom_allowlist"`
	LoadDefaultBlocklists bool     `yaml:"load_default_blocklists"` // download OISD/SB/AdGuard на старте
}

type ServerConfig struct {
	DoH   DoHConfig   `yaml:"doh"`
	DoT   DoTConfig   `yaml:"dot"`
	DoQ   DoQConfig   `yaml:"doq"`
	Plain PlainConfig `yaml:"plain"`
}

type DoHConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"` // ":443"
	CertPath   string `yaml:"cert_path"`
	KeyPath    string `yaml:"key_path"`
}

type DoTConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"` // ":853"
	CertPath   string `yaml:"cert_path"`
	KeyPath    string `yaml:"key_path"`
}

type DoQConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	CertPath   string `yaml:"cert_path"`
	KeyPath    string `yaml:"key_path"`
}

type PlainConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"` // ":53"
	// DefaultConfigID — Plain DNS не несёт config-id в протоколе.
	// Все запросы на :53 идут под этим профилем. Для self-host или MVP smoke.
	DefaultConfigID string `yaml:"default_config_id"`
}

type ResolverConfig struct {
	CacheSize int      `yaml:"cache_size"` // entries
	Upstreams []string `yaml:"upstreams"`  // ["127.0.0.1:5353", "1.1.1.1:53"]
}

type SyncConfig struct {
	// Sprint 3 (poll-based HTTP)
	ControlPlaneURL string        `yaml:"control_plane_url"` // "https://app.vantagedns.com"
	PollInterval    time.Duration `yaml:"poll_interval"`     // "30s"
	SharedToken     string        `yaml:"shared_token"`      // X-Edge-Token header

	// Sprint 4 (gRPC stream + mTLS) — оставлено для будущего
	ControlPlaneAddr string `yaml:"control_plane_addr"`
	ClientCertPath   string `yaml:"client_cert_path"`
	ClientKeyPath    string `yaml:"client_key_path"`
	CACertPath       string `yaml:"ca_cert_path"`
}

type MetricsConfig struct {
	ListenAddr string `yaml:"listen_addr"` // "127.0.0.1:9100"
}

func Load(path string) (*EdgeConfig, error) {
	// SECURITY: path приходит из --config CLI-флага и контролируется
	// оператором (systemd unit прописывает /etc/vdns-edge/config.yaml).
	// Untrusted-входа нет — gosec G304 не релевантен.
	b, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var c EdgeConfig
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if c.NodeID == "" {
		return nil, fmt.Errorf("node_id is required")
	}
	return &c, nil
}

// Profile — пользовательская конфигурация фильтра. Гидрируется из gRPC sync.
type Profile struct {
	ID                    uint64
	UserID                uint64
	ConfigID              string   // 8-char public ID, попадает в DoH path / DoT SNI
	EnabledBlocklists     []uint32 // ID активированных blocklist'ов
	ParentalCategories    []string // ["nsfw", "gambling", "violence"]
	BlockSafeSearch       bool
	BlockYouTubeRestrict  bool
	CustomBlocklist       []string            // исходные данные из control plane
	CustomAllowlist       []string            // исходные данные из control plane
	CustomBlockSet        map[string]struct{} // SECURITY (H-5): O(1) lookup set
	CustomAllowSet        map[string]struct{} // SECURITY (H-5): O(1) lookup set
	LogRetentionDays      int
}

// BuildSets строит CustomAllowSet / CustomBlockSet из slice-полей.
// Вызывать после каждого обновления профиля.
func (p *Profile) BuildSets() {
	p.CustomAllowSet = make(map[string]struct{}, len(p.CustomAllowlist))
	for _, d := range p.CustomAllowlist {
		p.CustomAllowSet[strings.ToLower(strings.TrimSuffix(d, "."))] = struct{}{}
	}
	p.CustomBlockSet = make(map[string]struct{}, len(p.CustomBlocklist))
	for _, d := range p.CustomBlocklist {
		p.CustomBlockSet[strings.ToLower(strings.TrimSuffix(d, "."))] = struct{}{}
	}
}

// Store — потокобезопасный in-memory store профилей.
type Store struct {
	mu       sync.RWMutex
	profiles map[string]*Profile // key = config_id
}

func NewStore() *Store {
	return &Store{profiles: make(map[string]*Profile)}
}

func (s *Store) Set(p *Profile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[p.ConfigID] = p
}

func (s *Store) Delete(configID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.profiles, configID)
}

func (s *Store) Get(configID string) (*Profile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[configID]
	return p, ok
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.profiles)
}

// ConfigIDs — список всех известных config-id, для batch-sync.
func (s *Store) ConfigIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.profiles))
	for cid := range s.profiles {
		out = append(out, cid)
	}
	return out
}
