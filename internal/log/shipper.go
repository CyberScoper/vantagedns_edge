// Package log — query log shipper. Edge не пишет в ClickHouse напрямую —
// слишком много мелких inserts. Вместо этого batch'им и шлём в control plane
// через HTTP POST каждые 5 секунд (или 10000 events, что раньше).
//
// Sprint 5: миграция на gRPC streaming для меньшего overhead.
package log

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	batchSize     = 10000
	flushInterval = 5 * time.Second

	// Защита от overflow при недоступности control plane.
	// При max=10*batchSize удаляем старые events (drop oldest).
	maxBufferEvents = 10 * batchSize
)

// Event — одна запись query log.
//
// JSON-теги совпадают с QueryEvent в backend/app/api/edge.py — backend
// нормализует поля и пишет в ClickHouse.
type Event struct {
	Ts            time.Time `json:"ts"`
	ProfileID     uint64    `json:"profile_id"`
	ConfigID      string    `json:"config_id"`
	Qname         string    `json:"qname"`
	Qtype         uint16    `json:"qtype"`
	Action        string    `json:"action"`
	BlocklistID   uint32    `json:"blocklist_id"`
	Category      string    `json:"category"`
	ResolutionMs  uint16    `json:"resolution_ms"`
	ResponseCode  uint8     `json:"response_code"`
	ClientCountry string    `json:"client_country"`
	EdgeNode      string    `json:"edge_node"`
}

// Shipper — буфер + батч-отправщик.
type Shipper struct {
	controlURL  string
	sharedToken string
	nodeID      string
	logger      *zap.Logger
	http        *http.Client

	mu     sync.Mutex
	buffer []Event
	closed bool

	tickerStop chan struct{}
}

type Config struct {
	ControlPlaneURL string
	SharedToken     string
	NodeID          string
}

func NewShipper(cfg Config, logger *zap.Logger) *Shipper {
	s := &Shipper{
		controlURL:  cfg.ControlPlaneURL,
		sharedToken: cfg.SharedToken,
		nodeID:      cfg.NodeID,
		logger:      logger,
		http:        &http.Client{Timeout: 15 * time.Second},
		buffer:      make([]Event, 0, batchSize),
		tickerStop:  make(chan struct{}),
	}
	go s.tick()
	return s
}

// Push добавляет event в буфер. Не блокируется на сетевой отправке.
func (s *Shipper) Push(e Event) {
	if e.EdgeNode == "" {
		e.EdgeNode = s.nodeID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.buffer = append(s.buffer, e)
	// Drop-oldest если буфер переполнен (control plane долго недоступен).
	if len(s.buffer) > maxBufferEvents {
		drop := len(s.buffer) - maxBufferEvents
		s.buffer = s.buffer[drop:]
		s.logger.Warn("shipper buffer overflow, dropping oldest",
			zap.Int("dropped", drop))
	}
	if len(s.buffer) >= batchSize {
		go s.flush()
	}
}

// Flush — финализация при shutdown. Блокируется до отправки.
func (s *Shipper) Flush() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.tickerStop)
	}
	s.mu.Unlock()
	s.flush()
}

func (s *Shipper) tick() {
	t := time.NewTicker(flushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.flush()
		case <-s.tickerStop:
			return
		}
	}
}

func (s *Shipper) flush() {
	s.mu.Lock()
	if len(s.buffer) == 0 {
		s.mu.Unlock()
		return
	}
	batch := s.buffer
	s.buffer = make([]Event, 0, batchSize)
	s.mu.Unlock()

	if s.controlURL == "" {
		// Standalone-режим: control plane не настроен. Логируем количество.
		s.logger.Debug("shipper flush (standalone)", zap.Int("events", len(batch)))
		return
	}

	if err := s.send(batch); err != nil {
		// Возвращаем events обратно в буфер с приоритетом (front).
		s.mu.Lock()
		merged := make([]Event, 0, len(batch)+len(s.buffer))
		merged = append(merged, batch...)
		merged = append(merged, s.buffer...)
		// Trim если переполнили
		if len(merged) > maxBufferEvents {
			merged = merged[len(merged)-maxBufferEvents:]
		}
		s.buffer = merged
		s.mu.Unlock()
		s.logger.Warn("shipper send failed, events requeued",
			zap.Int("events", len(batch)),
			zap.Error(err))
	}
}

type ingestReq struct {
	Events []Event `json:"events"`
}

// send выполняет POST + retry/backoff: 1s → 5s → 30s.
//
// Тело — plain JSON (не gzip): FastAPI не распаковывает Content-Encoding:gzip
// автоматически. Sprint 5: добавим middleware на backend и включим gzip обратно.
func (s *Shipper) send(events []Event) error {
	body, err := json.Marshal(ingestReq{Events: events})
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	url := s.controlURL + "/api/edge/queries"
	backoffs := []time.Duration{1 * time.Second, 5 * time.Second, 30 * time.Second}

	var lastErr error
	for attempt, wait := range backoffs {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			cancel()
			return fmt.Errorf("new req: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if s.sharedToken != "" {
			req.Header.Set("X-Edge-Token", s.sharedToken)
		}

		resp, err := s.http.Do(req)
		cancel()
		if err != nil {
			lastErr = err
		} else {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				s.logger.Debug("shipper sent batch",
					zap.Int("events", len(events)),
					zap.Int("status", resp.StatusCode),
					zap.Int("attempt", attempt+1))
				return nil
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		}

		// Don't sleep after last attempt
		if attempt < len(backoffs)-1 {
			time.Sleep(wait)
		}
	}
	return lastErr
}
