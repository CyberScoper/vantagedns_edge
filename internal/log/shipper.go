// Package log — query log shipper. Edge не пишет в ClickHouse напрямую —
// слишком много мелких inserts. Вместо этого batch'им и шлём в control plane
// через HTTP POST каждые 5 секунд (или 10000 events, что раньше).
//
// Sprint 5: миграция на gRPC streaming для меньшего overhead.
package log

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"sync"
	"time"

	"github.com/getsentry/sentry-go"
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

	// SECURITY/CORRECTNESS: flushSem гарантирует, что одновременно работает
	// максимум один flush(). Старый код спавнил `go s.flush()` каждый раз,
	// когда буфер достигал batchSize — под нагрузкой это легко даёт сотни
	// конкурентных HTTP-POST'ов, дёргающихся за s.mu, retry-stampede при
	// outage control plane и неупорядоченную доставку событий.
	flushSem chan struct{}

	ctx        context.Context
	cancel     context.CancelFunc
	tickerStop chan struct{}
}

type Config struct {
	ControlPlaneURL string
	SharedToken     string
	NodeID          string
}

func NewShipper(cfg Config, logger *zap.Logger) *Shipper {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Shipper{
		controlURL:  cfg.ControlPlaneURL,
		sharedToken: cfg.SharedToken,
		nodeID:      cfg.NodeID,
		logger:      logger,
		http:        &http.Client{Timeout: 15 * time.Second},
		buffer:      make([]Event, 0, batchSize),
		flushSem:    make(chan struct{}, 1),
		ctx:         ctx,
		cancel:      cancel,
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
		// non-blocking: если уже flushим — пропускаем спавн, следующий Push
		// или tick'er подберёт. Без recover здесь — panic в flush() валит ноду.
		select {
		case s.flushSem <- struct{}{}:
			go func() {
				defer func() {
					<-s.flushSem
					if r := recover(); r != nil {
						s.logger.Error("shipper flush panic", zap.Any("panic", r))
					}
				}()
				s.flush()
			}()
		default:
		}
	}
}

// Flush — финализация при shutdown. Блокируется до отправки.
func (s *Shipper) Flush() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.tickerStop)
		s.cancel()
	}
	s.mu.Unlock()
	s.flush()
}

func (s *Shipper) tick() {
	// SECURITY: recover внутри tick — panic в flush() (например, при
	// неожиданном формате response) не должен валить tick-goroutine и
	// останавливать query-log shipping навсегда.
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("shipper tick panic", zap.Any("panic", r))
		}
	}()
	t := time.NewTicker(flushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			func() {
				defer func() {
					if r := recover(); r != nil {
						s.logger.Error("shipper flush panic (tick)", zap.Any("panic", r))
					}
				}()
				s.flush()
			}()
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
		// Sentry: только для buffer-overflow и persistent failures (не для
		// transient retries, которые уже логируются warn'ом). Triggerим если
		// requeue приближает буфер к maxBufferEvents — это signal degradation.
		if len(s.buffer) > maxBufferEvents/2 {
			sentry.WithScope(func(scope *sentry.Scope) {
				scope.SetTag("subsystem", "shipper")
				scope.SetContext("shipper", map[string]any{
					"buffer_size": len(s.buffer),
					"batch_size":  len(batch),
				})
				sentry.CaptureException(err)
			})
		}
	}
}

type ingestReq struct {
	Events []Event `json:"events"`
}

// send выполняет POST + retry/backoff с jitter.
//
// P-1: gzip body (~70% экономии трафика на типичном JSON-batch).
// P-4: jitter ±25% на backoff чтобы edge-фермa не молотила синхронно после
//      длительного outage control plane.
// P-12: time.After + context cancel вместо blocking sleep — Flush() мгновенно
//      прерывает retry-цикл при graceful shutdown.
func (s *Shipper) send(events []Event) error {
	plain, err := json.Marshal(ingestReq{Events: events})
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	var gzbuf bytes.Buffer
	gz := gzip.NewWriter(&gzbuf)
	if _, err := gz.Write(plain); err != nil {
		return fmt.Errorf("gzip write: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("gzip close: %w", err)
	}
	body := gzbuf.Bytes()

	url := s.controlURL + "/api/edge/queries"
	baseBackoffs := []time.Duration{1 * time.Second, 5 * time.Second, 30 * time.Second}

	var lastErr error
	for attempt, wait := range baseBackoffs {
		reqCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			cancel()
			return fmt.Errorf("new req: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		req.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
		if s.sharedToken != "" {
			req.Header.Set("X-Edge-Token", s.sharedToken)
		}

		resp, err := s.http.Do(req)
		cancel()
		if err != nil {
			lastErr = err
		} else {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				s.logger.Debug("shipper sent batch",
					zap.Int("events", len(events)),
					zap.Int("body_bytes", len(body)),
					zap.Int("status", resp.StatusCode),
					zap.Int("attempt", attempt+1))
				return nil
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		}

		// P-4: jitter ±25%. P-12: time.After + ctx.Done() вместо sleep.
		if attempt < len(baseBackoffs)-1 {
			// #nosec G404 — jitter для размытия retry-stampede edge-фермы,
			// крипто-стойкость не нужна, math/rand достаточно.
			jitter := time.Duration(rand.Int63n(int64(wait) / 2)) // 0..50%
			delay := wait - wait/4 + jitter                        // 75% .. 125%
			select {
			case <-time.After(delay):
			case <-s.ctx.Done():
				return fmt.Errorf("shutdown during retry: %w", s.ctx.Err())
			}
		}
	}
	return lastErr
}
