// Package log — query log shipper. Edge не пишет в ClickHouse напрямую —
// слишком много мелких inserts. Вместо этого batch'им и шлём в control plane
// через gRPC streaming каждые 5 секунд (или 10000 events, что раньше).
package log

import (
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	batchSize     = 10000
	flushInterval = 5 * time.Second
)

// Event — одна запись query log.
type Event struct {
	Ts            time.Time
	ProfileID     uint64
	ConfigID      string
	Qname         string
	Qtype         uint16
	Action        string // "allowed" / "blocked" / "cached" / "refused" / "servfail"
	BlocklistID   uint32
	Category      string
	ResolutionMs  uint16
	ResponseCode  uint8
	ClientCountry string
}

// Shipper — буфер + батч-отправщик.
type Shipper struct {
	controlAddr string
	logger      *zap.Logger

	mu     sync.Mutex
	buffer []Event
	closed bool

	tickerStop chan struct{}
}

func NewShipper(controlAddr string, logger *zap.Logger) *Shipper {
	s := &Shipper{
		controlAddr: controlAddr,
		logger:      logger,
		buffer:      make([]Event, 0, batchSize),
		tickerStop:  make(chan struct{}),
	}
	go s.tick()
	return s
}

func (s *Shipper) Push(e Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.buffer = append(s.buffer, e)
	if len(s.buffer) >= batchSize {
		go s.flush()
	}
}

func (s *Shipper) Flush() {
	s.mu.Lock()
	s.closed = true
	close(s.tickerStop)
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

	// Sprint 3: послать batch через gRPC stream → control plane → ClickHouse.
	// Сейчас просто логируем количество (skeleton).
	s.logger.Debug("flushing query log",
		zap.Int("events", len(batch)),
		zap.String("control_plane", s.controlAddr),
	)
}
