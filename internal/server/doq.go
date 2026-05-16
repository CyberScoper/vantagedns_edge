// Package server — DoQ (DNS-over-QUIC, RFC 9250) listener.
//
// Sprint 7. Ожидаемый use case — мобильные клиенты, где QUIC латенция
// заметно ниже DoT (0-RTT resumption + меньше handshake round-trip).
//
// RFC 9250 specifics:
//   - ALPN: "doq"
//   - один request/response per QUIC stream (stream закрывается после ответа)
//   - 2-byte length prefix (как DoT/Plain TCP), а не raw datagram
//   - config-id извлекается из SNI host'а (тот же helper, что DoT)
package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns_edge/internal/config"
)

const doqALPN = "doq"

type DoQServer struct {
	cfg      config.DoQConfig
	handle   HandlerFunc
	logger   *zap.Logger
	listener *quic.Listener
	// SECURITY: глобальный cap на число одновременных DoQ-соединений
	// (см. dot.go — та же логика goroutine-explosion).
	connSem chan struct{}
}

const doqMaxConcurrentConns = 4096

// doqMaxDNSMessage — DNS-over-QUIC сообщение. RFC 9250 не ограничивает явно,
// но практический потолок — EDNS0 buf 4096.
const doqMaxDNSMessage = 4096

func NewDoQ(cfg config.DoQConfig, handle HandlerFunc, logger *zap.Logger) *DoQServer {
	return &DoQServer{
		cfg:     cfg,
		handle:  handle,
		logger:  logger,
		connSem: make(chan struct{}, doqMaxConcurrentConns),
	}
}

func (s *DoQServer) Run(ctx context.Context) {
	cr, err := newCertReloader(s.cfg.CertPath, s.cfg.KeyPath, s.logger)
	if err != nil {
		s.logger.Error("DoQ load TLS cert", zap.Error(err))
		return
	}
	go cr.watch(ctx)
	tlsCfg := &tls.Config{
		GetCertificate: cr.getCertificate,
		MinVersion:     tls.VersionTLS13, // QUIC требует TLS 1.3
		NextProtos:     []string{doqALPN},
	}
	quicCfg := &quic.Config{
		MaxIdleTimeout:        30 * time.Second,
		MaxIncomingStreams:    100,
		MaxIncomingUniStreams: -1, // не используем uni-streams в DoQ
		KeepAlivePeriod:       15 * time.Second,
		// SECURITY: 0-RTT в QUIC replay-safe ТОЛЬКО для идемпотентных операций.
		// DoQ-запрос идемпотентен на DNS-уровне, но replay-нонсенс портит
		// query-log / metering / abuse-detection: один украденный session-ticket
		// → атакующий бесконечно реплейит "плохие" запросы, отравляя статистику
		// и инфлируя биллинг. Стоимость replay-defence (anti-replay cache)
		// перевешивает выигрыш ~1RTT, поэтому отключаем.
		Allow0RTT: false,
	}

	ln, err := quic.ListenAddr(s.cfg.ListenAddr, tlsCfg, quicCfg)
	if err != nil {
		s.logger.Error("DoQ listen", zap.Error(err))
		return
	}
	s.listener = ln

	s.logger.Info("DoQ listening", zap.String("addr", s.cfg.ListenAddr))

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		conn, err := ln.Accept(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, quic.ErrServerClosed) {
				return
			}
			continue
		}
		// SECURITY: cap одновременных QUIC-коннектов (см. dot.go).
		select {
		case s.connSem <- struct{}{}:
		default:
			_ = conn.CloseWithError(0, "server busy")
			continue
		}
		go func(c *quic.Conn) {
			defer func() { <-s.connSem }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *DoQServer) Shutdown() {
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

func (s *DoQServer) handleConn(ctx context.Context, conn *quic.Conn) {
	defer recoverGoroutine(s.logger, "doq.handleConn")
	defer conn.CloseWithError(0, "")

	// SECURITY: явная проверка ALPN. quic-go валидирует NextProtos, но
	// двойная проверка снимает риск того, что будущий апгрейд библиотеки
	// случайно ослабит ALPN-фильтрацию и DoQ-сокет начнёт принимать h3/etc.
	if alpn := conn.ConnectionState().TLS.NegotiatedProtocol; alpn != doqALPN {
		_ = conn.CloseWithError(2, "unexpected ALPN")
		return
	}

	configID, ok := config.ExtractFromDoTSNI(conn.ConnectionState().TLS.ServerName)
	if !ok {
		_ = conn.CloseWithError(2, "missing config-id in SNI") // DoQ_PROTOCOL_ERROR-ish
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleStream(ctx, configID, stream)
	}
}

func (s *DoQServer) handleStream(ctx context.Context, configID string, stream *quic.Stream) {
	defer recoverGoroutine(s.logger, "doq.handleStream")
	defer stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))

	// RFC 9250 §4.2 — 2-byte length prefix
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return
	}
	size := binary.BigEndian.Uint16(lenBuf[:])
	if size < 12 || size > doqMaxDNSMessage {
		return
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(stream, buf); err != nil {
		return
	}

	req := new(dns.Msg)
	if err := req.Unpack(buf); err != nil {
		return
	}
	// RFC 9250 §4.2.1 — Message ID MUST be 0 в DoQ
	req.Id = 0

	resp := s.handle(ctx, configID, req)
	resp.Id = 0
	out, err := resp.Pack()
	if err != nil {
		return
	}
	// gosec G115: DoQ length prefix — 2 байта; ответы >65535 не выпускаем.
	if len(out) > 0xFFFF {
		return
	}
	var lenOut [2]byte
	binary.BigEndian.PutUint16(lenOut[:], uint16(len(out))) // #nosec G115 — len > 0xFFFF проверено выше
	_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = stream.Write(lenOut[:])
	_, _ = stream.Write(out)
}
