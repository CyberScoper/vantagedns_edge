package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns_edge/internal/config"
)

type DoTServer struct {
	cfg      config.DoTConfig
	handle   HandlerFunc
	logger   *zap.Logger
	listener net.Listener
	// SECURITY: жёсткий cap на число одновременных DoT-соединений.
	// Без этого 64K accept()-ов от атакующего создают 64K горутин с буфером
	// 64 KiB каждая (ReadFull(buf=size)) → ~4 GiB RAM + FD exhaustion и
	// SYN-flood на ноду. 4096 — производственно-разумный потолок для одной
	// edge-ноды, учитывая что DoT-keepalive обычно секунды, не минуты.
	connSem chan struct{}
}

const dotMaxConcurrentConns = 4096

// dotMaxDNSMessage — верхняя граница DNS over TCP/TLS сообщения. RFC 1035 §4.2.2
// разрешает до 65535 (uint16 length prefix), но реальные запросы — десятки
// байт. Принимать 65535 даёт attacker'у 64 KiB per-connection allocation,
// что в комбинации с {N тысяч соединений × длинная iteration-deadline} даёт
// memory-amplification. EDNS0 buf-size 4096 — практический потолок для query.
const dotMaxDNSMessage = 4096

func NewDoT(cfg config.DoTConfig, handle HandlerFunc, logger *zap.Logger) *DoTServer {
	return &DoTServer{
		cfg:     cfg,
		handle:  handle,
		logger:  logger,
		connSem: make(chan struct{}, dotMaxConcurrentConns),
	}
}

func (s *DoTServer) Run(ctx context.Context) {
	cr, err := newCertReloader(s.cfg.CertPath, s.cfg.KeyPath, s.logger)
	if err != nil {
		s.logger.Error("load TLS cert", zap.Error(err))
		return
	}
	go cr.watch(ctx)
	tlsCfg := &tls.Config{
		GetCertificate: cr.getCertificate,
		MinVersion:     tls.VersionTLS12,
	}

	ln, err := tls.Listen("tcp", s.cfg.ListenAddr, tlsCfg)
	if err != nil {
		s.logger.Error("DoT listen", zap.Error(err))
		return
	}
	s.listener = ln

	s.logger.Info("DoT listening", zap.String("addr", s.cfg.ListenAddr))

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// SECURITY: non-blocking acquire — если cap исчерпан, дропаем accept'ы,
		// иначе горутины копятся быстрее, чем cap высвобождается.
		select {
		case s.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() { <-s.connSem }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *DoTServer) Shutdown() {
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

// dotConnMaxLifetime — overall cap на TLS-соединение, поверх per-iteration
// deadline. Без него медленный клиент, шлющий по 1 байту раз в 29s, держит
// сокет бесконечно (per-loop SetDeadline сбрасывается на каждой итерации,
// total-lifetime неограничен). 10 минут — щедрый запас для legit DoT-keepalive
// (типичный — секунды); attacker не сможет тривиально удерживать FD.
const dotConnMaxLifetime = 10 * time.Minute

func (s *DoTServer) handleConn(ctx context.Context, conn net.Conn) {
	defer recoverGoroutine(s.logger, "dot.handleConn")
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		return
	}

	configID, ok := config.ExtractFromDoTSNI(tc.ConnectionState().ServerName)
	if !ok {
		return // дропаем — клиент не указал config-id в SNI
	}

	connDeadline := time.Now().Add(dotConnMaxLifetime)
	for {
		// Effective deadline = min(per-iteration 30s, overall 10 min) — даже
		// если клиент шлёт по одному байту раз в 29s, через 10 мин коннект
		// будет принудительно закрыт.
		iterDeadline := time.Now().Add(30 * time.Second)
		if iterDeadline.After(connDeadline) {
			iterDeadline = connDeadline
		}
		_ = conn.SetDeadline(iterDeadline)

		// DoT uses 2-byte length prefix per RFC 7858 (как и Plain TCP DNS)
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint16(lenBuf[:])
		// SECURITY: min DNS header — 12 байт; size < 12 либо malformed клиент,
		// либо probe для allocation-amplification (мы бы allocate'или buf,
		// req.Unpack отвалится, цикл продолжается).
		if size < 12 || size > dotMaxDNSMessage {
			return
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}

		req := new(dns.Msg)
		if err := req.Unpack(buf); err != nil {
			return
		}
		resp := s.handle(ctx, configID, req)
		out, err := resp.Pack()
		if err != nil {
			return
		}
		// gosec G115: DNS-over-TCP length prefix — 2 байта (RFC 1035 §4.2.2).
		// Сообщение >65535 байт никогда не должно возникнуть, но без проверки
		// uint16(len) тихо переполнится и клиент прочитает поломанный фрейм.
		if len(out) > 0xFFFF {
			return
		}
		var lenOut [2]byte
		binary.BigEndian.PutUint16(lenOut[:], uint16(len(out))) // #nosec G115 — len > 0xFFFF проверено выше
		_, _ = conn.Write(lenOut[:])
		_, _ = conn.Write(out)
	}
}
