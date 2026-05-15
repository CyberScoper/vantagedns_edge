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
}

func NewDoT(cfg config.DoTConfig, handle HandlerFunc, logger *zap.Logger) *DoTServer {
	return &DoTServer{cfg: cfg, handle: handle, logger: logger}
}

func (s *DoTServer) Run(ctx context.Context) {
	cert, err := tls.LoadX509KeyPair(s.cfg.CertPath, s.cfg.KeyPath)
	if err != nil {
		s.logger.Error("load TLS cert", zap.Error(err))
		return
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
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
		go s.handleConn(ctx, conn)
	}
}

func (s *DoTServer) Shutdown() {
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

func (s *DoTServer) handleConn(ctx context.Context, conn net.Conn) {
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

	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

		// DoT uses 2-byte length prefix per RFC 7858 (как и Plain TCP DNS)
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint16(lenBuf[:])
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
		binary.BigEndian.PutUint16(lenOut[:], uint16(len(out)))
		_, _ = conn.Write(lenOut[:])
		_, _ = conn.Write(out)
	}
}
