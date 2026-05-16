package server

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns_edge/internal/config"
)

// HandlerFunc — общий обработчик DNS-запроса от любого транспорта.
// Реализация в server/handler.go.
type HandlerFunc func(ctx context.Context, configID string, req *dns.Msg) *dns.Msg

type DoHServer struct {
	cfg     config.DoHConfig
	handle  HandlerFunc
	logger  *zap.Logger
	server  *http.Server
}

func NewDoH(cfg config.DoHConfig, handle HandlerFunc, logger *zap.Logger) *DoHServer {
	return &DoHServer{
		cfg:    cfg,
		handle: handle,
		logger: logger,
	}
}

func (s *DoHServer) Run(ctx context.Context) {
	mux := http.NewServeMux()
	// Health endpoint для probe-агента (см. probe/probe.py).
	// Возвращает 200 OK всегда — probe сам валидирует unbound через DNS query.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", s.serve)
	// Полный набор HTTP-таймаутов на main DoH-сервере. ReadHeaderTimeout
	// один (был ранее) защищает только от slow-headers; для slow-body /
	// slow-write / idle-keepalive нужны отдельные дедлайны, иначе атакующий
	// держит коннекты процессом, исчерпывая FD-лимит на edge-ноде. DoH —
	// публичный endpoint на :443, единственный publicly-reachable HTTPS у
	// edge-демона, так что Slowloris-вектор реальный.
	s.server = &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	plainMode := s.cfg.CertPath == "" || s.cfg.KeyPath == ""
	s.logger.Info("DoH listening",
		zap.String("addr", s.cfg.ListenAddr),
		zap.Bool("plain_http", plainMode),
	)

	var err error
	if plainMode {
		// SECURITY: plain HTTP DoH допустим ТОЛЬКО за reverse proxy на
		// loopback / private. На публичном IP это означает, что DoH-запросы
		// (которые мы продали как encrypted) уходят клиенту в clear.
		// Лучше отказаться стартовать, чем тихо обмануть юзера.
		if !plainBindAllowed(s.cfg.ListenAddr) {
			s.logger.Error("DoH plain HTTP refused — cert_path/key_path empty AND listen_addr не loopback/private",
				zap.String("addr", s.cfg.ListenAddr))
			return
		}
		// nginx (или другой reverse proxy) терминирует TLS, на нас идёт plain HTTP.
		err = s.server.ListenAndServe()
	} else {
		err = s.server.ListenAndServeTLS(s.cfg.CertPath, s.cfg.KeyPath)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.logger.Error("DoH listener stopped", zap.Error(err))
	}
}

func (s *DoHServer) Shutdown() {
	if s.server != nil {
		_ = s.server.Shutdown(context.Background())
	}
}

func (s *DoHServer) serve(w http.ResponseWriter, r *http.Request) {
	configID, ok := config.ExtractFromDoHPath(r)
	if !ok {
		http.Error(w, "invalid config-id in path", http.StatusBadRequest)
		return
	}

	body, err := readDoHBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	req := new(dns.Msg)
	if err := req.Unpack(body); err != nil {
		http.Error(w, "invalid DNS message", http.StatusBadRequest)
		return
	}

	resp := s.handle(r.Context(), configID, req)
	out, err := resp.Pack()
	if err != nil {
		http.Error(w, "pack response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func readDoHBody(r *http.Request) ([]byte, error) {
	switch r.Method {
	case http.MethodGet:
		dnsParam := r.URL.Query().Get("dns")
		if dnsParam == "" {
			return nil, errors.New("missing dns query parameter")
		}
		// GET параметр — base64url; максимальный размер DNS сообщения 65535 байт.
		if len(dnsParam) > 87384 { // ceil(65535 * 4/3) — base64 overhead
			return nil, errors.New("dns parameter too large")
		}
		return base64.RawURLEncoding.DecodeString(dnsParam)
	case http.MethodPost:
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			return nil, errors.New("unsupported Content-Type")
		}
		// SECURITY (H-4): ограничение 65535 байт согласно RFC 1035.
		// Без LimitReader POST с бесконечным телом вызывает OOM процесса edge.
		const maxDNSMsgSize = 65535
		return io.ReadAll(io.LimitReader(r.Body, maxDNSMsgSize+1))
	default:
		return nil, errors.New("method not allowed")
	}
}
