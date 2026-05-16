package metrics

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
)

var (
	QueriesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "vdns_edge",
		Name:      "queries_total",
		Help:      "Total DNS queries processed by this edge.",
	}, []string{"transport", "action"})

	QueryDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "vdns_edge",
		Name:      "query_duration_seconds",
		Help:      "Wall-clock duration of one DNS query end-to-end.",
		Buckets:   prometheus.ExponentialBucketsRange(0.0005, 1.0, 12),
	}, []string{"transport"})

	CacheHitsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "vdns_edge",
		Name:      "cache_hits_total",
		Help:      "Total recursive-cache hits.",
	})

	CacheMissesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "vdns_edge",
		Name:      "cache_misses_total",
		Help:      "Total recursive-cache misses.",
	})

	ProfilesLoaded = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "vdns_edge",
		Name:      "profiles_loaded",
		Help:      "Profiles currently held in local store.",
	})
)

// SECURITY: /metrics не аутентифицирован и протекает оперативные данные
// (cache hit rate, profile_count, латентности per upstream). Bind на 0.0.0.0
// или публичный IP открывает это любому другому контейнеру / соседу по
// /24. Жёстко требуем bind либо на loopback, либо на private RFC1918 IP.
func loopbackOrPrivate(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return false
	}
	if strings.HasPrefix(host, "127.") || host == "localhost" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func Serve(addr string, logger *zap.Logger) {
	if !loopbackOrPrivate(addr) {
		logger.Error("metrics bind refused — must be loopback or RFC1918",
			zap.String("addr", addr))
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	logger.Info("metrics listening", zap.String("addr", addr))
	// SECURITY (G114): без таймаутов http.ListenAndServe уязвим к
	// Slowloris — атакующий открывает соединения и тянет с чтением,
	// исчерпывая file-descriptors. Явные таймауты + чтение header'а
	// ограничены.
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		logger.Error("metrics server", zap.Error(err))
	}
}
