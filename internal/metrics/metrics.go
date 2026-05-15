package metrics

import (
	"net/http"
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

func Serve(addr string, logger *zap.Logger) {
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
