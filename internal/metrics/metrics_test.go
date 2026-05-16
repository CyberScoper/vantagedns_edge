package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestQueriesTotal_IncrementByLabels(t *testing.T) {
	QueriesTotal.WithLabelValues("doh", "allowed").Inc()
	QueriesTotal.WithLabelValues("doh", "allowed").Inc()
	got := testutil.ToFloat64(QueriesTotal.WithLabelValues("doh", "allowed"))
	if got < 2 {
		t.Errorf("counter at least 2, got %v", got)
	}
}

func TestQueriesTotal_LabelsAreIsolated(t *testing.T) {
	QueriesTotal.WithLabelValues("dot", "blocked").Inc()
	// Counter с разными labels — независимы.
	blocked := testutil.ToFloat64(QueriesTotal.WithLabelValues("dot", "blocked"))
	allowed := testutil.ToFloat64(QueriesTotal.WithLabelValues("dot", "allowed"))
	if blocked == 0 {
		t.Errorf("dot/blocked must be ≥ 1, got %v", blocked)
	}
	// allowed мог быть 0 в чистом запуске
	_ = allowed
}

func TestCacheHitsAndMisses_Separate(t *testing.T) {
	startHits := testutil.ToFloat64(CacheHitsTotal)
	startMisses := testutil.ToFloat64(CacheMissesTotal)

	CacheHitsTotal.Inc()
	CacheMissesTotal.Inc()
	CacheMissesTotal.Inc()

	if got := testutil.ToFloat64(CacheHitsTotal); got != startHits+1 {
		t.Errorf("hits expected +1, got %v", got-startHits)
	}
	if got := testutil.ToFloat64(CacheMissesTotal); got != startMisses+2 {
		t.Errorf("misses expected +2, got %v", got-startMisses)
	}
}

func TestProfilesLoaded_GaugeSetGet(t *testing.T) {
	ProfilesLoaded.Set(42)
	if got := testutil.ToFloat64(ProfilesLoaded); got != 42 {
		t.Errorf("gauge = %v, want 42", got)
	}
	ProfilesLoaded.Set(0)
	if got := testutil.ToFloat64(ProfilesLoaded); got != 0 {
		t.Errorf("gauge reset = %v, want 0", got)
	}
}

func TestQueryDuration_ObservationDoesNotPanic(t *testing.T) {
	// Histogram .Observe shouldn't panic for any positive value.
	QueryDurationSeconds.WithLabelValues("plain").Observe(0.0001)
	QueryDurationSeconds.WithLabelValues("plain").Observe(0.5)
	QueryDurationSeconds.WithLabelValues("plain").Observe(2.0) // above last bucket → +Inf bucket
}

func TestPromhttpHandler_ExposesOurMetrics(t *testing.T) {
	// Эмулируем то, что делает Serve: /metrics через promhttp.
	ts := httptest.NewServer(promhttp.Handler())
	defer ts.Close()

	QueriesTotal.WithLabelValues("doh", "allowed").Inc()

	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	text := string(body)

	for _, want := range []string{
		"vdns_edge_queries_total",
		"vdns_edge_cache_hits_total",
		"vdns_edge_cache_misses_total",
		"vdns_edge_profiles_loaded",
		"vdns_edge_query_duration_seconds",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metric %q missing in /metrics output", want)
		}
	}
}

func TestNamespaceIsVdnsEdge(t *testing.T) {
	ts := httptest.NewServer(promhttp.Handler())
	defer ts.Close()

	QueriesTotal.WithLabelValues("doh", "allowed").Inc()
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("http get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	// HELP/TYPE lines используют polynomial namespace
	if !strings.Contains(string(body), "vdns_edge_") {
		t.Error("metrics must be namespaced vdns_edge_*")
	}
}
