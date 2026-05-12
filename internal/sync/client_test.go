package sync

import (
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
	"github.com/CyberScoper/vantagedns-server/edge/internal/filter"
)

func newTestClient(t *testing.T, controlPlaneURL string) *Client {
	t.Helper()
	store := config.NewStore()
	pipeline := filter.New(store)
	return NewClient(
		config.SyncConfig{ControlPlaneURL: controlPlaneURL, PollInterval: 30 * time.Second},
		store, pipeline, zap.NewNop(),
	)
}

// negative cache

func TestIsNegativelyCached_EmptyMap(t *testing.T) {
	c := newTestClient(t, "http://cp.local")
	if c.isNegativelyCached("unknown") {
		t.Error("empty map should return false")
	}
}

func TestSetAndIsNegativelyCached(t *testing.T) {
	c := newTestClient(t, "http://cp.local")
	c.setNegativeCache("badid")
	if !c.isNegativelyCached("badid") {
		t.Error("expected cached entry to be present")
	}
}

func TestIsNegativelyCached_ExpiredEvicted(t *testing.T) {
	c := newTestClient(t, "http://cp.local")
	c.setNegativeCache("expid")
	c.negMu.Lock()
	c.negMap["expid"] = negEntry{expires: time.Now().Add(-1 * time.Second)}
	c.negMu.Unlock()

	if c.isNegativelyCached("expid") {
		t.Error("expired entry should be evicted on read")
	}
	c.negMu.Lock()
	_, exists := c.negMap["expid"]
	c.negMu.Unlock()
	if exists {
		t.Error("expired entry should be deleted from map after isNegativelyCached")
	}
}

func TestSetNegativeCache_DistinctEntries(t *testing.T) {
	c := newTestClient(t, "http://cp.local")
	c.setNegativeCache("a")
	c.setNegativeCache("b")
	c.setNegativeCache("c")

	c.negMu.Lock()
	got := len(c.negMap)
	c.negMu.Unlock()
	if got != 3 {
		t.Errorf("expected 3 entries, got %d", got)
	}
}

func TestSetNegativeCache_OverflowEvictsRandom(t *testing.T) {
	c := newTestClient(t, "http://cp.local")
	// Заполняем сверх maxSize. Будем считать что after fill_count = maxSize,
	// и при следующем set'е происходит eviction.
	for i := 0; i < negativeCacheMaxSize+10; i++ {
		c.setNegativeCache(string(rune(i)))
	}

	c.negMu.Lock()
	got := len(c.negMap)
	c.negMu.Unlock()
	if got > negativeCacheMaxSize {
		t.Errorf("cache overflowed: %d > %d", got, negativeCacheMaxSize)
	}
}

func TestSetNegativeCache_ExpiredAreEvictedFirst(t *testing.T) {
	c := newTestClient(t, "http://cp.local")

	// Прокидаем maxSize-1 expired entries.
	c.negMu.Lock()
	for i := 0; i < negativeCacheMaxSize-1; i++ {
		c.negMap[string(rune(i))] = negEntry{expires: time.Now().Add(-1 * time.Hour)}
	}
	c.negMu.Unlock()

	// Добавляем 2 свежие — должно сработать cleanup expired entries.
	c.setNegativeCache("fresh1")
	c.setNegativeCache("fresh2")

	c.negMu.Lock()
	defer c.negMu.Unlock()
	if _, ok := c.negMap["fresh1"]; !ok {
		t.Error("fresh1 missing after set")
	}
	if _, ok := c.negMap["fresh2"]; !ok {
		t.Error("fresh2 missing after set")
	}
	if len(c.negMap) > negativeCacheMaxSize {
		t.Errorf("cleanup failed: size = %d", len(c.negMap))
	}
}

// FetchOne / standalone

func TestFetchOne_ErrorsWhenStandalone(t *testing.T) {
	c := newTestClient(t, "")  // standalone-mode
	err := c.FetchOne(t.Context(), "abc12345")
	if err == nil {
		t.Error("expected error in standalone mode")
	}
}
