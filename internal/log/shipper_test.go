package log

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
)

func newTestShipper(t *testing.T, url, token string) *Shipper {
	t.Helper()
	cfg := Config{
		ControlPlaneURL: url,
		SharedToken:     token,
		NodeID:          "test-node",
	}
	return NewShipper(cfg, zap.NewNop())
}

func TestShipper_Push_FillsBuffer(t *testing.T) {
	s := newTestShipper(t, "", "")
	defer s.Flush()

	for i := 0; i < 5; i++ {
		s.Push(Event{Qname: "example.com", Action: "allowed"})
	}

	s.mu.Lock()
	got := len(s.buffer)
	s.mu.Unlock()
	if got != 5 {
		t.Errorf("buffer size = %d, want 5", got)
	}
}

func TestShipper_Push_AssignsEdgeNode(t *testing.T) {
	s := newTestShipper(t, "", "")
	defer s.Flush()

	s.Push(Event{Qname: "x", Action: "allowed"})

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buffer[0].EdgeNode != "test-node" {
		t.Errorf("EdgeNode auto-fill = %q, want test-node", s.buffer[0].EdgeNode)
	}
}

func TestShipper_Push_PreservesExplicitEdgeNode(t *testing.T) {
	s := newTestShipper(t, "", "")
	defer s.Flush()

	s.Push(Event{Qname: "x", Action: "allowed", EdgeNode: "explicit-node"})

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buffer[0].EdgeNode != "explicit-node" {
		t.Errorf("explicit EdgeNode overwritten: %q", s.buffer[0].EdgeNode)
	}
}

func TestShipper_Push_AfterClosedIsNoOp(t *testing.T) {
	s := newTestShipper(t, "", "")
	s.Flush()
	s.Push(Event{Qname: "after-close"})

	s.mu.Lock()
	got := len(s.buffer)
	s.mu.Unlock()
	if got != 0 {
		t.Errorf("push after close should be no-op, got %d events", got)
	}
}

func TestShipper_PushOverflowDropsOldest(t *testing.T) {
	s := newTestShipper(t, "", "")
	defer s.Flush()

	// Заполняем сверх maxBufferEvents.
	total := maxBufferEvents + 100
	for i := 0; i < total; i++ {
		s.Push(Event{Qname: "x"})
	}

	s.mu.Lock()
	got := len(s.buffer)
	s.mu.Unlock()
	if got > maxBufferEvents {
		t.Errorf("buffer not trimmed: %d > %d", got, maxBufferEvents)
	}
	// При сильно overflow при Push'ах внутри batchSize-cap flush'ит async —
	// ровного значения проверить нельзя, но cap должен соблюдаться.
}

func TestShipper_Send_GzipsAndSignsRequest(t *testing.T) {
	gotAuth := atomic.Value{}
	gotEnc := atomic.Value{}
	gotBody := atomic.Value{}
	gotMethod := atomic.Value{}
	gotPath := atomic.Value{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("X-Edge-Token"))
		gotEnc.Store(r.Header.Get("Content-Encoding"))
		gotMethod.Store(r.Method)
		gotPath.Store(r.URL.Path)

		// Decompress and capture.
		gr, _ := gzip.NewReader(r.Body)
		buf, _ := io.ReadAll(gr)
		gotBody.Store(buf)

		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := newTestShipper(t, srv.URL, "secret-token")
	defer s.Flush()

	s.Push(Event{Qname: "example.com", Action: "allowed", ProfileID: 1})
	s.Push(Event{Qname: "ads.example", Action: "blocked", ProfileID: 1})

	// Trigger flush manually (избегаем 5s wait).
	s.flush()

	// Verify request shape.
	if gotMethod.Load() != "POST" {
		t.Errorf("method = %v", gotMethod.Load())
	}
	if gotPath.Load() != "/api/edge/queries" {
		t.Errorf("path = %v", gotPath.Load())
	}
	if gotAuth.Load() != "secret-token" {
		t.Errorf("X-Edge-Token = %v", gotAuth.Load())
	}
	if gotEnc.Load() != "gzip" {
		t.Errorf("Content-Encoding = %v", gotEnc.Load())
	}

	var payload ingestReq
	if err := json.Unmarshal(gotBody.Load().([]byte), &payload); err != nil {
		t.Fatalf("body json: %v", err)
	}
	if len(payload.Events) != 2 {
		t.Errorf("events sent = %d, want 2", len(payload.Events))
	}
	if payload.Events[0].Qname != "example.com" {
		t.Errorf("event[0].qname = %q", payload.Events[0].Qname)
	}
}

func TestShipper_Send_NoTokenHeaderIfEmpty(t *testing.T) {
	var hadToken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hadToken.Store(r.Header.Get("X-Edge-Token") != "")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := newTestShipper(t, srv.URL, "")
	defer s.Flush()

	s.Push(Event{Qname: "x"})
	s.flush()

	if hadToken.Load() {
		t.Error("X-Edge-Token must NOT be set when sharedToken is empty")
	}
}

func TestShipper_Send_RetriesOn5xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := newTestShipper(t, srv.URL, "")
	defer s.Flush()

	s.Push(Event{Qname: "x"})
	// flush — синхронный вызов; внутри send делает retries с backoff.
	// Первый retry sleep ~1s (ровно baseBackoffs[0]) перед второй попыткой.
	done := make(chan struct{})
	go func() {
		s.flush()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("flush did not finish in 15s")
	}

	if calls.Load() < 2 {
		t.Errorf("retries did not happen: calls=%d", calls.Load())
	}
}

func TestShipper_Send_RequeuesOnPersistentFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := newTestShipper(t, srv.URL, "")
	defer s.Flush()

	s.Push(Event{Qname: "lost-event"})
	s.flush() // тратит retries, всё равно фейлится

	s.mu.Lock()
	got := len(s.buffer)
	first := ""
	if got > 0 {
		first = s.buffer[0].Qname
	}
	s.mu.Unlock()

	if got != 1 {
		t.Errorf("expected event requeued, got %d events in buffer", got)
	}
	if first != "lost-event" {
		t.Errorf("requeued event qname = %q", first)
	}
}

func TestShipper_Flush_StandaloneMode(t *testing.T) {
	// Без controlURL → standalone, события удаляются после flush без ошибок.
	s := newTestShipper(t, "", "")
	defer s.Flush()

	for i := 0; i < 5; i++ {
		s.Push(Event{Qname: "x"})
	}
	s.flush()

	s.mu.Lock()
	got := len(s.buffer)
	s.mu.Unlock()
	if got != 0 {
		t.Errorf("standalone flush should drain buffer, got %d", got)
	}
}

func TestShipper_FlushIsIdempotent(t *testing.T) {
	s := newTestShipper(t, "", "")
	s.Flush()
	s.Flush() // повторный Flush не должен паниковать.
}

func TestEvent_JSONShape(t *testing.T) {
	// Pin JSON field names — backend нормализует по этим ключам.
	e := Event{
		Ts:            time.Date(2026, 5, 12, 0, 0, 0, 0, time.UTC),
		ProfileID:     42,
		ConfigID:      "abcd1234",
		Qname:         "example.com",
		Qtype:         1,
		Action:        "allowed",
		BlocklistID:   7,
		Category:      "ads",
		ResolutionMs:  12,
		ResponseCode:  0,
		ClientCountry: "FI",
		EdgeNode:      "hel",
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	str := string(raw)

	for _, key := range []string{
		`"ts"`, `"profile_id"`, `"config_id"`, `"qname"`, `"qtype"`,
		`"action"`, `"blocklist_id"`, `"category"`, `"resolution_ms"`,
		`"response_code"`, `"client_country"`, `"edge_node"`,
	} {
		if !bytes.Contains(raw, []byte(key)) {
			t.Errorf("event JSON missing key %s: %s", key, str)
		}
	}
}
