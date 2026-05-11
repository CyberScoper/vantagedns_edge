package config

import (
	"sort"
	"sync"
	"testing"
)

func TestProfileBuildSets_NormalizesCaseAndTrailingDot(t *testing.T) {
	p := &Profile{
		CustomAllowlist: []string{"Example.COM.", "foo.bar"},
		CustomBlocklist: []string{"BAD.com.", "tracker.NET"},
	}
	p.BuildSets()

	if _, ok := p.CustomAllowSet["example.com"]; !ok {
		t.Error("allow set: ожидался example.com (lowercased, без точки)")
	}
	if _, ok := p.CustomAllowSet["foo.bar"]; !ok {
		t.Error("allow set: foo.bar потерялся")
	}
	if _, ok := p.CustomBlockSet["bad.com"]; !ok {
		t.Error("block set: ожидался bad.com")
	}
	if _, ok := p.CustomBlockSet["tracker.net"]; !ok {
		t.Error("block set: tracker.net потерялся")
	}
	if len(p.CustomAllowSet) != 2 || len(p.CustomBlockSet) != 2 {
		t.Errorf("неожиданный размер sets: allow=%d block=%d",
			len(p.CustomAllowSet), len(p.CustomBlockSet))
	}
}

func TestProfileBuildSets_Empty(t *testing.T) {
	p := &Profile{}
	p.BuildSets()
	if p.CustomAllowSet == nil || p.CustomBlockSet == nil {
		t.Fatal("BuildSets должен инициализировать пустые maps, не nil")
	}
	if len(p.CustomAllowSet) != 0 || len(p.CustomBlockSet) != 0 {
		t.Errorf("пустые sets: allow=%d block=%d",
			len(p.CustomAllowSet), len(p.CustomBlockSet))
	}
}

func TestStore_SetGetDelete(t *testing.T) {
	s := NewStore()
	if s.Count() != 0 {
		t.Fatalf("новый store не пуст: %d", s.Count())
	}
	p := &Profile{ConfigID: "abcd1234", UserID: 42}
	s.Set(p)
	got, ok := s.Get("abcd1234")
	if !ok || got.UserID != 42 {
		t.Fatalf("Get после Set: %+v ok=%v", got, ok)
	}
	if s.Count() != 1 {
		t.Errorf("Count=1, got %d", s.Count())
	}
	s.Delete("abcd1234")
	if _, ok := s.Get("abcd1234"); ok {
		t.Error("после Delete профиль остался")
	}
	if s.Count() != 0 {
		t.Errorf("Count=0 после Delete, got %d", s.Count())
	}
}

func TestStore_GetMissing(t *testing.T) {
	s := NewStore()
	if _, ok := s.Get("missing0"); ok {
		t.Error("Get несуществующего: ожидался ok=false")
	}
}

func TestStore_ConfigIDs(t *testing.T) {
	s := NewStore()
	for _, cid := range []string{"aaaa1111", "bbbb2222", "cccc3333"} {
		s.Set(&Profile{ConfigID: cid})
	}
	ids := s.ConfigIDs()
	sort.Strings(ids)
	want := []string{"aaaa1111", "bbbb2222", "cccc3333"}
	if len(ids) != len(want) {
		t.Fatalf("ConfigIDs len=%d want %d", len(ids), len(want))
	}
	for i := range ids {
		if ids[i] != want[i] {
			t.Errorf("ConfigIDs[%d]=%q want %q", i, ids[i], want[i])
		}
	}
}

func TestStore_ConcurrentReadWrite(t *testing.T) {
	// Smoke-test для race detector. Запускать с -race.
	s := NewStore()
	const N = 100
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < N; i++ {
			s.Set(&Profile{ConfigID: "aaaa1111", UserID: uint64(i)})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < N; i++ {
			_, _ = s.Get("aaaa1111")
			_ = s.Count()
			_ = s.ConfigIDs()
		}
	}()
	wg.Wait()
}
