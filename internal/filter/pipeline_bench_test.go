package filter

import (
	"fmt"
	"testing"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

// makeBlocklist собирает blocklist с n доменами в bloom + exact.
func makeBlocklist(id uint32, n int) *Blocklist {
	domains := make([]string, n)
	for i := 0; i < n; i++ {
		domains[i] = fmt.Sprintf("blocked%d.example.net", i)
	}
	return Build(id, fmt.Sprintf("bl%d", id), "ads", domains, 0.001)
}

// BenchmarkCheck_Allow — горячий путь, domain отсутствует во всех blocklist.
// На каждый DNS-запрос на edge'е делается ровно этот call.
func BenchmarkCheck_Allow(b *testing.B) {
	p := New(nil)
	p.SetBlocklist(makeBlocklist(1, 10_000))

	prof := &config.Profile{EnabledBlocklists: []uint32{1}}
	prof.BuildSets()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := p.Check(prof, "google.com")
		if r.Action != ActionAllow {
			b.Fatalf("expected allow, got %v", r)
		}
	}
}

// BenchmarkCheck_BloomHit — bloom matched + exact check confirms block.
func BenchmarkCheck_BloomHit(b *testing.B) {
	p := New(nil)
	p.SetBlocklist(makeBlocklist(1, 10_000))

	prof := &config.Profile{EnabledBlocklists: []uint32{1}}
	prof.BuildSets()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := p.Check(prof, "blocked42.example.net")
		if r.Action != ActionBlock {
			b.Fatalf("expected block, got %v", r)
		}
	}
}

// BenchmarkCheck_MultipleBlocklists — типичный кейс юзера с 3 enabled
// blocklist'ами (ads, trackers, malware). Каждый ~10k доменов.
func BenchmarkCheck_MultipleBlocklists(b *testing.B) {
	p := New(nil)
	for id := uint32(1); id <= 3; id++ {
		p.SetBlocklist(makeBlocklist(id, 10_000))
	}

	prof := &config.Profile{EnabledBlocklists: []uint32{1, 2, 3}}
	prof.BuildSets()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Domain отсутствует во всех — это худший случай (все три bloom check'ятся).
		r := p.Check(prof, "google.com")
		if r.Action != ActionAllow {
			b.Fatalf("expected allow, got %v", r)
		}
	}
}

// BenchmarkCheck_CustomAllowExact — fast-path для custom allowlist hit'а.
func BenchmarkCheck_CustomAllowExact(b *testing.B) {
	p := New(nil)
	p.SetBlocklist(makeBlocklist(1, 10_000))

	prof := &config.Profile{
		EnabledBlocklists: []uint32{1},
		CustomAllowlist:   []string{"google.com"},
	}
	prof.BuildSets()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := p.Check(prof, "google.com")
		if r.Action != ActionAllow {
			b.Fatalf("expected allow, got %v", r)
		}
	}
}

// BenchmarkBuild_10k — стоимость загрузки blocklist (bloom + exact set).
func BenchmarkBuild_10k(b *testing.B) {
	domains := make([]string, 10_000)
	for i := 0; i < 10_000; i++ {
		domains[i] = fmt.Sprintf("d%d.example.net", i)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Build(1, "bl", "ads", domains, 0.001)
	}
}
