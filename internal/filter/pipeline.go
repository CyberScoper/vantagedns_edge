// Package filter — pipeline проверки запроса против блокировщиков и allowlist.
//
// Решение по запросу принимается за <10µs:
//   1. exact-match check в custom_allowlist профиля → ALLOW
//   2. Bloom check во всех enabled blocklist'ах профиля → возможно BLOCK
//   3. exact-match подтверждение (Bloom может давать false positive)
//   4. parental category check
//   5. exact-match check в custom_blocklist → BLOCK
//   6. иначе → ALLOW
package filter

import (
	"strings"
	"sync"

	"github.com/bits-and-blooms/bloom/v3"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

type Action int

const (
	ActionAllow Action = iota
	ActionBlock
)

// Result содержит решение пайплайна и атрибуцию.
type Result struct {
	Action      Action
	BlocklistID uint32 // 0 если не сработал blocklist
	Category    string // "ads", "trackers", "malware", "phishing", "parental", ""
}

// Blocklist — Bloom + exact-match set, hot-swapable.
type Blocklist struct {
	ID       uint32
	Name     string
	Category string

	bloom *bloom.BloomFilter
	exact map[string]struct{} // для подтверждения после Bloom hit
}

// Pipeline — все blocklist'ы и метод проверки.
type Pipeline struct {
	mu    sync.RWMutex
	lists map[uint32]*Blocklist
	store *config.Store
}

func New(store *config.Store) *Pipeline {
	return &Pipeline{
		lists: make(map[uint32]*Blocklist),
		store: store,
	}
}

// SetBlocklist atomic-замена/добавление блок-листа (hot reload из gRPC sync).
func (p *Pipeline) SetBlocklist(b *Blocklist) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lists[b.ID] = b
}

// DeleteBlocklist удаляет blocklist по ID.
func (p *Pipeline) DeleteBlocklist(id uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.lists, id)
}

// Check — главная функция. Вызывается на каждый DNS-запрос.
// Возвращает решение блокировать / разрешить.
//
// qname приходит уже в lowercase, без trailing dot.
func (p *Pipeline) Check(profile *config.Profile, qname string) Result {
	qname = strings.TrimSuffix(strings.ToLower(qname), ".")

	// 1. Custom allowlist — O(1) exact-match + subdomain check.
	// SECURITY (H-5): заменён O(N) for-range на map lookup.
	if _, ok := profile.CustomAllowSet[qname]; ok {
		return Result{Action: ActionAllow}
	}
	if matchSubdomain(qname, profile.CustomAllowSet) {
		return Result{Action: ActionAllow}
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	// 2. Curated blocklists
	for _, blocklistID := range profile.EnabledBlocklists {
		bl, ok := p.lists[blocklistID]
		if !ok {
			continue
		}

		// SECURITY (C-3): Bloom-фильтр хранит точные домены. Для поддоменов
		// (ads.tracker.com при заблокированном tracker.com) нужно проверять
		// не только qname, но и все его родительские домены через Bloom.
		// Иначе matchSubdomain никогда не вызывается и блокировка обходится.
		dominated := bloom_test_with_parents(bl.bloom, qname)
		if !dominated {
			continue
		}
		// Bloom hit — подтверждаем exact match или subdomain match
		if _, hit := bl.exact[qname]; hit {
			return Result{
				Action:      ActionBlock,
				BlocklistID: bl.ID,
				Category:    bl.Category,
			}
		}
		// Также проверим parent-domain match (subdomains-of-blocked)
		if matchSubdomain(qname, bl.exact) {
			return Result{
				Action:      ActionBlock,
				BlocklistID: bl.ID,
				Category:    bl.Category,
			}
		}
	}

	// 3. Custom blocklist — O(1) exact-match + subdomain check.
	// SECURITY (H-5): заменён O(N) for-range на map lookup.
	if _, ok := profile.CustomBlockSet[qname]; ok {
		return Result{Action: ActionBlock, Category: "custom"}
	}
	if matchSubdomain(qname, profile.CustomBlockSet) {
		return Result{Action: ActionBlock, Category: "custom"}
	}

	// 4. Parental categories — TODO: domain → category lookup
	//    Sprint 4: подгружать category mapping из gRPC sync.

	return Result{Action: ActionAllow}
}

// matchDomain — exact или subdomain match.
// matchDomain("ads.example.com", "example.com") → true
// matchDomain("notexample.com", "example.com") → false
func matchDomain(qname, pattern string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	qname = strings.TrimSuffix(strings.ToLower(qname), ".")
	if qname == pattern {
		return true
	}
	return strings.HasSuffix(qname, "."+pattern)
}

// matchSubdomain проверяет, совпадает ли любой parent qname с entry в blocklist.
// Например qname=ads.tracker.com, blocklist содержит "tracker.com" → match.
func matchSubdomain(qname string, set map[string]struct{}) bool {
	parts := strings.Split(qname, ".")
	for i := 1; i < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if _, ok := set[parent]; ok {
			return true
		}
	}
	return false
}

// bloom_test_with_parents — SECURITY FIX (C-3).
// Проверяет qname И все его родительские домены через Bloom-фильтр.
// Это необходимо потому, что Bloom хранит точные домены из blocklist'а.
// Без этого ads.tracker.com не даёт Bloom-hit при заблокированном tracker.com,
// и matchSubdomain никогда не вызывается → блокировка поддоменов обходится.
func bloom_test_with_parents(bf interface{ TestString(string) bool }, qname string) bool {
	if bf.TestString(qname) {
		return true
	}
	parts := strings.Split(qname, ".")
	for i := 1; i < len(parts)-1; i++ { // -1: не проверяем TLD в одиночку
		parent := strings.Join(parts[i:], ".")
		if bf.TestString(parent) {
			return true
		}
	}
	return false
}
