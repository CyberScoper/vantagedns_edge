package filter

import (
	"testing"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

func newProfile(allow, block []string, blocklists []uint32) *config.Profile {
	p := &config.Profile{
		EnabledBlocklists: blocklists,
		CustomAllowlist:   allow,
		CustomBlocklist:   block,
	}
	p.BuildSets()
	return p
}

func TestCheck_AllowByDefault(t *testing.T) {
	p := New(nil)
	r := p.Check(newProfile(nil, nil, nil), "example.com")
	if r.Action != ActionAllow {
		t.Fatalf("ожидался ALLOW, получили %+v", r)
	}
}

func TestCheck_CustomAllowExact(t *testing.T) {
	p := New(nil)
	bl := Build(1, "ads", "ads", []string{"example.com"}, 0.001)
	p.SetBlocklist(bl)
	prof := newProfile([]string{"example.com"}, nil, []uint32{1})
	r := p.Check(prof, "example.com")
	if r.Action != ActionAllow {
		t.Fatalf("custom allow должен побеждать blocklist: %+v", r)
	}
}

func TestCheck_CustomAllowSubdomain(t *testing.T) {
	p := New(nil)
	prof := newProfile([]string{"example.com"}, nil, nil)
	r := p.Check(prof, "sub.example.com")
	if r.Action != ActionAllow {
		t.Fatalf("subdomain allow не сработал: %+v", r)
	}
}

func TestCheck_CustomBlockExact(t *testing.T) {
	p := New(nil)
	prof := newProfile(nil, []string{"bad.com"}, nil)
	r := p.Check(prof, "bad.com")
	if r.Action != ActionBlock || r.Category != "custom" {
		t.Fatalf("custom block exact: %+v", r)
	}
}

func TestCheck_CustomBlockSubdomain(t *testing.T) {
	p := New(nil)
	prof := newProfile(nil, []string{"bad.com"}, nil)
	r := p.Check(prof, "ads.bad.com")
	if r.Action != ActionBlock {
		t.Fatalf("custom block subdomain: %+v", r)
	}
}

func TestCheck_BloomBlocklistExact(t *testing.T) {
	p := New(nil)
	bl := Build(7, "ads", "ads", []string{"tracker.com", "ads.net"}, 0.001)
	p.SetBlocklist(bl)
	prof := newProfile(nil, nil, []uint32{7})

	r := p.Check(prof, "tracker.com")
	if r.Action != ActionBlock || r.BlocklistID != 7 || r.Category != "ads" {
		t.Fatalf("bloom blocklist exact: %+v", r)
	}
}

func TestCheck_BloomBlocklistSubdomain(t *testing.T) {
	// SECURITY (C-3): subdomains должны блокироваться даже если в blocklist
	// только parent.
	p := New(nil)
	bl := Build(7, "ads", "ads", []string{"tracker.com"}, 0.001)
	p.SetBlocklist(bl)
	prof := newProfile(nil, nil, []uint32{7})

	r := p.Check(prof, "pixel.ads.tracker.com")
	if r.Action != ActionBlock || r.BlocklistID != 7 {
		t.Fatalf("subdomain бypassed blocklist: %+v", r)
	}
}

func TestCheck_DisabledBlocklist(t *testing.T) {
	p := New(nil)
	bl := Build(7, "ads", "ads", []string{"tracker.com"}, 0.001)
	p.SetBlocklist(bl)
	prof := newProfile(nil, nil, nil) // blocklist 7 не включён в профиль
	r := p.Check(prof, "tracker.com")
	if r.Action != ActionAllow {
		t.Fatalf("blocklist должен игнориться когда не в EnabledBlocklists: %+v", r)
	}
}

func TestCheck_DeleteBlocklist(t *testing.T) {
	p := New(nil)
	bl := Build(7, "ads", "ads", []string{"tracker.com"}, 0.001)
	p.SetBlocklist(bl)
	prof := newProfile(nil, nil, []uint32{7})
	if r := p.Check(prof, "tracker.com"); r.Action != ActionBlock {
		t.Fatalf("pre-delete: %+v", r)
	}
	p.DeleteBlocklist(7)
	if r := p.Check(prof, "tracker.com"); r.Action != ActionAllow {
		t.Fatalf("после delete должен быть ALLOW: %+v", r)
	}
}

func TestCheck_TrailingDotAndCase(t *testing.T) {
	p := New(nil)
	prof := newProfile(nil, []string{"BAD.com"}, nil)
	r := p.Check(prof, "Bad.COM.")
	if r.Action != ActionBlock {
		t.Fatalf("normalization (case+dot) не работает: %+v", r)
	}
}

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		qname, pattern string
		want           bool
	}{
		{"example.com", "example.com", true},
		{"ads.example.com", "example.com", true},
		{"notexample.com", "example.com", false},
		{"example.com.", "example.com", true},
	}
	for _, c := range cases {
		if got := matchDomain(c.qname, c.pattern); got != c.want {
			t.Errorf("matchDomain(%q,%q)=%v want %v", c.qname, c.pattern, got, c.want)
		}
	}
}

func TestSerializeRoundtrip(t *testing.T) {
	bl := Build(42, "ads", "ads", []string{"a.com", "b.com", "c.com"}, 0.001)
	raw, err := Serialize(bl)
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	got, err := Deserialize(&SerializedBlocklist{
		ID:         bl.ID,
		Name:       bl.Name,
		Category:   bl.Category,
		BloomBytes: raw,
		Domains:    []string{"a.com", "b.com", "c.com"},
	})
	if err != nil {
		t.Fatalf("Deserialize: %v", err)
	}
	if got.ID != 42 || got.Name != "ads" || got.Category != "ads" {
		t.Fatalf("roundtrip metadata mismatch: %+v", got)
	}
	for _, d := range []string{"a.com", "b.com", "c.com"} {
		if !got.bloom.TestString(d) {
			t.Errorf("bloom потерял %q", d)
		}
		if _, ok := got.exact[d]; !ok {
			t.Errorf("exact потерял %q", d)
		}
	}
}
