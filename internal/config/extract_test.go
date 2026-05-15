package config

import (
	"net/http/httptest"
	"testing"
)

func TestExtractFromDoHPath(t *testing.T) {
	cases := []struct {
		path   string
		want   string
		wantOk bool
	}{
		{"/k7m2px9q/dns-query", "k7m2px9q", true},
		{"/dns-query", "", false},                  // no config-id
		{"/k7m2px9q/foo", "", false},               // wrong endpoint
		{"/k7m2px9q/dns-query/extra", "k7m2px9q", true},
		{"/SHORT/dns-query", "", false},            // length != 8
		{"/UPPER123/dns-query", "", false},         // uppercase rejected
		{"/abc-1234/dns-query", "", false},         // non-alnum
		{"/abcd1234/dns-query", "abcd1234", true},
		{"", "", false},
		{"/", "", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "http://x"+c.path, nil)
		got, ok := ExtractFromDoHPath(req)
		if got != c.want || ok != c.wantOk {
			t.Errorf("ExtractFromDoHPath(%q) = (%q,%v) want (%q,%v)",
				c.path, got, ok, c.want, c.wantOk)
		}
	}
}

func TestExtractFromDoTSNI(t *testing.T) {
	cases := []struct {
		sni    string
		want   string
		wantOk bool
	}{
		{"k7m2px9q-vantagedns.dns.vantagedns.com", "k7m2px9q", true},
		{"abcd1234-vantagedns.dns.vantagedns.com", "abcd1234", true},
		{"dns.vantagedns.com", "", false},
		{"k7m2px9q.dns.vantagedns.com", "", false},        // missing -vantagedns
		{"SHORT-vantagedns.dns.vantagedns.com", "", false}, // wrong len
		{"UPPER123-vantagedns.dns.vantagedns.com", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := ExtractFromDoTSNI(c.sni)
		if got != c.want || ok != c.wantOk {
			t.Errorf("ExtractFromDoTSNI(%q) = (%q,%v) want (%q,%v)",
				c.sni, got, ok, c.want, c.wantOk)
		}
	}
}

func TestValidConfigID(t *testing.T) {
	good := []string{"abcd1234", "00000000", "zzzzzzzz", "a1b2c3d4"}
	bad := []string{"", "abc", "ABCD1234", "abcd-234", "abcd 234", "abcdefghi"}
	for _, s := range good {
		if !validConfigID(s) {
			t.Errorf("validConfigID(%q) ожидался true", s)
		}
	}
	for _, s := range bad {
		if validConfigID(s) {
			t.Errorf("validConfigID(%q) ожидался false", s)
		}
	}
}
