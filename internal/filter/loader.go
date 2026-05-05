package filter

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
)

// SourceFormat описывает синтаксис блок-листа.
type SourceFormat int

const (
	// FormatHosts — Hosts-формат: "0.0.0.0 example.com" или "127.0.0.1 example.com".
	// Используют Steven Black, hagezi, OISD basic.
	FormatHosts SourceFormat = iota

	// FormatDomainsOnly — один домен на строку, без префиксов.
	// OISD nl, AdGuard DNS Filter, etc.
	FormatDomainsOnly

	// FormatAdblock — uBlock/AdBlock Plus синтаксис: "||example.com^".
	// EasyList, EasyPrivacy.
	FormatAdblock
)

// Source — описание curated блок-листа для скачивания.
type Source struct {
	ID       uint32
	Name     string
	Category string
	URL      string
	Format   SourceFormat
}

// FetchAndBuild — скачивает source, парсит, строит Blocklist (Bloom + exact set).
// Возвращает готовый блок-лист, готовый к Pipeline.SetBlocklist().
func FetchAndBuild(ctx context.Context, src Source, falsePositiveRate float64) (*Blocklist, error) {
	cli := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("User-Agent", "vdns-edge/0.1")

	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", src.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", src.URL, resp.StatusCode)
	}

	domains, err := parse(resp.Body, src.Format)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", src.Name, err)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("source %s returned 0 domains", src.Name)
	}

	bf := bloom.NewWithEstimates(uint(len(domains)), falsePositiveRate)
	exact := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		bf.AddString(d)
		exact[d] = struct{}{}
	}

	return &Blocklist{
		ID:       src.ID,
		Name:     src.Name,
		Category: src.Category,
		bloom:    bf,
		exact:    exact,
	}, nil
}

func parse(r io.Reader, format SourceFormat) ([]string, error) {
	out := make([]string, 0, 100_000)
	seen := make(map[string]struct{}, 100_000)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024) // 1 MiB линии для длинных host-files

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		var domain string
		switch format {
		case FormatHosts:
			// "0.0.0.0 example.com  # comment"
			line = stripComment(line)
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			ip := fields[0]
			if ip != "0.0.0.0" && ip != "127.0.0.1" && ip != "::" && ip != "::1" {
				continue
			}
			domain = strings.ToLower(fields[1])
		case FormatDomainsOnly:
			line = stripComment(line)
			line = strings.TrimSpace(line)
			// OISD wildcard format: "*.example.com" → "example.com".
			// Subdomain match всё равно покрывает все sub-уровни, см. matchSubdomain.
			line = strings.TrimPrefix(line, "*.")
			domain = strings.ToLower(line)
		case FormatAdblock:
			// "||example.com^" → "example.com"
			line = stripComment(line)
			if !strings.HasPrefix(line, "||") {
				continue
			}
			line = strings.TrimPrefix(line, "||")
			line = strings.TrimSuffix(line, "^")
			line = strings.TrimSuffix(line, "$important")
			// Игнорируем правила с путями/параметрами — DNS-уровень их не видит
			if strings.ContainsAny(line, "/$*?") {
				continue
			}
			domain = strings.ToLower(strings.TrimSpace(line))
		}

		// Базовая валидация домена
		if !isValidDomain(domain) {
			continue
		}
		// localhost и broadcast IPs не блокируем
		if domain == "localhost" || domain == "broadcasthost" || domain == "0.0.0.0" {
			continue
		}
		if _, exists := seen[domain]; exists {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func stripComment(s string) string {
	if i := strings.IndexAny(s, "#!"); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func isValidDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	if !strings.Contains(s, ".") {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// DefaultSources — куратированные блок-листы для MVP.
// На production это будет приходить с control plane через gRPC sync; на edge
// в standalone-режиме (self-host) edge скачивает их сам.
var DefaultSources = []Source{
	{
		ID:       1,
		Name:     "OISD basic",
		Category: "ads",
		URL:      "https://small.oisd.nl/domainswild",
		Format:   FormatDomainsOnly,
	},
	{
		ID:       2,
		Name:     "Steven Black unified",
		Category: "ads",
		URL:      "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Format:   FormatHosts,
	},
	{
		ID:       3,
		Name:     "AdGuard DNS Filter",
		Category: "ads",
		URL:      "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
		Format:   FormatAdblock,
	},
}
