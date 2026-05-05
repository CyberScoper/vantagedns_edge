package config

import (
	"net/http"
	"strings"
)

// ExtractFromDoHPath парсит config-id из URL пути DoH-запроса.
// Формат: /<config-id>/dns-query
// Пример: /k7m2px9q/dns-query → "k7m2px9q"
func ExtractFromDoHPath(r *http.Request) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) < 2 {
		return "", false
	}
	if parts[1] != "dns-query" {
		return "", false
	}
	if !validConfigID(parts[0]) {
		return "", false
	}
	return parts[0], true
}

// ExtractFromDoTSNI парсит config-id из SNI hostname DoT-соединения.
// Формат: <config-id>-vantagedns.dns.vantagedns.com
// Пример: k7m2px9q-vantagedns.dns.vantagedns.com → "k7m2px9q"
func ExtractFromDoTSNI(sni string) (string, bool) {
	const suffix = "-vantagedns.dns.vantagedns.com"
	if !strings.HasSuffix(sni, suffix) {
		return "", false
	}
	id := strings.TrimSuffix(sni, suffix)
	if !validConfigID(id) {
		return "", false
	}
	return id, true
}

// validConfigID проверяет формат: 8 lowercase alphanumeric символов.
func validConfigID(s string) bool {
	if len(s) != 8 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
