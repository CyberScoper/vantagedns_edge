package resolver

// rootHints возвращает IPv4 адреса ROOT-серверов.
// Согласно https://www.internic.net/domain/named.root, обновляется раз в годы.
func rootHints() []string {
	return []string{
		"198.41.0.4:53",     // a.root-servers.net (Verisign)
		"199.9.14.201:53",   // b.root-servers.net (USC-ISI)
		"192.33.4.12:53",    // c.root-servers.net (Cogent)
		"199.7.91.13:53",    // d.root-servers.net (UMD)
		"192.203.230.10:53", // e.root-servers.net (NASA)
		"192.5.5.241:53",    // f.root-servers.net (ISC)
		"192.112.36.4:53",   // g.root-servers.net (US DoD)
		"198.97.190.53:53",  // h.root-servers.net (US Army)
		"192.36.148.17:53",  // i.root-servers.net (NetNod)
		"192.58.128.30:53",  // j.root-servers.net (Verisign)
		"193.0.14.129:53",   // k.root-servers.net (RIPE)
		"199.7.83.42:53",    // l.root-servers.net (ICANN)
		"202.12.27.33:53",   // m.root-servers.net (WIDE)
	}
}
