# vdns-edge

VantageDNS edge resolver. Один статический Go-бинарник на каждой из 10 нод.
Принимает DoH (HTTPS), DoT (TLS), DoQ (QUIC), Plain (UDP/TCP), резолвит
рекурсивно, фильтрует по Bloom-filter blocklist'ам, async-шипит query log
в control plane.

## Структура

```
edge/
├── cmd/vdns-edge/         # main, flag parsing, lifecycle
├── internal/
│   ├── config/            # static node config (YAML), per-user Profile store
│   ├── server/            # listeners DoH/DoT/Plain (DoQ — Sprint 6+)
│   ├── resolver/          # recursive resolution + cache + root hints
│   ├── filter/            # Bloom-filter pipeline + serialization
│   ├── sync/              # gRPC client → control plane
│   ├── log/               # query log shipper (batch + flush)
│   └── metrics/           # Prometheus
├── proto/                 # ConfigSync, QueryLogIngest gRPC schemas
├── deploy/
│   ├── Dockerfile
│   └── systemd-vdns-edge.service
├── dev.yaml               # local-dev config
├── go.mod
└── README.md
```

## Local dev

```bash
# Зависимости
cd edge
go mod download

# Сборка
go build -o bin/vdns-edge ./cmd/vdns-edge

# Запуск (без TLS, на :1053)
./bin/vdns-edge --config dev.yaml

# Тест
dig @127.0.0.1 -p 1053 example.com
```

## Production deploy

Через Ansible: `deploy/edge/ansible/`. Каждая нода получает:
- бинарник `/usr/local/bin/vdns-edge` (из GitHub Releases via GoReleaser)
- конфиг `/etc/vdns-edge/config.yaml` (рендерится из Jinja-template)
- systemd unit `vdns-edge.service`
- Caddy для TLS-термина DoH (wildcard `*.dns.vantagedns.com` через DNS-01)

## Sprint roadmap

- ✅ **Sprint 1 (текущий):** skeleton — все packages, фундамент.
- 🔁 **Sprint 2:** работающий DoH endpoint в Helsinki, recursive из коробки, 1 hardcoded blocklist (OISD).
- 🔁 **Sprint 3:** ClickHouse-инстанс на Helsinki, gRPC sync server в backend, реальный config-sync, real query log shipping.
- 🔁 **Sprint 4:** каталог blocklists (10-15), daily refresh, custom blocklist+allowlist UI.
- 🔁 **Sprint 5:** Ansible playbook, раскатка на 4 nodes (HEL/VIE/JPN/USC), Geo-DNS на dns.vantagedns.com.
- 🔁 **Sprint 6:** все 10 nodes, AnalyticsView, DoQ через quic-go, DDR (RFC 9462).
- 🔁 **Sprint 7:** open-source release, self-hosting docs, beta launch.
