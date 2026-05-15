<p align="center">
  <a href="https://vantagedns.com">
    <img src="https://img.shields.io/badge/VantageDNS-Edge-blue?style=for-the-badge" alt="VantageDNS" />
  </a>
</p>

<h3 align="center">VantageDNS Edge — stateless edge DNS resolver</h3>

<p align="center">
  <a href="https://vantagedns.com"><img src="https://img.shields.io/badge/vantagedns.com-live-000000?style=flat-square" /></a>
  <img src="https://img.shields.io/badge/built_in-Go-00ADD8?style=flat-square" />
  <img src="https://img.shields.io/badge/protocols-DoH%20%C2%B7%20DoT%20%C2%B7%20DoQ%20%C2%B7%20Plain-60a5fa?style=flat-square" />
  <img src="https://img.shields.io/badge/filtering-Bloom--filter-a78bfa?style=flat-square" />
</p>

---

**The problem is simple:** standard recursive DNS resolvers are heavy, don't scale well horizontally across dozens of PoPs, and lack efficient per-user filtering logic that doesn't consume gigabytes of RAM.

VantageDNS Edge solves exactly that. It is a lightweight, stateless edge node written in Go. It handles DoH, DoT, DoQ, and Plain DNS, applies per-profile filtering via highly-optimized Bloom filters, and asynchronously ships query logs back to the control plane. No local database. No heavy state.

---

### // the edge node

One static binary does it all.

- **`/protocols`** — Native support for DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), DNS-over-QUIC (DoQ), and Plain UDP/TCP DNS.
- **`/filtering`** — Extremely fast O(1) memory-efficient Bloom-filter blocklists. Instantly syncs active profiles via gRPC/HTTP from the control plane.
- **`/analytics`** — Async, batched query log shipper. Batches up to 10,000 queries and pushes them compressed to the control plane, surviving network partitions without dropping data.
- **`/metrics`** — Built-in Prometheus exporter (`:9100`) for deep visibility into cache hit rates, upstream latency, and filtering actions.

Modes of operation: **Standalone (Bootstrap) · Control Plane Managed (HTTP/gRPC Sync)**.

---

### // why it exists

Building a globally distributed DNS filtering network shouldn't require gluing together `unbound`, `dnstap`, `logstash`, and custom brittle scripts. 

- **Stateless by design** — Nodes can be killed and restarted instantly. Configuration and profiles are hydrated from the control plane on boot.
- **Low footprint** — Runs perfectly on minimal VPS instances in any region. Memory usage is highly optimized using Bloom filters for millions of rules.
- **Safe failure modes** — If the control plane goes down, the edge node continues resolving and filtering with its cached ruleset, queuing analytics locally.

---

### // open source components

| | |
|--|--|
| [**vantagedns/edge**](https://github.com/CyberScoper/vantagedns_edge) | This repository — The stateless edge resolver node |
| **vantagedns/backend** | *Coming soon* — The control plane and analytics engine |
| **vantagedns/dashboard** | *Coming soon* — The user-facing frontend dashboard |

---

### // working with us

We're building the modern alternative to legacy DNS filtering. If you're interested in partnering, contributing, or integrating —  
reach out at **[hello@vantagedns.com](mailto:hello@vantagedns.com)** or open an issue in this repository.

---

<p align="center">
  <sub>
    <a href="https://vantagedns.com">vantagedns.com</a> ·
    <a href="https://vantagedns.com/privacy">Privacy</a> ·
    <a href="mailto:support@vantagedns.com">support@vantagedns.com</a>
  </sub>
</p>
