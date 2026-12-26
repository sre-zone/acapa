# acapa

**English** | [简体中文](README.md)

**acapa** is a server-side platform for analyzing packet captures offline. Upload a pcap, pcapng or snoop capture, the server decodes it packet by packet into SQLite, external systems read the results through a REST API, and a web workbench modeled on [PacketLens](https://github.com/ddosi/PacketLens) lets analysts browse them.

PacketLens parses entirely in the browser. acapa moves parsing to the server and persists the results, so programs can consume them directly and several people can share one parse. The whole platform is a single Go binary with the web frontend embedded; SQLite is the only dependency.

## Features

- **File formats**: pcap, pcapng and snoop.
- **Per-packet storage**: each packet gets a summary row (addresses, ports, protocol, Info, TCP flags and anomalies, and more) along with its protocol tree and raw bytes. Truncated or malformed packets never stop a parse, and unfinished parses resume after a restart. A pcap with unreadable bytes part-way is read on from the next intact record, and the capture carries a warning about what was skipped.
- **Protocol tree**: Wireshark-style field-by-field breakdown with two-way highlighting against the hex view. Ethernet, VLAN, ARP, IPv4, IPv6 and its extension headers, TCP, UDP, ICMPv4/v6, DNS/mDNS, HTTP, TLS, QUIC, SMB, MQTT, MySQL, PostgreSQL, Syslog, NBNS, FTP, SMTP, POP3, IMAP, IRC and Redis have dedicated decoders; every other protocol gets a generic field tree.
- **Packet workbench**: Wireshark-style display filters, quick filter chips, time range selection, relative and absolute time, keyboard navigation, and CSV or pcap export of the filtered result.
- **Traffic analysis**: overview (KPIs, protocol breakdown, traffic timeline, top conversations and endpoints), protocol hierarchy (click a layer to drill down), conversations, endpoints and service ports, TCP/UDP flow analysis (RTT, retransmissions, follow stream), charts and a topology map.
- **Application layer**: DNS transactions, HTTP transactions (HTTP/1.1 and HTTP/2), TLS handshakes (SNI, version, cipher suite, ALPN, JA3/JA4/JA3S, post-quantum and ShangMi suites), X.509 certificates (DER download), plaintext credentials, and files extracted from HTTP, TFTP and SMB.
- **TLS decryption**: import an SSLKEYLOGFILE or read Decryption Secrets Blocks (DSB) embedded in a pcapng automatically. TLS 1.2 and 1.3 with AES-GCM and ChaCha20-Poly1305 are supported, and the decrypted plaintext feeds back into HTTP transactions, credentials, files and alerts.
- **Security diagnosis**: 45 built-in rules (port scan, SYN flood, DNS tunneling, DGA domains, plaintext credentials, SQL injection and XSS, suspicious certificates, weak TLS, and more) plus beaconing and long-connection behavior analysis, with alert triage, an asset risk ranking, IoC indicators, suppression rules, cases with evidence export, and an audit log.
- **Threat intelligence**: IoC library, allowlist and GeoIP / ASN databases (MMDB or CSV) read from `data/lib/` at start-up, offline scoring and analyst verdicts; the page gives the download links for an empty library.
- **Host forensics and reporting**: host inventory (MACs, OUI vendors, OS guesses, ARP bindings, DHCP events); reports export as Markdown, HTML, JSON, CSV, pcap, IoC list, asset list or evidence manifest.
- **Tools and UI**: a visual tcpdump command generator; Chinese and English interfaces; dark and light themes; responsive layout.
- **REST API**: everything the UI shows is also available as JSON, and the packet endpoints accept the same display filter expressions.

## How it works

```
Browser (React single-page app, embedded in the binary)
   │  /api/v1/* (JSON) + static assets
   ▼
acapa serve ─────────────────────────────────────────────
  api        HTTP routes and handlers
  ingest     upload, task queue, parsing worker, recovery
  pcapfile   pcap / pcapng / snoop readers
  decode     layered decoding into summary columns and Info
  prototree  protocol tree
  analyze    TCP anomalies and fact aggregation
  store      SQLite repository and migrations
  webui      embedded frontend
   │
   ▼
{data.dir}/acapa.db    {data.dir}/uploads/    {data.dir}/tmp/

External systems ──► /api/v1/*
```

An uploaded file is written to disk and recorded as `queued`, then a single worker inside the process parses captures one at a time. Each decoded packet is written to SQLite in batches together with its protocol tree and raw bytes, while facts such as the protocol hierarchy, hosts, application transactions and alerts accumulate. Once a parse ends, successfully or not, the original file is deleted; every later query and export works from the database.

## Getting started

### Requirements

- Go 1.27.5 or newer
- Node.js and pnpm. `web/package.json` pins pnpm 12.30.1 through its `packageManager` field; with corepack enabled (`corepack enable`) that version is used automatically
- Neither is needed to run a binary that has already been built

Currently verified with Go 1.27.5, Node.js 26 and pnpm 12.30.1. The SQLite driver is pure Go, so the build does not need CGO.

### Build and run

```bash
make build                               # builds the frontend, compiles bin/acapa, copies the example config
make libs                                # optional: downloads the threat intel libraries (GeoIP and IoC) to bin/data/lib
cd bin
./acapa serve --config ./config.yaml
```

The example config listens on `0.0.0.0:8080`. Open `http://<host>:8080` in a browser and drop a capture file onto the upload area.

Running `./acapa serve` without arguments uses the built-in defaults and listens on `127.0.0.1:8080` only. From the source tree, `make run` works as well.

### Configuration

| Key | Flag | Environment variable | Default | Description |
|---|---|---|---|---|
| `server.addr` | `--addr` | `ACAPA_SERVER_ADDR` | `127.0.0.1:8080` | HTTP listen address |
| `data.dir` | `--data-dir` | `ACAPA_DATA_DIR` | `data` | Data directory holding the database, uploads, temporary files and the threat intel libraries (`lib/`) |
| `upload.max_size` | `--max-upload-size` | `ACAPA_UPLOAD_MAX_SIZE` | `2GiB` | Size limit for one uploaded file; accepts forms such as `500MiB` or `2GiB`, a bare number is bytes |

```yaml
server:
  addr: "0.0.0.0:8080"
data:
  dir: "data"
upload:
  max_size: "2GiB"
```

- Precedence: flag > environment variable > config file > default.
- The config file is set with `--config`. Without it, `./acapa.yaml` and then `$HOME/.acapa.yaml` are tried; neither existing is not an error.
- `config.yaml` in the repository root is the example; `make build` copies it to `bin/config.yaml`.
- `./acapa serve --help` lists every flag.

## Using the workbench

### Pages

Opening a capture enters the workbench. The navigation on the left is grouped by purpose:

| Page | Purpose |
|---|---|
| Overview | KPIs, protocol breakdown, traffic timeline, top conversations and endpoints |
| Packets | Display filter, time range selection, packet list, protocol tree linked to the hex view, CSV / pcap export |
| Protocol Layers | Packets and bytes per encapsulation path; click a layer to jump to its packets |
| Conversations / Endpoints | IPv4 / IPv6 / TCP / UDP / Ethernet conversations, endpoint and service port statistics |
| Flow Analysis | RTT, retransmissions and follow stream for TCP/UDP flows |
| Charts | Protocol throughput, length distribution, TCP events, TCP flag distribution, top service ports |
| Topology | Traffic map between hosts; double-click a node to see its packets |
| DNS Analysis, HTTP Transactions, TLS / Certificates | Application transactions, handshakes, certificates and TLS decryption |
| Credentials, Extracted Files | Credentials and files extracted from plaintext and decrypted traffic |
| Security Posture | Alert Queue, Asset Risk Ranking, IoC Indicators, Cases, Suppression Rules, Audit Log |
| Threat Intel | IoC library, allowlist, GeoIP / ASN and scoring |
| Host Inventory | Host inventory, ARP bindings, DHCP events |
| Analysis Report | Traffic, application layer and security conclusions with export in several formats |
| TCPDUMP Command Generator | Frontend-only tcpdump command builder with a parameter guide |

On the packets page, `↑` / `↓` move between packets, `Enter` applies the filter and `Esc` closes a drawer.

### Display filters

A filter combines fields, comparison operators and logical operators. An expression may be up to 512 bytes long.

- Logical: `&&` (and), `||` (or), `!` (not), with parentheses for grouping.
- Comparison: `==` and `!=`. Numeric fields also accept `<`, `<=`, `>` and `>=`; text fields accept `contains` and `matches` (regular expression).
- Protocols work as conditions on their own: `tcp`, `udp`, `ip`, `ipv4`, `ipv6`, `arp`, `icmp`, `icmpv6`, `dns`, `http`, `tls`, `dhcp`, `smb`, `snmp`, `telnet`, `smtp`, `pop3`, `imap`, `irc`, `redis`, `mqtt`, `ldap`, `tftp`, `ftp`, as well as `payload`, `plaintext` and `broadcast`.
- Common fields:
  - Addresses: `ip.addr`, `ip.src`, `ip.dst` (CIDR accepted), `eth.addr`, `eth.src`, `eth.dst`
  - Ports: `tcp.port`, `udp.port`, `port`, and the matching `srcport` and `dstport`
  - Frame and payload: `frame.len`, `frame.time_ns`, `payload_len`, `malformed`, `checksum_bad`, `layer`
  - TCP: flag fields such as `tcp.flags.syn`, and anomaly fields such as `tcp.analysis.retransmission`
  - Application layer: `dns.qry.name`, `dns.qry.type`, `http.host`, `http.request.method`, `http.request.uri`, `http.response.code`, `tls.sni`, `tls.version`
  - Others: `protocol`, `service`, `info`

```
tcp
ip.addr==10.0.0.1
tcp.port==443 && ip.addr==192.168.1.0/24
http.request
dns.qry.name contains example
tls.sni == example.com
http.request.uri matches "^/api/"
(icmp || icmpv6) && ip.addr==10.0.0.1
```

More examples are on the Help page inside the UI. The same expressions work in the `filter` parameter of the API.

### HTTP transactions

HTTP transactions are reconstructed per TCP connection: requests and responses on the same connection are paired in order, and the method, Host, URI, User-Agent and duration come from the request direction. When a capture holds only responses and no requests, for example a one-way capture from server to client, those columns are empty; the responses are still listed and marked as orphan responses.

When the capture was sampled, lost packets or ended before a transfer completed, response bodies are incomplete: the Response Body column shows the captured size and the declared length and marks the row as incomplete (`response_truncated` in the API). The preview always covers what the capture actually kept: an incomplete body whose captured bytes are binary is shown with `\xNN` escapes, and a body of which not one byte was captured is previewed by its response head, shown in full on hover. Complete binary content gets no preview (`response_binary` is `true`).

### Threat intel libraries

The threat intel libraries live in `lib/` under the data directory (`bin/data/lib/` with the start-up shown above). acapa reads them once when it starts and every capture shares them; restart it after adding, replacing or removing a file. The directory is created when missing, and the Threat Intel page lists the download links for a library that is missing.

| File | What it is |
|---|---|
| `GeoLite2-Country.mmdb` | GeoIP country database, downloaded from <https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-Country.mmdb> |
| `GeoLite2-ASN.mmdb` | GeoIP ASN database, downloaded from <https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb> |
| `online-valid.csv` (any file name) | IoC library, downloaded from <https://data.phishtank.com/data/online-valid.csv>; one verified, online phishing record a line, its `url` being the indicator |
| `allowlist*.txt` | Optional allowlist: one IP, domain, URL, hash or file name a line |
| `geoip*.csv` | Optional network assignments: one `cidr,country,country_code,asn,org` a line, ahead of the MMDB |

A `.mmdb` file is told a country or an ASN database by what it holds, so it may be renamed. Hidden files, subdirectories and `.md` files are not read.

How indicators match:

- A PhishTank record is matched by its full URL alone (under `http://` and under `https://`, without the port and without the `#` fragment), so it hits only where the capture holds the complete request URL (plain HTTP or decrypted TLS). The host by itself is no indicator: phishing pages sit in great numbers on services anyone publishes on, such as `docs.google.com` or link shorteners, so a domain or an SNI alone proves nothing.
- A list of `host/path` lines (cybercrime-tracker, for example) works as well; there the host and the URL are both indicators.

Run `make libs` in the source directory to download the first three files of the table:

```bash
make libs                                    # downloads into bin/data/lib
make libs PROXY=http://127.0.0.1:10811       # when reaching GitHub needs a proxy
make libs LIBDIR=/var/lib/acapa/lib          # when the data directory is not bin/data
```

Each file is downloaded to a temporary file first and replaces the old one only once it is a MaxMind database or text that is not a web page. When a download fails or the content is wrong, `make` exits with an error and the libraries already there stay as they are. `make libs` also serves to update the libraries; restart afterwards as well.

`GET /api/v1/intel/libraries` returns the library directory and, for each library, its state (`ready`, `missing`, `empty` or `invalid`), its number of entries and, for an MMDB, when it was built.

### TLS decryption

Import an SSLKEYLOGFILE on the TLS / Certificates page (TLS 1.2 CLIENT_RANDOM secrets and TLS 1.3 traffic secrets are supported). Keys are stored for the current capture only. Decryption Secrets Blocks (DSB) embedded in a pcapng are read automatically.

- Supported cipher suites: AES-GCM and ChaCha20-Poly1305.
- Decrypted plaintext is reassembled into HTTP/1.1 and HTTP/2 transactions and feeds back into credentials, files and alerts.
- When decryption is not possible, the panel states why, for example no key, an unsupported cipher suite or an incomplete handshake.

### Language and theme

The top right corner switches between Chinese and English; the button next to it toggles between the dark and the light theme (dark is the default). Both choices are stored in the browser. The UI is bilingual, but the reports exported by the backend are currently written in Chinese.

## REST API

The API lives under `/api/v1`, returns JSON and currently has no authentication.

### From upload to results

```bash
# Upload: a multipart form with a `file` part and an optional `name` part for the display name.
# Returns 202 and the capture record.
curl -F "file=@sample.pcap" http://127.0.0.1:8080/api/v1/captures

# Poll the status: queued, processing, then completed, or failed.
curl http://127.0.0.1:8080/api/v1/captures/1

# Read packets page by page; `filter` accepts a display filter expression.
curl "http://127.0.0.1:8080/api/v1/captures/1/packets?page=1&page_size=100&filter=tcp.port%3D%3D80"

# Read one packet with its protocol tree and raw bytes (raw_hex, raw_base64).
curl http://127.0.0.1:8080/api/v1/packets/2

# Export a report and a filtered pcap.
curl -o report.md "http://127.0.0.1:8080/api/v1/captures/1/report/export?format=markdown"
curl -o http.pcap "http://127.0.0.1:8080/api/v1/captures/1/packets/export?format=pcap&filter=tcp.port%3D%3D80"
```

- Paginated endpoints return `{ "total": N, "page": N, "page_size": N, "items": [...] }`.
- When a parse skipped unreadable bytes of the file, the capture's `warning` field says which; otherwise it is an empty string.
- Errors return `{"error":{"code":"...","message":"..."}}` with status 400, 404, 405, 409, 413 or 500.
- Structured parameters of the packet list: `protocol`, `ip`, `src_ip`, `dst_ip`, `port`, `src_port`, `dst_port`, `from`, `to` and `q`, plus `sort`, `order`, `page` and `page_size`.

### Endpoints

`{id}` is the capture ID. Unless stated otherwise, paths start with `/api/v1/captures/{id}`.

| Group | Endpoints |
|---|---|
| Health | `GET /api/v1/health` |
| Captures | `GET`, `POST /api/v1/captures`; `GET`, `DELETE /api/v1/captures/{id}` |
| Packets | `GET /packets`; `GET /packets/export` (`format=csv` or `pcap`); `GET /api/v1/packets/{id}` |
| Statistics | `GET /stats/` followed by `protocols`, `endpoints`, `conversations`, `timeline`, `protocol-timeline`, `lengths`, `tcp-events`, `tcp-flags` or `layers` |
| Traffic | `GET /traffic/` followed by `conversations`, `endpoints`, `services` or `topology` |
| Application layer | `GET /app/` followed by `dns`, `http`, `http2`, `tls`, `certs`, `credentials` or `files` |
| TLS decryption | `GET`, `POST`, `DELETE /app/tls/keys`; `GET /app/tls/decrypt` |
| Downloads | `GET /app/certs/{sha}/download`; `GET /app/files/{sha}/download` |
| Flows | `GET /flows`; `GET /flows/stream` |
| Hosts | `GET /hosts`; `GET /hosts/arp`; `GET /hosts/dhcp` |
| Security | `GET /security`; `PATCH /security/alerts/{alert_id}`; `GET`, `POST /security/suppressions`; `DELETE /security/suppressions/{sid}`; `GET`, `POST /security/cases`; `GET`, `DELETE /security/cases/{case_id}`; `GET /security/cases/{case_id}/export`; `GET /security/audit` |
| Report | `GET /report`; `GET /report/export` with `format` set to `markdown`, `html`, `json`, `csv`, `ioc`, `ioccsv`, `assets`, `pcap`, `manifest` or `manifestmd` |
| Intel | `GET /intel`; `PATCH /intel/verdicts`; the library status `GET /api/v1/intel/libraries` is not scoped to a capture |

The handlers in `internal/api` are the authoritative reference for query parameters.

## Operations

- **No authentication**: anyone who can reach the port can upload, read and delete data. The default listens on the loopback address only; to serve other machines, stay inside a trusted network or add access control on a reverse proxy.
- **Data directory**: `{data.dir}/acapa.db` is the database, `uploads/` holds queued or in-progress files and `tmp/` holds uploads being received; all are created at startup. To back up, stop the service and copy the whole directory.
- **Original files are not kept**: the uploaded file is deleted as soon as its parse ends, and it cannot be downloaded. pcap exports are rebuilt from the packets in the database.
- **Disk usage**: besides protocol trees and raw bytes, the database stores the analysis facts, so it is considerably larger than the capture. As a reference, a capture of one million 60-byte packets produced a database about 85 times the size of the capture and was ingested at roughly 12,000 packets per second; the higher the share of small packets, the larger the factor. Plan disk space against the upload limit (2 GiB by default).
- **Damaged files**: unreadable bytes in the middle of a pcap are skipped with a warning. A file cut off at the end, or one with no intact record behind the damage, leaves the capture failed; the packets parsed before that stay browsable.
- **Queued parsing**: a single worker parses captures one at a time, so several uploads are processed in order and the home page refreshes the progress every second. Deleting a capture while it is queued or being parsed returns 409.

## Development

```bash
make dev        # Go server (8080) and the Vite dev server (5173, /api proxied to 8080)
make test       # Go tests + frontend Vitest unit tests
make vet

# Browser acceptance tests: need Playwright Chromium and a built frontend
cd web
pnpm exec playwright install chromium
pnpm build && pnpm e2e
```

Tests come in three layers: Go unit and integration tests (`go test ./...`, run against real temporary SQLite databases, with fuzz targets for the hand-written decoders); Vitest unit tests for the frontend; and Playwright acceptance tests that walk through whole flows in a real browser, with capture files generated in memory by `web/e2e/fixtures.ts`.

A plain `go build` succeeds as well, but that binary has no frontend: pages answer 503 and ask for `make web`.

```
cmd/                  command line (Cobra)
internal/config/      config keys, defaults and config file lookup
internal/model/       domain types and JSON shapes
internal/pcapfile/    pcap / pcapng / snoop readers and DSB secrets
internal/decode/      layered decoding into packet summary columns and Info
internal/prototree/   protocol tree: dedicated decoders and generic fallback
internal/analyze/     TCP anomalies and fact aggregation
internal/app/         application layer: DNS, HTTP, TLS, plaintext protocols, credentials, files
internal/filter/      display filters compiled into SQL conditions
internal/flow/        TCP/UDP flow reassembly
internal/http1/       HTTP/1.1 stream reconstruction
internal/http2/       HTTP/2 and HPACK decoding
internal/tlsdec/      TLS decryption
internal/security/    diagnosis rules, triage, suppressions, cases and audit
internal/intel/       IoCs, allowlist, GeoIP / ASN and MMDB reading
internal/report/      report and evidence manifest export
internal/store/       SQLite repository and migrations
internal/ingest/      upload, task queue, parsing worker, recovery
internal/api/         HTTP routes and handlers
internal/webui/       go:embed of the frontend and SPA fallback
web/                  React + TypeScript + Vite frontend
docs/superpowers/     design document and implementation plans
```

Frontend stack: React 19, TypeScript, Vite, Ant Design, Apache ECharts, TanStack Query and React Router.

## Documentation

- [Design document](docs/superpowers/specs/2026-12-14-pcap-analysis-platform-design.md) (Chinese): architecture, data model, API, and the design and acceptance criteria of every phase.
- [Implementation plans](docs/superpowers/plans/): the task breakdown of each phase.
- The Help page inside the UI: filter examples, keyboard shortcuts and common endpoints.

## License

[MIT](LICENSE)

## Acknowledgements

- [PacketLens](https://github.com/ddosi/PacketLens): the reference for how the web workbench is organized and interacts.
- [gopacket](https://github.com/gopacket/gopacket): capture file reading and layered decoding. The protocol tree and Info column follow Wireshark's presentation.
- [Ant Design](https://ant.design/) and [Apache ECharts](https://echarts.apache.org/): frontend components and charts.
