# Net Probe Metrics Stream Handler

This directory contains the Net Probe stream handler.

It can attach to netprobe input streams to summarize probe traffic.

[NetProbeStreamHandler.h](NetProbeStreamHandler.h) contains the list of metrics.

---

## Test Types

pktvisord refuses a timeout of 0 for every test type, and the policy fails to start:

- `timeout_msec: 0`, even when the handler sets its own TTL: `timeout_msec needs to be greater than 0 for test_type <type>`.
  With 0, every `ping` or `tcp` request would count as a timeout, however fast its reply. An `http` or `doh` request
  would have no timeout: one to a server that accepts the connection and never answers would stay open and never be
  reported, and each interval would open another.
- A handler `xact_ttl_ms` of 0, or an `xact_ttl_secs` of 0 when no `xact_ttl_ms` is set:
  `<key> needs to be greater than 0`.

### ping

Sends ICMP echo requests to the configured targets and measures round-trip latency.
Requires raw-socket privileges.

A request with no reply within `timeout_msec` (or the handler's `xact_ttl_ms` / `xact_ttl_secs`, when
set) counts once in `packets_timeout`, and its reply, if one comes later, counts nowhere. It is counted
at the next ICMP packet the host receives after the timeout, or at the input's next heartbeat (every
30 seconds) at least a second after it, whichever comes first. A request sent near the end of a window
can therefore count its timeout in the next window.

A timeout longer than 4294967295 ms (about 49 days) counts as 4294967295 ms.

### tcp

Opens a TCP connection to the configured target host+port and measures connect latency.

A connect that completes after `timeout_msec` (or the handler's `xact_ttl_ms` / `xact_ttl_secs`, when set)
counts in `packets_timeout`, not as a success. A timeout longer than 4294967295 ms counts as 4294967295 ms, as
for `ping`.

### http

Issues HTTP requests (default: GET) to one or more URL targets using a libcurl-backed async transport.
Unlike ping/tcp, HTTP targets are specified as full URLs.

#### Configuration

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `test_type` | string | — | Set to `"http"` to enable HTTP probing |
| `targets.<name>.target` | string | — | Full URL to probe, e.g. `http://example.com/health` |
| `interval_msec` | uint64 | 5000 | How often to issue a probe, in milliseconds |
| `timeout_msec` | uint64 | 2000 | Per-request timeout in milliseconds, from 1 to `interval_msec`. `0` is refused (see [Test Types](#test-types)). |
| `http_method` | string | `"GET"` | HTTP method to use for all targets (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, …) |
| `expected_status` | list of strings | *(unset)* | Status codes/classes that count as a **success**. Entries: exact code (`"200"`), a class shorthand (`"2xx"`), or a range (`"200-299"`). When unset, the default is any `2xx`/`3xx` status. Overridden per-response by `failure_status` (see below). |
| `failure_status` | list of strings | *(unset)* | Status codes/classes that **always** count as a failure (`http_status_failures`), even if they also match `expected_status` or the default 2xx/3xx range. Same grammar as `expected_status`. Evaluation order per response: `failure_status` is checked first; if it matches, the response fails regardless of anything else. |
| `expected_body` | string | *(unset)* | Substring that must appear in the response body for the probe to succeed. Only evaluated when the HTTP status already passed (`expected_status`/`failure_status`/default). Combines with `expected_body_regex` using **AND** — both must match if both are set. A body-check failure on an otherwise-successful status is counted as `content_failures`, not `http_status_failures`. |
| `expected_body_regex` | string | *(unset)* | Regex (ECMAScript syntax) that must match somewhere in the response body. Same AND semantics and `content_failures` accounting as `expected_body`. |
| `body_check_max_bytes` | uint64 | 524288 (512 KiB) | Maximum number of response-body bytes captured for `expected_body`/`expected_body_regex` evaluation. If a response body exceeds this, it is truncated and the **body check is skipped** for that sample (classified on status alone, with a warning logged) rather than risk a false `content_failures` on a match that lives past the cap, or an anchored regex matching the truncation boundary. Raise it if your health endpoints return large bodies whose match text is deep in the response. |
| `body` | string | *(unset)* | Request body to send. Only valid when `http_method` is `POST`, `PUT`, or `PATCH` — set on any other method throws a config error at start. Like custom headers, a body-bearing probe does **not** follow redirects (a `307`/`308` preserves the method and body, which would resend the payload to the redirect target). |
| `targets.<name>.headers` | map | *(unset)* | Per-target HTTP headers (name → value), e.g. `Authorization: Bearer <token>`. Sent only on requests to that target. **Redaction note:** header *values* are never echoed back by `info_json`/status output — they're replaced with `<redacted>`. Header *names* (e.g. `Authorization`) are still surfaced (as `header_names`) since they're useful for debugging and carry no secret. **Redirects:** when a target has custom headers, the probe does **not** follow HTTP redirects — libcurl would otherwise re-send the headers to the redirect target (possibly another host), leaking secret headers. A `30x` is then reported as the response status (configure `expected_status` if a redirect should count as success). |
| `proxy` | string | *(unset)* | HTTP/HTTPS proxy URL for all targets, e.g. `http://user:pass@proxy.example:3128`. Applies to `http` and `doh` only (not `tcp`/`ping`). Like headers, the configured value is fully redacted (`<redacted>`) wherever config is echoed back — even the host/port, since the whole string can carry embedded credentials. When unset the probe connects **directly** and ignores ambient `http_proxy`/`https_proxy` environment variables, so results do not depend on the deployment environment. |
| `tls.verify` | bool | `true` | Whether to verify the target's TLS certificate/hostname. Set `false` only for testing against self-signed endpoints. |
| `tls.ca_file` | string | *(unset)* | Path to a CA bundle to trust in addition to (or instead of) the system store. Must exist at start time or the stream fails to start. |
| `tls.cert_file` / `tls.key_file` | string | *(unset)* | Client certificate + private key for mutual TLS (mTLS). Must be set together — setting one without the other is a config error. |
| `json_path` | string | *(unset)* | RFC 6901 JSON Pointer (e.g. `/data/status`) evaluated against the response body parsed as JSON. With `json_equals`, the value at the pointer must equal it; alone, the pointer must simply resolve. Non-JSON body, unresolved pointer, or value mismatch → `content_failures`. |
| `json_equals` | string | *(unset)* | Expected value at `json_path`, compared as a string (numbers/bools compared against their compact JSON text, so `"200"` matches `200`). Requires `json_path`. |
| `not_contains` | string | *(unset)* | The response body must **not** contain this substring (inverse of `expected_body`). A hit → `content_failures`. |
| `body_not_matches_regex` | string | *(unset)* | The response body must **not** match this ECMAScript regex (inverse of `expected_body_regex`). A match → `content_failures`. |
| `min_response_size_bytes` / `max_response_size_bytes` | uint64 | *(unset)* | Bound the response body size (true downloaded size, exact even if the captured body was truncated). Out of bounds → `content_failures`. If both set, `min ≤ max`. |
| `fail_if_header_matches` | map | *(unset)* | Map of `header-name: value_regex`. Fail (`content_failures`) if a response header with that name (case-insensitive) has a value matching the regex. |
| `fail_if_header_not_matches` | map | *(unset)* | Map of `header-name: value_regex`. Fail unless some response header with that name matches the regex (i.e. requires the match). |
| `max_last_modified_diff_secs` | uint64 | *(unset)* | Fail if the response `Last-Modified` is older than this many seconds, or is absent/unparseable. |
| `valid_http_versions` | list of strings | *(unset)* | Allowed negotiated HTTP versions (`"1.0"`, `"1.1"`, `"2"`, `"3"`). A negotiated version outside the set → `content_failures`. |
| `targets.<name>.ip_version` | uint64 (4 or 6) | *(unset)* | Force IPv4 or IPv6 resolution for that target (`CURLOPT_IPRESOLVE`). Per-target, same key ping/tcp already accept. |
| `targets.<name>.resolve` | list of strings | *(unset)* | Per-target `host:port:address` overrides — pin the connect address without changing the `Host`/SNI/cert verification. Applied via `CURLOPT_CONNECT_TO` (scoped to that target's request; it does not populate the shared DNS cache, so an override on one target never leaks to another target for the same `host:port`). IPv6 literals may be written with or without brackets (`host:443:2001:db8::1` or `host:443:[2001:db8::1]`). |

All of `json_path`/`json_equals`/`not_contains`/`body_not_matches_regex`/`min|max_response_size_bytes`/`fail_if_header_matches`/`fail_if_header_not_matches`/`max_last_modified_diff_secs`/`valid_http_versions` are **response assertions**: they run only after the status check passes, are ANDed together, and a failure of any is counted as `content_failures` (never `successes`, never `http_status_failures`). Body-reading assertions (`expected_body`/`expected_body_regex`/`not_contains`/`body_not_matches_regex`/`json_path`) are **skipped** (with a warning) when the response body exceeded `body_check_max_bytes`; size/header/version assertions are unaffected. Assertion string values (`not_contains`, `body_not_matches_regex`, `json_equals`, and the header `value_regex`s) are redacted from `info_json` like other secrets.

#### Success semantics

HTTP probes classify results, per response, in this order:

1. **`failure_status` match** → always `http_status_failures`, regardless of anything else below.
2. Otherwise, **status check**: `expected_status` if configured, else the default (**2xx**/**3xx** → pass, anything else → `http_status_failures`).
3. If the status check passed and `expected_body`/`expected_body_regex` are configured: body check failure → `content_failures`; body check pass (or no body check configured) → `successes`.

So the precedence is: `failure_status` wins over `expected_status`/default, and body checks are only ever evaluated on an already-passing status.

Transport errors (DNS resolution failure, TCP connect failure, timeout) are counted in the corresponding existing failure counter (`dns_lookup_failures`, `connect_failures`, `packets_timeout`) and never reach status/body evaluation.

**Default User-Agent:** unless a request otherwise sets its own, probes send `User-Agent: pktvisor/<version>`.

### doh

Issues DNS-over-HTTPS (DoH) queries to one or more URL targets using a libcurl-backed async transport (RFC 8484).
Like `http`, targets are specified as full URLs (e.g. `https://1.1.1.1/dns-query`).

#### Configuration

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `test_type` | string | — | Set to `"doh"` to enable DoH probing |
| `targets.<name>.target` | string | — | DoH URL to probe, e.g. `https://1.1.1.1/dns-query` |
| `qname` | string | **required** | DNS name to query (e.g. `example.com`) |
| `qtype` | string | `"A"` | DNS query type (e.g. `A`, `AAAA`, `MX`, `TXT`) |
| `interval_msec` | uint64 | 5000 | How often to issue a probe, in milliseconds |
| `timeout_msec` | uint64 | 2000 | Per-request timeout in milliseconds, from 1 to `interval_msec`. `0` is refused (see [Test Types](#test-types)). |
| `http_method` | string | `"POST"` | HTTP method to use for the DoH wire-format query (`POST` or `GET`) |
| `proxy` | string | *(unset)* | Same as the `http` test type — see above. |
| `tls.verify` / `tls.ca_file` / `tls.cert_file` / `tls.key_file` | — | *(unset)* | Same as the `http` test type — see above. |

`expected_status`, `failure_status`, `expected_body`, `expected_body_regex`, `body`, and per-target `headers` are **HTTP-only** and are rejected at config time for `test_type: doh` (a DoH response's "content" is the DNS answer, evaluated via `qname`/`qtype`/rcode instead — see below).

#### Success semantics

A DoH probe is counted as a **success** only when both of the following are true:

1. The HTTP response status is **2xx or 3xx**
2. The DNS response is parseable (QR=1, size ≥ 12 bytes) **and** the DNS rcode is **NOERROR** (0)

Other outcomes are classified as:

- **HTTP 4xx/5xx** → counted as `http_status_failures`
- **HTTP 2xx/3xx but non-NOERROR or unparseable DNS response** → counted as `dns_response_failures`
- **Transport errors** (DNS resolution failure, TCP connect failure, timeout) → counted in the corresponding failure counter (`dns_lookup_failures`, `connect_failures`, `packets_timeout`)

The `top_rcodes` TopN metric records the DNS rcode name (e.g. `NOERROR`, `NXDOMAIN`, `SRVFAIL`) for every response with a 2xx/3xx HTTP status. Unparseable responses are recorded as `PARSE_ERROR`.

Response-time metrics (`response_histogram_us`, `response_quantiles_us`, `response_min_us`, `response_max_us`) and HTTP response phase metrics (`response_dns_us`, `response_connect_us`, `response_tls_us`, `response_ttfb_us`) apply to DoH probes in exactly the same way as for `http` probes.

#### Example configuration (YAML policy)

```yaml
handlers:
  modules:
    netprobe_doh:
      type: netprobe

input:
  module: netprobe
  config:
    test_type: doh
    qname: example.com
    qtype: A
    http_method: POST
    interval_msec: 5000
    timeout_msec: 2000
    targets:
      cloudflare_doh:
        target: "https://1.1.1.1/dns-query"
      google_doh:
        target: "https://8.8.8.8/dns-query"
```

To enable HTTP response phase timing for DoH:

```yaml
handlers:
  modules:
    netprobe_doh:
      type: netprobe
      config:
        enable:
          - http_response_phases
```

### dns

Sends one DNS query over UDP to each target every interval, to monitor a resolver directly. `target` is the
resolver's IP address or hostname.

#### Configuration

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `test_type` | string | — | Set to `"dns"` |
| `targets.<name>.target` | string | — | The resolver's IP address or hostname |
| `targets.<name>.port` | uint64 | 53 | The resolver's port, from 1 to 65535 |
| `qname` | string | **required** | DNS name to query, checked as for `doh` |
| `qtype` | string | `"A"` | DNS query type, case insensitive, checked as for `doh` |
| `interval_msec` | uint64 | 5000 | How often to issue a probe, in milliseconds |
| `timeout_msec` | uint64 | 2000 | How long to wait for the reply, in milliseconds, from 1 to `interval_msec` |

Per-target `headers` and `resolve`, `proxy`, `tls` and the HTTP response checks are rejected for `dns`.

#### Success semantics

Each attempt sends the query from its own socket, with a random transaction ID. A reply counts only if it
carries that ID and either echoes the question (the same name in any case, the same type and class `IN`) or
carries no question and an error rcode. Anything else is ignored, and the attempt keeps waiting. Each attempt
counts once in `attempts`, and its outcome in one of:

| Outcome | Counted in |
|---------|------------|
| The reply's rcode is NOERROR | `successes`, `top_rcodes` `NOERROR`, the response time metrics |
| The reply's rcode is another, such as NXDOMAIN, SERVFAIL or REFUSED | `dns_response_failures`, `top_rcodes` |
| A record the reply declares does not parse | `dns_response_failures`, `top_rcodes` `PARSE_ERROR` |
| No reply within `timeout_msec` | `packets_timeout` |
| The resolver's host answers with ICMP port unreachable | `connect_failures` |
| The target's hostname does not resolve | `dns_lookup_failures` |

The answer itself is not checked: a NOERROR reply with no records is a success. A truncated reply counts by its
rcode; the probe does not retry over TCP. Unreachable errors depend on the platform: on Linux and macOS a port
unreachable is a connect failure, while a host or network unreachable can end as a timeout; on Windows a closed
port is a timeout.

---

## Metrics

All metrics are per-target (keyed by the name given in the `targets` config map).

### Counters (group: `counters`, default ON)

| Metric | Description |
|--------|-------------|
| `attempts` | Total probe attempts |
| `successes` | Total successful probes |
| `connect_failures` | TCP/socket connection failures |
| `dns_lookup_failures` | DNS resolution failures |
| `packets_timeout` | Probes that timed out. For `ping`, requests with no reply within `timeout_msec`, whether the reply came late or never came |
| `http_status_failures` | HTTP/DoH responses whose HTTP status failed the configured status checks (default: any status outside 2xx/3xx). See [Success semantics](#success-semantics) above for the full `failure_status`/`expected_status` precedence — this counter fires whenever that evaluation lands on "fail," whether by the default 2xx/3xx rule, an `expected_status` miss, or a `failure_status` hit. |
| `content_failures` | HTTP responses whose status passed the status check but at least one configured response assertion failed — body (`expected_body`, `expected_body_regex`, `not_contains`, `body_not_matches_regex`), JSON (`json_path`/`json_equals`), size (`min_response_size_bytes`/`max_response_size_bytes`), header (`fail_if_header_matches`/`fail_if_header_not_matches`, `max_last_modified_diff_secs`) or protocol version (`valid_http_versions`). Never incremented together with `successes` or `http_status_failures` for the same response — HTTP-only (not applicable to `doh`, which has no response-assertion config). |
| `top_status_codes` | Top HTTP status codes observed (e.g. `"200"`, `"404"`, `"503"`) |
| `dns_response_failures` | DNS replies that were not NOERROR or did not parse: for `doh`, responses with HTTP 2xx/3xx; for `dns`, every reply. Written for `doh` and `dns` targets only |
| `top_rcodes` | Top DNS response codes observed in DoH and DNS probes (e.g. `"NOERROR"`, `"NXDOMAIN"`, `"SRVFAIL"`, `"PARSE_ERROR"`). Written for `doh` and `dns` targets only |
| `tls_cert_expiry_epoch_sec` | Unix timestamp (seconds) of the earliest `notAfter` in the target's presented TLS certificate chain. Only present once at least one sample has carried cert info (absent entirely for plain-HTTP targets). On merge/rollup, the **latest non-zero value wins** (last-known-good, not max-of-window) — see the keep-alive note below for why this matters. Example alerting expression: fire a warning when `tls_cert_expiry_epoch_sec - time() < 14 * 86400` (certificate expires within 14 days). |

**Keep-alive / cert-cache note:** each netprobe input stream shares one libcurl multi-handle (connection pool) across all its `http`/`doh` targets, so TCP+TLS connections are reused (keep-alive) across probe intervals whenever the server allows it. libcurl's `CERTINFO` is only populated on transfers that actually perform a fresh TLS handshake — a request served over a reused pooled connection reports no cert info at all. To keep `tls_cert_expiry_epoch_sec` from flapping to "absent" every time a connection is reused, the probe caches the last known expiry per target and reports it on every sample until a fresh handshake supersedes it.

### Histograms (group: `histograms`, default ON)

| Metric | Description |
|--------|-------------|
| `response_histogram_us` | Histogram of total response times in microseconds |
| `response_min_us` | Minimum total response time in microseconds (within the reporting interval); derived from the histogram |
| `response_max_us` | Maximum total response time in microseconds; derived from the histogram |

### Quantiles (group: `quantiles`)

| Metric | Description |
|--------|-------------|
| `response_quantiles_us` | Quantiles of total response times in microseconds |
| `response_size_bytes` | Quantiles of HTTP response body size in bytes (`http` test type only) |

### HTTP response phases (group: `http_response_phases`, opt-in)

These metrics are only emitted when the `http_response_phases` group is explicitly enabled
(e.g. `enable: [http_response_phases]` in the handler config).

| Metric | Description |
|--------|-------------|
| `response_dns_us` | DNS resolution time quantiles in microseconds |
| `response_connect_us` | TCP connect time quantiles in microseconds |
| `response_tls_us` | TLS handshake time quantiles in microseconds |
| `response_ttfb_us` | Time-to-first-byte quantiles in microseconds |

### Availability (group: `availability`, off by default)

The same counters as the `counters` group, for many targets at a low series count. A target's failure
counters are written only in a window where they are above 0, so with `histograms` also disabled, as in
the example below, a healthy HTTPS target is 4 series instead of about 10. The names and labels are those
of `counters`.

Written for every target in every window in which it was probed or a result for it arrived:

| Metric | Description |
|--------|-------------|
| `attempts` | Total probe attempts |
| `successes` | Total successful probes, 0 included |

Written as under `counters`:

| Metric | Description |
|--------|-------------|
| `top_status_codes` | Top HTTP status codes observed (`http` and `doh`). Prometheus and OpenTelemetry write it only in a window with at least one response; JSON always has the key, `[]` when empty |
| `tls_cert_expiry_epoch_sec` | Once a sample has carried certificate information |

Written only in a window where they are above 0:

| Metric | Description |
|--------|-------------|
| `connect_failures` | TCP/socket connection failures |
| `dns_lookup_failures` | DNS resolution failures |
| `packets_timeout` | Probes that timed out |
| `http_status_failures` | HTTP/DoH responses whose HTTP status failed the status checks |
| `content_failures` | HTTP responses whose status passed but a response assertion failed |
| `dns_response_failures` | `doh` and `dns` only: DNS replies that were not NOERROR or did not parse |

A failure counter that is missing in a window in which the target's `attempts` is written was 0 in that
window. The presence of a target's series does not mean it was probed in that window. A `ping` or `tcp`
probe counts its attempt when it is sent. A `ping` reply or timeout, and a `tcp` timeout, counts in the
window in which it arrives, which can be the next one; a `tcp` connect that completes after its window
closed is not counted. A window in which no probe was sent can then have the target with `attempts` 0.
`http`, `doh` and `dns` count the attempt with its result. A target with neither a probe nor a result in a
window has no series in that window.

A `ping` or `tcp` probe that fails before it sends, for example because its target's name does not
resolve, counts the failure with no attempt. A target whose name stops resolving then has `attempts` and
`successes` at 0 and `dns_lookup_failures` above 0 in every window, so a ratio of successes to attempts
gets no data rather than 0. This is the same under `counters`.

A query that reads a failure counter's instant value gets no data for a healthy target, not 0: query it
over a range, such as `sum_over_time(netprobe_connect_failures[5m]) > 0`, or add a fallback such as
`or (netprobe_attempts * 0)`. Pushed over OpenTelemetry, a series that stops has no staleness marker, so
its last value stays visible to instant queries for the query lookback (5 minutes by default) after the
target recovers.

Use `availability` only with windows that rotate (`num_periods` 2 or more). With `num_periods: 1` the
bucket never rotates and the counts are cumulative from the policy's start. A failure counter then first
appears at its first failure, with no 0 before it, so `increase()` and `rate()` do not see that failure,
and once written it stays written. Use `counters` there: its failure counters start at 0.

It writes no `top_rcodes`, and no `response_min_us` or `response_max_us` (they need `counters`). With
`counters` enabled as well, `counters` wins: every metric is written in every window. A pktvisord without
this group refuses a policy that names it, in `enable` or in `disable`:
`availability is an invalid/unsupported metric group`.

```yaml
handlers:
  modules:
    netprobe_http:
      type: netprobe
      metric_groups:
        enable:
          - availability
        disable:
          - counters
          - histograms
```

---

## Example configuration (YAML policy)

```yaml
handlers:
  modules:
    netprobe_http:
      type: netprobe

input:
  module: netprobe
  config:
    test_type: http
    http_method: GET
    interval_msec: 5000
    timeout_msec: 2000
    targets:
      health_check:
        target: "http://my-service:8080/healthz"
      api_endpoint:
        target: "https://api.example.com/ping"
```

To enable HTTP response phase timing:

```yaml
handlers:
  modules:
    netprobe_http:
      type: netprobe
      config:
        enable:
          - http_response_phases
```

---

## Target attributes

Besides the policy's own `attributes` (see the main [README](../../../README.md#policy-attributes)), each target can have
`attributes` under `input.config.targets.<name>.attributes`:

```yaml
policy_name:
  kind: collection
  attributes:
    netbox.site.name: dc-west
    netbox.tenant.name: acme
  input:
    tap: probes
    input_type: netprobe
    config:
      test_type: ping
      targets:
        gw1:
          target: 192.0.2.1
          attributes:
            netbox.site.name: dc-east
            netbox_id: "42"
            device_ip: 192.0.2.1
```

* The attributes of a target are laid over the policy's, key by key: the target's value wins. Then `target` is set.
  Here `gw1`'s series carry `netbox.site.name: dc-east`, `netbox.tenant.name: acme`, `netbox_id`, `device_ip` and
  `target`.
* The same rules apply as for the policy's attributes: scalar values kept as written, and a refused policy when a key is a
  label pktvisor sets (here also `target`, `status_code` and `rcode`).
* A target key whose Prometheus name is the same as that of a different policy key is refused (`netbox.site.name` on the
  policy and `netbox_site_name` on a target). The same key, written the same way, is an override.
* `netbox_id` takes NetBox's numeric device ID (`"42"`, not `netbox-device-42`), and `device_ip` the device's address.
* Target attributes are not part of the input's config. Policies that differ only in them share one input.
* Targets declared in a tap's config rather than in the policy get no per-target attributes; they carry the policy's.

---

## Testing notes

Automated test coverage (`test_netprobe.cpp`) exercises the `tls.*` config-validation paths
(`tls.cert_file`/`tls.key_file` pairing, `tls.ca_file` existence, `tls`/`proxy` rejected for `tcp`), but does
**not** stand up a real TLS server or perform a live mTLS handshake — CI has no fixture for issuing/validating
certificates over the wire. If you change the mTLS wiring (`tls.cert_file`/`tls.key_file`/`tls.ca_file`/`tls.verify`
plumbing into libcurl), do a manual smoke test against a real mTLS-enabled endpoint (e.g. a local nginx/envoy with
`ssl_verify_client on`) before merging.
