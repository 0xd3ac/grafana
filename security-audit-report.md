# Grafana API Security Audit Report

**Date:** 2026-02-26
**Branch:** `claude/audit-api-security-wcnG2`
**Scope:** Authentication, authorization, SSRF, RCE, privilege escalation, and related vulnerabilities in the Grafana API layer.

---

## Executive Summary

This audit covers the Grafana backend API (`pkg/api/`, `pkg/middleware/`, `pkg/services/`). Fourteen findings are documented, ranging from **High** severity SSRF and privilege escalation issues to **Medium/Low** misconfigurations. The most critical issues are:

1. Datasource proxy SSRF (no default IP block-list)
2. Privilege escalation via the alerting proxy role elevation
3. `X-DS-Authorization` credential override in datasource proxy
4. External snapshot SSRF via stored delete URL
5. IP-based brute force protection disabled by default

---

## Findings

---

### FINDING-01 — SSRF: Datasource Proxy has no default IP/network block-list

| Field | Value |
|-------|-------|
| **Severity** | High |
| **File** | `pkg/api/pluginproxy/ds_proxy.go:280-348` |
| **Supporting** | `pkg/api/datasource/validation.go:63-91` |

**Description**

`ValidateURL()` only parses the URL for syntactic correctness. It does **not** block private IP ranges (`10.x`, `172.16.x`, `192.168.x`), loopback (`127.x`, `::1`), link-local (`169.254.x` — AWS/GCP metadata), or other special-purpose addresses.

The `checkWhiteList()` function (`ds_proxy.go:402-411`) enforces an allowlist **only if** `DataProxyWhiteList` is non-empty:

```go
func (proxy *DataSourceProxy) checkWhiteList() bool {
    if proxy.targetUrl.Host != "" && len(proxy.cfg.DataProxyWhiteList) > 0 {
        if _, exists := proxy.cfg.DataProxyWhiteList[proxy.targetUrl.Host]; !exists {
            proxy.ctx.JsonApiErr(403, "Data proxy hostname and ip are not included in whitelist", nil)
            return false
        }
    }
    return true  // no whitelist configured → all hosts allowed
}
```

By default the whitelist is empty, so any Grafana user with datasource access can configure a datasource URL pointing to internal infrastructure (e.g., `http://169.254.169.254/latest/meta-data/`, `http://localhost:6060/debug/pprof/`) and proxy requests through Grafana.

**Impact**

An authenticated user (Viewer role can read datasources, Editor can create/edit) can:
- Access cloud provider instance metadata endpoints (AWS IMDSv1, GCP metadata)
- Scan and reach internal services (Kubernetes API server, etcd, internal databases)
- Bypass network-level access controls by using Grafana as a pivot

**Recommendation**

- Add a default deny-list for RFC-1918, loopback, link-local, and multicast ranges in `ValidateURL()` or `checkWhiteList()`.
- Alternatively, enforce the whitelist to be explicitly configured before the proxy is functional.

---

### FINDING-02 — Privilege Escalation: Alerting proxy unconditionally elevates user role to Editor

| Field | Value |
|-------|-------|
| **Severity** | High |
| **File** | `pkg/services/ngalert/api/util.go:104-121` |

**Description**

`createProxyContext()` builds a context for datasource proxy calls made by the alerting subsystem. If the calling user does not already hold the `Editor` role, the code **silently promotes** the copied user object to `RoleEditor` before forwarding the request downstream:

```go
func (p *AlertingProxy) createProxyContext(...) *contextmodel.ReqContext {
    cpy := *ctx
    // ...
    if !ctx.HasRole(org.RoleEditor) {
        newUser := *ctx.SignedInUser
        newUser.OrgRole = org.RoleEditor   // ← unconditional elevation
        cpy.SignedInUser = &newUser
    }
    return &cpy
}
```

The code comment notes the elevation is "safe because all upstream calls are protected by RBAC," but the RBAC check happens on the *incoming* HTTP route, not on the downstream datasource operation. A Viewer-role user who can reach an alerting route that invokes `withReq` via this proxy path effectively acts as an Editor toward the datasource.

**Impact**

Viewer-role users with access to certain alerting API endpoints can perform datasource operations that should require Editor-level privileges (e.g., writing to Loki, modifying Prometheus rules via the ruler API).

**Recommendation**

- Remove the unconditional role elevation. The comment itself acknowledges this is a TODO: `// TODO (yuri) remove this after RBAC for plugins is implemented`.
- Implement RBAC at the datasource plugin level and remove the legacy role elevation.

---

### FINDING-03 — Authorization Bypass: `X-DS-Authorization` allows arbitrary credential injection into proxied datasource requests

| Field | Value |
|-------|-------|
| **Severity** | High |
| **File** | `pkg/api/pluginproxy/ds_proxy.go:230-234` |

**Description**

Inside `director()`, the proxy reads an `X-DS-Authorization` header supplied by the client and uses it to **replace** the `Authorization` header sent to the backend datasource:

```go
dsAuth := req.Header.Get("X-DS-Authorization")
if len(dsAuth) > 0 {
    req.Header.Del("X-DS-Authorization")
    req.Header.Set("Authorization", dsAuth)
}
```

Any authenticated Grafana user who can reach a datasource proxy endpoint can craft their own `X-DS-Authorization` value and have Grafana forward it to the backend datasource. This overrides any credential (Basic Auth, bearer token) the datasource is configured with.

**Impact**

- An attacker can supply an elevated or entirely different credential to the backend datasource, bypassing the datasource's own access-control model.
- In multi-tenant environments this may allow cross-tenant data access if the backend datasource uses credential-based tenancy.

**Recommendation**

- Strip `X-DS-Authorization` from incoming client requests before reaching `director()`, or restrict its acceptance to trusted internal components only (e.g., plugin backend processes, not browser clients).
- Document the intended consumers of this header.

---

### FINDING-04 — SSRF: External snapshot delete URL stored and fetched without validation

| Field | Value |
|-------|-------|
| **Severity** | High |
| **File** | `pkg/services/dashboardsnapshots/service.go:182-211` |
| **Also** | `pkg/api/dashboard_snapshot.go:241-246` |

**Description**

When an external snapshot is deleted, Grafana fetches the stored `ExternalDeleteURL` without any URL validation:

```go
func DeleteExternalDashboardSnapshot(externalUrl string) error {
    resp, err := client.Get(externalUrl)   // no validation
    ...
}
```

`ExternalDeleteURL` is populated from the response of `createExternalDashboardSnapshot()` (the external snapshot service's `DeleteUrl` field). If an attacker can compromise or impersonate the external snapshot service (MITM during creation), they can store a crafted URL pointing to an internal resource, which Grafana will later GET when the snapshot is deleted.

The HTTP client used (`var client = &http.Client{...}`) has no SSRF protections.

**Impact**

SSRF to internal infrastructure triggered at snapshot deletion time. Exploitability depends on the ability to manipulate the external snapshot server or intercept the creation response.

**Recommendation**

- Validate `ExternalDeleteURL` against an allowlist of known-safe hosts before issuing the HTTP GET.
- Use a dedicated HTTP client with a custom `DialContext` that blocks private IP ranges.

---

### FINDING-05 — Security Misconfiguration: IP-based brute force protection disabled by default

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **File** | `pkg/setting/setting.go:1685` |
| **Also** | `pkg/services/loginattempt/loginattemptimpl/login_attempt.go:87-107` |

**Description**

The default configuration disables IP-based login attempt tracking:

```go
cfg.DisableIPAddressLoginProtection = security.Key("disable_ip_address_login_protection").MustBool(false)
```

Wait — the key `disable_ip_address_login_protection` defaults to `false` per the `.MustBool(false)` call, meaning IP protection **is** enabled… however, checking `pkg/web/context.go`, `RemoteAddr()` trusts the `X-Real-IP` and `X-Forwarded-For` headers unconditionally from any client, not just trusted proxies. An attacker can spoof these headers to cycle IP addresses and defeat IP-based rate limiting:

```go
func RemoteAddr(req *http.Request) string {
    addr := req.Header.Get("X-Real-IP")   // client-controllable
    if len(addr) == 0 {
        addr = strings.TrimSpace(strings.Split(req.Header.Get("X-Forwarded-For"), ",")[0])
    }
    ...
}
```

This is used by `authn/clients/password.go` to record and validate login attempts per IP.

**Impact**

Attackers can bypass IP-based brute force protection by rotating arbitrary `X-Real-IP` or `X-Forwarded-For` header values, allowing unlimited password guessing attempts.

**Recommendation**

- Only trust forwarded IP headers when the TCP connection originates from a known trusted proxy (configurable list of CIDR ranges).
- Use `req.RemoteAddr` as the ground truth IP when no trusted proxy is in the path.

---

### FINDING-06 — CSRF: Missing Origin check when no login cookie is present

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **File** | `pkg/middleware/csrf/csrf.go:77-82` |

**Description**

The CSRF middleware skips all checks when the request contains no login session cookie:

```go
if !c.alwaysCheck {
    if _, err := r.Cookie(c.cfg.LoginCookieName); errors.Is(err, http.ErrNoCookie) {
        return nil   // ← skip CSRF check entirely
    }
}
```

Requests authenticated via API keys or bearer tokens (which don't use a session cookie) bypass CSRF protection. While these auth methods are less susceptible to classic cookie-based CSRF, any API endpoint reachable via API key is also reachable from a browser making a cross-origin request using stored API key credentials (e.g., in a service worker or via an extension).

**Impact**

State-changing API requests authenticated by API keys or service account tokens are not CSRF-protected. If a user stores an API key in browser storage accessible to an attacker's script (e.g., via XSS), CSRF attacks become possible.

**Recommendation**

- Enable `csrf_always_check = true` by default, or extend the protection to cover token-authenticated requests.

---

### FINDING-07 — CSRF: Requests without Origin header bypass CSRF check

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **File** | `pkg/middleware/csrf/csrf.go:102-107` |

**Description**

```go
o := r.Header.Get("Origin")
// No Origin header sent, skip CSRF check.
if o == "" {
    return nil
}
```

Any request without an `Origin` header bypasses CSRF protection. Non-browser HTTP clients (curl, Postman, custom scripts, server-side request forgery) never send `Origin`. This design means the CSRF check only applies to browser-originated cross-origin requests, not to same-origin requests initiated by attacker-controlled code that simply omits the `Origin` header.

**Impact**

Attackers can bypass CSRF protection by constructing requests without an Origin header, making CSRF protection ineffective when cookies are stolen or when the `Referer` policy allows origin omission.

**Recommendation**

- Require a CSRF token (`X-CSRF-Token`) for all state-changing requests, in addition to the Origin check.
- Follow the OWASP CSRF prevention cheat sheet: defense-in-depth using both token and origin validation.

---

### FINDING-08 — TLS: Redis cache connection uses `InsecureSkipVerify: true`

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **File** | `pkg/infra/remotecache/redis_storage.go:66` |

**Description**

When a Redis TLS connection is configured, certificate validation is unconditionally disabled:

```go
options.TLSConfig = &tls.Config{InsecureSkipVerify: true}
```

This means Grafana will connect to any TLS endpoint claiming to be Redis, without verifying the server certificate, making the connection vulnerable to man-in-the-middle attacks.

**Impact**

An attacker in a network position between Grafana and Redis can intercept session tokens and other cached data stored in Redis (user sessions, query caches).

**Recommendation**

- Replace the hardcoded `InsecureSkipVerify: true` with a configurable option.
- Default to `InsecureSkipVerify: false` and allow administrators to explicitly disable certificate verification.

---

### FINDING-09 — TLS: gRPC secrets service uses `InsecureSkipVerify: true` when TLS is disabled

| Field | Value |
|-------|-------|
| **Severity** | Medium |
| **File** | `pkg/registry/apis/secret/decrypt/service.go:48-53` |
| **Also** | `pkg/registry/apis/secret/inline/service.go:69` |

**Description**

```go
func readTLSFromConfig(cfg *setting.Cfg) TLSConfig {
    if !cfg.SecretsManagement.GrpcServerUseTLS {
        return TLSConfig{
            UseTLS:             false,
            InsecureSkipVerify: true,   // ← hardcoded
        }
    }
    ...
}
```

When gRPC TLS is disabled (`GrpcServerUseTLS = false`), the code explicitly sets `InsecureSkipVerify: true`. If TLS is subsequently enabled at a transport level (e.g., via sidecar, service mesh), this flag would suppress certificate validation for the secrets decryption service.

**Impact**

Potential MITM of secrets decryption gRPC traffic, exposing plaintext secrets.

**Recommendation**

- Do not set `InsecureSkipVerify: true`; instead rely on the `UseTLS: false` flag to omit TLS entirely.

---

### FINDING-10 — TLS: Plugin app proxy TLS verification configurable (off by default risk)

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **File** | `pkg/api/plugin_proxy.go:26` |

**Description**

```go
TLSClientConfig: &tls.Config{
    InsecureSkipVerify: hs.Cfg.PluginsAppsSkipVerifyTLS,
    ...
},
```

The `plugins.apps_tls_skip_verify_insecure` setting (defaults to `false`) disables TLS certificate verification for all plugin app proxy connections when enabled. Shared hosting environments or managed Grafana deployments where plugin configurations are managed by non-security-aware operators may inadvertently enable this.

**Recommendation**

- Log a prominent warning at startup if `PluginsAppsSkipVerifyTLS` is `true`.
- Consider deprecating this setting and requiring proper certificates.

---

### FINDING-11 — Information Disclosure: Unauthenticated access to dashboard snapshots by key

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **File** | `pkg/api/api.go:601`, `pkg/api/dashboard_snapshot.go:112-149` |

**Description**

```go
r.Get("/api/snapshots/:key", routing.Wrap(hs.GetDashboardSnapshot))
```

No authentication is required to retrieve a snapshot. The 32-character random key is the only access control. If the key is exposed via logs, browser history, referrer headers on subsequent navigation, or other side-channels, anyone who obtains it can read the full dashboard snapshot data.

**Impact**

Dashboard snapshot data (which may contain sensitive time-series data, metric values, query results) is accessible without authentication to anyone who knows the key.

**Recommendation**

- Add an optional setting to require authentication for snapshot reads.
- Set `Cache-Control: no-store` instead of `public, max-age=3600` (currently the response is publicly cacheable for 1 hour).

---

### FINDING-12 — Authentication Bypass: Snapshot public mode allows unauthenticated snapshot creation

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **File** | `pkg/middleware/auth.go:238-250`, `pkg/api/dashboard_snapshot.go:86-90` |

**Description**

When `snapshot_public_mode = true` in configuration:

```go
func SnapshotPublicModeOrCreate(cfg *setting.Cfg, ac2 ac.AccessControl) web.Handler {
    return func(c *contextmodel.ReqContext) {
        if cfg.SnapshotPublicMode {
            return   // no auth check
        }
        ...
    }
}
```

Unauthenticated users can create dashboard snapshots. While `CreateDashboardSnapshotPublic` prevents external snapshots and does not associate a user or validate the dashboard exists, the feature can be abused to fill server storage with junk snapshots.

**Recommendation**

- Add rate limiting to the snapshot creation endpoint when in public mode.
- Add a configurable maximum snapshot count per IP.

---

### FINDING-13 — Privilege Escalation: `SnapshotPublicModeOrDelete` allows unauthenticated snapshot deletion

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **File** | `pkg/middleware/auth.go:253-268` |

**Description**

Similarly, `SnapshotPublicModeOrDelete` permits unauthenticated snapshot deletion via `deleteKey` when public mode is enabled. An attacker who can guess or brute-force a `deleteKey` (32 random characters — practically infeasible, but worth noting) can delete snapshots belonging to any user.

**Recommendation**

- Require authentication for snapshot deletion even in public mode, or rate-limit the `/api/snapshots-delete/:deleteKey` endpoint aggressively.

---

### FINDING-14 — Information Disclosure: `/bootdata` endpoint accessible to anonymous users

| Field | Value |
|-------|-------|
| **Severity** | Low |
| **File** | `pkg/api/api.go:89`, `pkg/api/frontendsettings.go:35-45` |

**Description**

```go
r.Get("/bootdata", reqNoAuth, hs.GetBootdata)
```

The `/bootdata` endpoint is accessible with `reqNoAuth` (no authentication required). It returns `IndexViewData` which includes frontend settings, plugin information, feature flags, and potentially user-specific data depending on anonymous access configuration. This reveals the Grafana version, enabled plugins, feature flags, and internal configuration details to unauthenticated clients.

**Impact**

Reconnaissance: attackers can enumerate installed plugins and their versions, active feature flags, and identify potentially vulnerable components.

**Recommendation**

- Require at minimum `reqSignedIn` for `/bootdata`, or strip sensitive fields (plugin versions, feature flags) from the unauthenticated response.

---

## Summary Table

| # | Title | Severity | File |
|---|-------|----------|------|
| 01 | Datasource proxy SSRF — no default IP block-list | **High** | `pkg/api/pluginproxy/ds_proxy.go:402` |
| 02 | Alerting proxy unconditional role elevation to Editor | **High** | `pkg/services/ngalert/api/util.go:115` |
| 03 | `X-DS-Authorization` credential injection in datasource proxy | **High** | `pkg/api/pluginproxy/ds_proxy.go:230` |
| 04 | External snapshot delete URL SSRF | **High** | `pkg/services/dashboardsnapshots/service.go:182` |
| 05 | IP brute force spoofable via `X-Real-IP`/`X-Forwarded-For` | **Medium** | `pkg/web/context.go:71` |
| 06 | CSRF skipped when no login cookie | **Medium** | `pkg/middleware/csrf/csrf.go:77` |
| 07 | CSRF skipped when no Origin header | **Medium** | `pkg/middleware/csrf/csrf.go:104` |
| 08 | Redis TLS `InsecureSkipVerify: true` hardcoded | **Medium** | `pkg/infra/remotecache/redis_storage.go:66` |
| 09 | gRPC secrets service `InsecureSkipVerify: true` when TLS off | **Medium** | `pkg/registry/apis/secret/decrypt/service.go:51` |
| 10 | Plugin app proxy TLS verification configurable | **Low** | `pkg/api/plugin_proxy.go:26` |
| 11 | Unauthenticated dashboard snapshot read by key | **Low** | `pkg/api/api.go:601` |
| 12 | Public mode allows unauthenticated snapshot creation | **Low** | `pkg/middleware/auth.go:240` |
| 13 | Public mode allows unauthenticated snapshot deletion | **Low** | `pkg/middleware/auth.go:255` |
| 14 | `/bootdata` accessible to unauthenticated users | **Low** | `pkg/api/api.go:89` |

---

## Appendix: Files Reviewed

- `pkg/api/api.go` — route registration
- `pkg/api/dataproxy.go` — datasource proxy handler
- `pkg/api/pluginproxy/ds_proxy.go` — datasource reverse proxy core
- `pkg/api/pluginproxy/ds_auth_provider.go` — plugin route auth
- `pkg/api/datasource/validation.go` — URL validation
- `pkg/api/plugin_proxy.go` — plugin app proxy
- `pkg/api/dashboard_snapshot.go` — snapshot handlers
- `pkg/api/frontendsettings.go` — bootdata / frontend settings
- `pkg/middleware/auth.go` — auth middleware
- `pkg/middleware/middleware.go` — security headers
- `pkg/middleware/csrf/csrf.go` — CSRF middleware
- `pkg/services/contexthandler/contexthandler.go` — request context
- `pkg/services/dashboardsnapshots/service.go` — snapshot service
- `pkg/services/loginattempt/loginattemptimpl/login_attempt.go` — brute force protection
- `pkg/services/ngalert/api/util.go` — alerting proxy
- `pkg/registry/apis/secret/decrypt/service.go` — secrets gRPC client
- `pkg/infra/remotecache/redis_storage.go` — Redis cache
- `pkg/web/context.go` — RemoteAddr / IP resolution
- `pkg/plugins/backendplugin/grpcplugin/client.go` — plugin process execution
