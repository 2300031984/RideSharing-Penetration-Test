# Finding: Security Misconfiguration & Information Disclosure

| Field | Value |
|---|---|
| **Severity** | Low |
| **CVSS v3.1 Score** | 3.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N) |
| **OWASP Category** | A05:2021 – Security Misconfiguration |
| **Affected Endpoints** | Various (`/api/aaaaaaaaaa`, `/api/ride/{id}` malformed paths, `TRACE /`, CORS preflight on `/api/profile/{id}`) |
| **Status** | Confirmed |

## Description
Several minor misconfigurations and information leaks were identified during recon and fuzzing:

1. **Verbose stack/error disclosure**: requests to nonexistent or malformed paths (e.g. `GET /api/ride/350304540`, `GET /api/aaaaaaaaaa`) return HTTP 500 with the message `"An unexpected error occurred: No static resource api/aaaaaaaaaa."` — this reveals the backend is Spring Boot and exposes its default static-resource-fallback behavior, useful for attacker fingerprinting.
2. **TRACE method allowed at the web server level**: `TRACE / HTTP/1.1` returns `400`, but the `Allow` response header discloses all globally permitted HTTP methods: `HEAD, DELETE, POST, GET, OPTIONS, PUT`. While TRACE itself isn't reflecting the request (no XST), the breadth of allowed methods should be confirmed as intentional per-endpoint.
3. **Host header not validated**: requests using an arbitrary `Host: evil.local` header were still processed and answered normally by the backend (`GET /api/rides/rider/3` returned valid data), indicating the application does not bind requests to an expected Host — a hygiene gap relevant to potential cache-poisoning or virtual-host confusion in front of certain proxy/CDN configurations.
4. **CORS configuration**: `OPTIONS /api/profile/{id}` reflects the requesting origin in `Access-Control-Allow-Origin` and sets `Access-Control-Allow-Credentials: true`. This needs to be explicitly tested with a disallowed/arbitrary `Origin` header to confirm whether the origin is reflected unconditionally (which would be a more serious CORS misconfiguration) or validated against an allow-list.
5. **Admin route artifact discoverable**: `GET /src/pages/admin/AdminDashboard.jsx` returned `304 Not Modified` (i.e., the resource exists and is cached), confirming an admin dashboard component is bundled and reachable client-side, warranting further enumeration of any corresponding `/admin` UI route or backend API surface.

## Impact
- Individually low severity, but collectively these issues aid attacker reconnaissance (technology fingerprinting, discovering hidden functionality) and reduce the cost of executing the higher-severity findings in this report.
- The CORS configuration, if confirmed to reflect arbitrary origins with credentials enabled, would escalate to **High/Critical** since it could allow a malicious website to make authenticated cross-origin requests on behalf of a logged-in victim.

## Proof of Concept
```http
GET /api/aaaaaaaaaa HTTP/1.1
Host: localhost:8081
```
→ `500`, `"An unexpected error occurred: No static resource api/aaaaaaaaaa."`

```http
TRACE / HTTP/1.1
Host: localhost:8081
```
→ `400`, `Allow: HEAD, DELETE, POST, GET, OPTIONS, PUT`

```http
GET /api/rides/rider/3 HTTP/1.1
Host: evil.local
Authorization: Bearer <JWT>
```
→ `200`, valid data returned despite mismatched Host header.

## Evidence
See `/screenshots/misconfig/` and `/screenshots/headers/`

## Mitigation
- Disable detailed error messages in production; return generic error responses and log details server-side only.
- Explicitly disable unused HTTP methods (e.g., TRACE) at the web server/reverse-proxy layer.
- Validate the `Host` header against an allow-list, especially if the application sits behind a CDN or load balancer.
- Restrict CORS `Access-Control-Allow-Origin` to an explicit allow-list of trusted origins; never reflect arbitrary origins when `Allow-Credentials: true` is set.
- Remove admin-related source artifacts from the publicly served bundle, or ensure the route itself enforces strict server-side authorization regardless of bundle exposure.

## References
- OWASP Top 10 2021 – A05: Security Misconfiguration
- OWASP Testing Guide – CORS Configuration Testing
