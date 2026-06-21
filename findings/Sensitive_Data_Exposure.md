# Finding: Sensitive Data Exposure

| Field | Value |
|---|---|
| **Severity** | High |
| **CVSS v3.1 Score** | 7.5 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N) |
| **OWASP Category** | A02:2021 – Cryptographic Failures |
| **Affected Endpoints** | `GET /api/profile/{id}`, `PUT /api/profile/{id}`, `PUT /api/drivers/{id}/status`, browser `localStorage`/`sessionStorage` |
| **Status** | Confirmed |

## Description
Several API responses include sensitive fields that should never be sent to a client:

- **Bcrypt password hashes** are returned in full inside profile and driver-status API responses (e.g. `"password":"$2a$10$..."`).
- The client-side application stores ride state, the active **JWT-bearing user object**, pending ride requests (with pickup/dropoff and fare data), and `lastAcceptedRideId` in plaintext browser `localStorage`/`sessionStorage`, which is readable by any script executing in that origin (including any XSS payload, see `Stored_XSS.md`).
- A long-lived JWT is also passed as a WebSocket query-string parameter (`?token=...`) and is visible in proxy/browser history, increasing exposure surface (URLs are commonly logged by browsers, proxies, and server access logs).

## Impact
- Combined with the IDOR finding, an attacker can mass-harvest password hashes for every user/driver account and attempt **offline brute-force/cracking** or **credential stuffing** against other services where the same password may be reused.
- Sensitive ride and user data sitting in `localStorage` is directly exploitable by the Stored XSS finding — an attacker's injected script could exfiltrate the JWT and full user object to a remote server, leading to full account takeover.
- JWTs in URLs/query strings risk being captured in server access logs, browser history, and Referer headers sent to third parties (e.g. Stripe domains observed in traffic).

## Proof of Concept
1. `GET /api/profile/3?role=Driver` (or any profile/status endpoint) → response body includes:
   ```json
   "password": "$2a$10$RvAvdmfxfcnOC1lphXtLD.tf0zuy.HGey5MeQbeV/ExIAhJ1aCQCq"
   ```
2. Browser DevTools → Application → Local Storage / Session Storage on `http://127.0.0.1:5173` shows:
   - `user`: `{"id":3,"username":"driver1","email":"driver123@gmail.com", ...}`
   - `pendingRideRequests`, `lastAcceptedRideId`, `recentRides` — all in plaintext.
3. WebSocket connection URL captured in Burp: `ws://127.0.0.1:5173/?token=4ceeTbnIoACH`.

## Evidence
See `/screenshots/sensitive-data/`

## Mitigation
- Never serialize the `password` field in any API response — use a DTO/response model that explicitly excludes it.
- Avoid storing sensitive tokens or PII in `localStorage`/`sessionStorage`; prefer short-lived, `HttpOnly`, `Secure`, `SameSite` cookies for session tokens.
- Pass authentication tokens via headers, not query strings, for WebSocket upgrades (e.g., a short-lived handshake token exchanged immediately after connect).
- Implement field-level response filtering / DTO mapping (e.g., Jackson `@JsonIgnore` on `password`) at the framework level so this can't reoccur on new endpoints.

## References
- OWASP Top 10 2021 – A02: Cryptographic Failures
- OWASP API Security Top 10 – API3:2023 Broken Object Property Level Authorization (Excessive Data Exposure)
