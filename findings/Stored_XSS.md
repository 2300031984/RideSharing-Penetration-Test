# Finding: Stored Cross-Site Scripting (XSS)

| Field | Value |
|---|---|
| **Severity** | High |
| **CVSS v3.1 Score** | 8.0 (AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N) |
| **OWASP Category** | A03:2021 – Injection |
| **Affected Endpoints** | `PUT /api/profile/{id}` (and any role-based variant, e.g. `?role=Driver`, `?role=User`) |
| **Affected Parameter** | `name` |
| **Status** | Confirmed (stored, not yet confirmed executable in current React frontend) |

## Description
The `name` field on the rider and driver profile update endpoint (`PUT /api/profile/{id}`) does not perform any server-side sanitization or output encoding before persisting the value. Payloads such as:

```
<script>alert(1)</script>
<img src=x onerror=alert(1)>
```

were accepted by the API with a `200 OK` response and stored verbatim in the backing database. The raw, unescaped payload was subsequently returned in:

- The profile `GET`/`PUT` JSON responses (`"name":"<img src=x onerror=alert(1)>"`)
- The driver dashboard "Welcome, {name}!" heading
- The "Driver Found" / ride-assignment card shown to **other riders** once that driver accepted a ride
- The `driverName` field inside ride objects returned by `/api/rides/...` endpoints, meaning the payload propagates to **other users' sessions**, not just the attacker's own.

## Impact
- Although the current React frontend appears to escape the payload on render (no alert box fired in testing), the value is stored **unsanitized** server-side.
- Any other consumer of this data — an admin panel, a different client (mobile app), a notification/email template, server-side rendering, or a future frontend change that uses `dangerouslySetInnerHTML` or unescaped templating — would execute the payload.
- Because the payload surfaces in other users' ride/driver-assignment views (cross-user propagation), this qualifies as **stored XSS with a wide blast radius**, not just self-XSS.
- Potential impact if rendered unsafely: session/token theft, account takeover, defacement, phishing pivot inside a trusted ride-sharing context.

## Proof of Concept
1. Authenticate as a driver (`driver1` / `driver123@gmail.com`).
2. Send the following request via Burp Repeater:

```http
PUT /api/profile/3?role=Driver HTTP/1.1
Host: localhost:8081
Authorization: Bearer <JWT>
Content-Type: application/json

{
  "name": "<img src=x onerror=alert(1)>",
  "email": "driver123@gmail.com",
  ...
}
```

3. Response: `200 OK`, payload echoed back unmodified.
4. Reload driver dashboard at `127.0.0.1:5173/driver` → heading renders `Welcome, <img src=x onerror=alert(1)>!`
5. Accept a ride as this driver → rider's "Driver Found" card at `/user/scheduled-rides` displays the same unsanitized name.

## Evidence
See `/screenshots/xss/`

## Mitigation
- Apply server-side input validation / allow-listing on the `name` field (reject HTML special characters or strip via a library such as OWASP Java HTML Sanitizer).
- Enforce output encoding at every render surface, not just the primary frontend.
- Apply a strict `Content-Security-Policy` header to reduce impact of any XSS that does get through.
- Add automated regression tests for stored XSS payloads on every user-controllable field.

## References
- OWASP Top 10 2021 – A03: Injection
- OWASP XSS Prevention Cheat Sheet
