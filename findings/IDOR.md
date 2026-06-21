# Finding: Broken Object Level Authorization (IDOR/BOLA)

| Field | Value |
|---|---|
| **Severity** | High |
| **CVSS v3.1 Score** | 8.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N) |
| **OWASP Category** | A01:2021 – Broken Access Control |
| **Affected Endpoints** | `GET /api/profile/{id}`, `PUT /api/drivers/{id}/status`, `GET /api/rides/driver/{id}/scheduled`, `GET /api/rides/rider/{id}` |
| **Status** | Confirmed |

## Description
Multiple API endpoints use a numeric, sequential `{id}` path parameter to identify the resource owner, but the server does **not** verify that the `id` in the path matches the identity embedded in the caller's JWT. Any authenticated user (rider or driver) can substitute another user's ID and access or modify that user's data.

Confirmed cross-account access while authenticated as driver `id=3`:

- `GET /api/profile/1?role=Driver` → returned driver `id=1`'s full profile, **including password hash**, phone, license, vehicle details.
- `GET /api/rides/driver/2/scheduled` → returned driver `id=2`'s scheduled ride data and associated rider name.
- `PUT /api/drivers/2/status?status=AVAILABLE` → **successfully changed driver `id=2`'s online/availability status**, with a `200 OK` response that also leaked driver 2's password hash.
- `GET /api/rides/rider/3` → returned valid ride data even when the request was sent with an arbitrary `Host: evil.local` header, confirming the authorization check is not host- or session-bound either.

## Impact
- **Confidentiality**: full account details (including bcrypt password hashes) of any user can be enumerated by iterating the numeric ID.
- **Integrity**: an attacker can modify another driver's live operational status (e.g., force them offline, or force them "available" to redirect ride assignments).
- **Availability/Business impact**: could be abused to disrupt driver matching, deny service to specific drivers, or harvest the full user base for credential-stuffing attacks against the leaked password hashes.

## Proof of Concept
1. Log in as driver `id=3` and capture the JWT.
2. In Burp Repeater, replay the following with driver 3's token:

```http
GET /api/profile/1?role=Driver HTTP/1.1
Host: localhost:8081
Authorization: Bearer <driver-3-JWT>
```
→ `200 OK`, returns driver 1's full profile and password hash.

```http
PUT /api/drivers/2/status?status=AVAILABLE HTTP/1.1
Host: localhost:8081
Authorization: Bearer <driver-3-JWT>
```
→ `200 OK`, `"success":true,"message":"Status updated"`, modifying driver 2's record.

3. Repeat by simply incrementing the ID across a range to enumerate all users (Intruder, numeric payload list).

## Evidence
See `/screenshots/idor/`

## Mitigation
- Derive the resource owner from the authenticated JWT/session — never trust a client-supplied `{id}` for authorization decisions.
- If an `{id}` path parameter is required (e.g., for admin use), enforce a server-side check: `if (token.userId != requested.id && token.role != ADMIN) return 403`.
- Use non-sequential, non-guessable identifiers (UUIDs) for all resource IDs to reduce enumerability as defense-in-depth (not a substitute for proper authz).
- Never return password hashes in any API response, regardless of who is asking.

## References
- OWASP Top 10 2021 – A01: Broken Access Control
- OWASP API Security Top 10 – API1:2023 Broken Object Level Authorization
