# Finding: Mass Assignment / Excessive Data Binding

| Field | Value |
|---|---|
| **Severity** | High |
| **CVSS v3.1 Score** | 8.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N) |
| **OWASP Category** | A04:2021 – Insecure Design / A08:2021 – Software and Data Integrity Failures |
| **Affected Endpoint** | `PUT /api/profile/{id}` |
| **Status** | Confirmed (arbitrary field persistence); privilege-escalation impact not fully confirmed |

## Description
The profile update endpoint binds the entire incoming JSON body directly to the backing entity/model without an allow-list (DTO) of permitted fields. Sending arbitrary, undefined properties in the request body resulted in those properties being accepted, persisted, and echoed back by the server.

Test payload sent to `PUT /api/profile/4`:
```json
{
  "username": "user1",
  "email": "user123@gmail.com",
  "phoneNumber": "1234567890",
  "age": 20,
  "location": "vijayawada",
  "hacker": true,
  "isAdmin": true,
  "debug": true,
  "credit": 1000000,
  "evilField": "test",
  "test123": "hello"
}
```
Server response (`200 OK`) echoed all fields back, including `"hacker":true`, `"isAdmin":true`, `"debug":true`, `"credit":1000000`, confirming they were bound and persisted against the entity.

## Impact
- Confirms the absence of a request-binding allow-list, which is a strong indicator that **other sensitive fields** (e.g. `role`, `walletBalance`, `verified`, `active`) could also be overwritten by a client if their exact field name is guessed/known.
- If the `role` field (confirmed present on the User/Driver model from other responses, e.g. `"role":"Driver"`) is bound the same way, sending `"role":"Admin"` in this same request body could result in **privilege escalation to an administrative role** — this requires direct confirmation as a follow-up test.
- Similarly, `walletBalance` or `verified` could potentially be tampered with directly via this endpoint instead of through legitimate flows (wallet recharge, KYC), enabling **financial fraud** or **fake account verification**.

## Proof of Concept
1. Authenticate as `user1` (rider, id=4).
2. In Burp Repeater, send:
```http
PUT /api/profile/4 HTTP/1.1
Host: localhost:8081
Authorization: Bearer <JWT>
Content-Type: application/json

{
  "username": "user1",
  "hacker": true,
  "isAdmin": true,
  "credit": 1000000
}
```
3. Response: `200 OK`, body reflects `"hacker":true,"isAdmin":true,...` as stored fields.

**Follow-up test (recommended, not yet executed):** repeat the same request with `"role":"Admin"` in the body and re-authenticate to check whether the new JWT/role reflects elevated privileges, and whether admin-only endpoints (e.g. the `/src/pages/admin/AdminDashboard.jsx` route observed during recon) become accessible.

## Evidence
See `/screenshots/idor/` and `/screenshots/burp/` (mass assignment requests captured in Repeater)

## Mitigation
- Use explicit, minimal Data Transfer Objects (DTOs) for every write endpoint; never bind directly to the persistence entity.
- Apply field-level allow-listing on both the deserialization layer (e.g., Jackson `@JsonIgnoreProperties` / dedicated update DTOs) and at the service layer before persistence.
- Treat privileged fields (`role`, `isAdmin`, `walletBalance`, `verified`) as **server-managed only** — they should never be settable via a generic profile-update endpoint, only via dedicated, separately-authorized endpoints/admin flows.

## References
- OWASP Top 10 2021 – A04: Insecure Design
- OWASP API Security Top 10 – API6:2023 Unrestricted Access to Sensitive Business Flows / API3:2023 Broken Object Property Level Authorization
