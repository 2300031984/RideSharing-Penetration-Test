# RideConnect — Full Test Case Log
### Format: Objective · Steps Performed · Evidence · Observed Result · Analysis · Severity · Remediation · Status

---

## TC-01: Authorization Enforcement on Ride Status Endpoint (Missing Bearer Token)

**Objective:** Verify that `GET /api/rides/status/REQUESTED` correctly rejects requests when the `Authorization` header is removed, confirming the endpoint is not accidentally left open to unauthenticated access.

**Steps Performed:**
1. Captured a legitimate authenticated request to `GET /api/rides/status/REQUESTED?vehicleType=car` in Burp Proxy and sent it to Repeater.
2. Sent the request as-is (with valid Bearer JWT) — baseline.
3. Removed the entire `Authorization` header and re-sent the request.
4. Re-added the `Authorization` header with a valid token and sent a third time to confirm normal behavior resumed.

**Evidence:** Screenshots 18, 19, 20 (Burp Repeater, batch 2) — `Screenshot_2026-06-19_184530.png`, related Repeater tabs.

**Observed Result:**
- With valid token → `200 OK`, returns `[]`.
- Without `Authorization` header → `403 Forbidden`, `{"error":"Forbidden","message":"Forbidden"}`.
- With token re-added → `200 OK` again.

**Analysis:** The endpoint correctly enforces authentication and does not fail open when credentials are missing. This is a **secure control**, not a vulnerability.

**Severity:** Informational

**Remediation:** None required. Recommend adding this as a regression/contract test to prevent future regressions.

**Status:** ✅ PASS (secure behavior confirmed)

---

## TC-02: Broken Object Level Authorization — Cross-Account Profile Access

**Objective:** Verify whether an authenticated driver can view another driver's full profile by changing the numeric ID in the URL path.

**Steps Performed:**
1. Logged in as driver `id=3` (`driver123@gmail.com`) and captured the session JWT.
2. In Burp Repeater, sent `GET /api/profile/1?role=Driver` using driver 3's token.

**Evidence:** Screenshot — Repeater tab 2 (batch 3), driver profile JSON response showing `id:1`, `name`, `email`, `password` hash, `licenseNumber`, `vehicleNumber`.

**Observed Result:** `200 OK` — full profile of driver `id=1` returned, including the bcrypt password hash, despite the request being authenticated as driver `id=3`.

**Analysis:** The server authorizes the request based solely on a valid JWT being present, not on whether the JWT's subject matches the requested resource ID. This is a textbook **Broken Object Level Authorization (BOLA/IDOR)** vulnerability, compounded by the API returning password hashes in the response body.

**Severity:** High

**Remediation:** Derive the resource owner from the JWT claims server-side; reject the request with `403` if the JWT subject does not match the requested `{id}` (unless the caller has an explicit admin role). Remove the `password` field from all serialized responses.

**Status:** ❌ FAIL (vulnerability confirmed)

---

## TC-03: Broken Object Level Authorization — Cross-Account Status Modification

**Objective:** Verify whether an authenticated driver can modify another driver's live availability status.

**Steps Performed:**
1. Using driver 3's JWT, sent `PUT /api/drivers/2/status?status=AVAILABLE` via Repeater.

**Evidence:** Repeater tab — `PUT /api/drivers/2/status` request/response.

**Observed Result:** `200 OK`, `{"success":true,"message":"Status updated","data":{"id":2,"name":"Demo Driver","email":"driver@example.com", password hash, "role":"Driver", ...}}`.

**Analysis:** Confirms the BOLA issue from TC-02 extends to **write operations**, not just read access. An attacker can directly alter another driver's operational state, which has real-world safety/business implications (forcing a driver online/offline against their will).

**Severity:** High

**Remediation:** Same as TC-02 — bind authorization decisions to JWT identity, not path parameters.

**Status:** ❌ FAIL (vulnerability confirmed)

---

## TC-04: Input Validation Boundary — Invalid Status Value

**Objective:** Verify server-side validation of the `status` enum parameter on the driver status endpoint.

**Steps Performed:** Sent `PUT /api/drivers/2/status?status=ONLINE` (an invalid/unsupported value not in the application's defined enum).

**Evidence:** Repeater tab — request/response showing `400 Bad Request`.

**Observed Result:** `400 Bad Request`, `{"success":false,"message":"Invalid status: ONLINE","data":null}`.

**Analysis:** The endpoint validates the `status` parameter against an expected enum and rejects invalid values cleanly without throwing an unhandled exception or stack trace. This is correct, secure behavior.

**Severity:** Informational

**Remediation:** None required.

**Status:** ✅ PASS (secure behavior confirmed)

---

## TC-05: SQL Injection Attempt — Driver Login Email Field

**Objective:** Test whether the driver login endpoint is vulnerable to SQL injection via the `email` field.

**Steps Performed:** Sent `POST /api/drivers/login` with body `{"email":"' OR '1'='1","password":"hello","role":"Driver"}`.

**Evidence:** Repeater tab — request/response showing `400` validation error.

**Observed Result:** `400 Bad Request`, `{"success":false,"message":"Validation failed: email=Email should be valid","data":null}`.

**Analysis:** Input is validated as a well-formed email address before reaching any data-access layer, preventing classic string-based SQL injection via this field. No evidence of query construction via string concatenation was observed.

**Severity:** Informational

**Remediation:** None required for this vector. Recommend confirming parameterized queries / ORM usage are consistent across all data-access code, not just this endpoint.

**Status:** ✅ PASS (not exploitable)

---

## TC-06: Stored XSS — Driver Name Field (`<script>` payload)

**Objective:** Determine whether the profile `name` field sanitizes HTML/JS input before storage and rendering.

**Steps Performed:**
1. Registered/edited a driver profile with `name` set to `<script>alert(1)</script>` via the UI (which proxies through `PUT /api/profile/3?role=Driver`).
2. Reloaded the driver dashboard at `/driver` and inspected the rendered "Welcome" heading and profile name field.

**Evidence:** Screenshot — driver dashboard showing `Welcome, <script>alert(1)</script>!` heading and raw JSON response in Inspector panel.

**Observed Result:** Payload accepted with `200 OK`, stored verbatim, and returned unmodified in subsequent API responses. No alert box fired in the rendered page (React auto-escaping on this particular render path).

**Analysis:** The payload is stored without server-side sanitization. While the current frontend's default JSX text rendering escapes it, this is a **stored XSS at the data layer** — any other rendering context (different client, admin panel, email template, future `dangerouslySetInnerHTML` usage) would execute it. Confirmed cross-user impact in TC-07 below.

**Severity:** High

**Remediation:** Sanitize/strip HTML on the server before persisting the `name` field. Apply a Content-Security-Policy as defense-in-depth.

**Status:** ❌ FAIL (vulnerability confirmed)

---

## TC-07: Stored XSS — Cross-User Propagation via Ride Assignment

**Objective:** Determine whether the malicious `name` value set in TC-06 propagates into other users' views once the driver participates in a ride.

**Steps Performed:** With the driver's name still set to the `<img src=x onerror=alert(1)>` payload, accepted a ride request as that driver, then viewed the ride from the rider's account at `/user/scheduled-rides`.

**Evidence:** Screenshot — rider's "Driver Found" card displaying the raw payload as the driver's name; ride-acceptance JSON response showing `"driverName":"<img src=x onerror=alert(1)>"`.

**Observed Result:** The unsanitized payload is visible verbatim in another user's (the rider's) session and in the JSON payload returned by `/api/rides/{id}/accept`.

**Analysis:** Confirms the stored XSS is not confined to the attacker's own session — it propagates to any user who interacts with the affected driver, substantially increasing the real-world blast radius of this finding.

**Severity:** High

**Remediation:** Same as TC-06.

**Status:** ❌ FAIL (vulnerability confirmed)

---

## TC-08: Mass Assignment — Arbitrary Field Injection on Profile Update

**Objective:** Determine whether the profile update endpoint binds and persists arbitrary, undeclared fields from the request body.

**Steps Performed:** Sent `PUT /api/profile/4` with body containing legitimate fields plus injected fields: `"hacker":true, "isAdmin":true, "debug":true, "credit":1000000, "evilField":"test", "test123":"hello"`.

**Evidence:** Repeater tab — request/response pair showing all injected fields echoed back in the `200 OK` response body.

**Observed Result:** `200 OK` — response body includes `"hacker":true`, `"isAdmin":true`, `"debug":true`, `"credit":1000000`, confirming persistence.

**Analysis:** The backend binds the full incoming JSON body to the entity without an allow-list/DTO, a **mass assignment** vulnerability. This raises the possibility that sensitive, normally server-managed fields (`role`, `walletBalance`, `verified`) could be tampered with via the same vector if their exact field names are known.

**Severity:** High

**Remediation:** Use explicit DTOs with allow-listed fields for every write endpoint; never bind directly to the persistence entity.

**Status:** ❌ FAIL (vulnerability confirmed)

---

## TC-09: Privilege Escalation Attempt — Role Parameter via Query String

**Objective:** Determine whether sending conflicting/elevated `role` values as query parameters on the profile update endpoint can escalate a standard user's privileges.

**Steps Performed:** Sent `PUT /api/profile/4?role=driver&role=admin` with a standard user-update body.

**Evidence:** Repeater tab — response body showing `"role":"User"` still in place.

**Observed Result:** `401`/role unchanged — the account's `role` field remained `"User"`. The query-string role manipulation did not escalate privileges.

**Analysis:** This specific vector did not succeed, suggesting `role` is not read from the query string on this endpoint. However, given the mass-assignment behavior confirmed in TC-08 (request **body** fields are bound without an allow-list), the same field sent in the **JSON body** (`"role":"Admin"`) was not yet tested at time of writing and is flagged as a required follow-up (see TC-10).

**Severity:** Medium (pending follow-up confirmation)

**Remediation:** Ensure `role` can never be set by any client-supplied input on user-facing endpoints; it should only be modifiable through a dedicated, separately-authorized admin endpoint.

**Status:** ❌ FAIL (query-string vector) / ⚠️ Follow-up required (body vector)

---

## TC-10: Business Logic — Client-Controlled Fare on Ride Booking

**Objective:** Determine whether the ride booking endpoint trusts a client-supplied `fare` value instead of calculating it server-side.

**Steps Performed:** Submitted a scheduled ride booking with an artificially inflated fare value: `"fare": 9999` in the `POST` body for `Auto Rickshaw`, `khscdcsdvj → kvbdhshbdv`.

**Evidence:** Repeater tab / Burp Proxy — request body showing `"fare":9999`; response showing the created ride object with `"fare":9999.0`, `"status":"REQUESTED"`.

**Observed Result:** The server accepted and persisted the client-supplied fare value without recalculating or validating it against distance/vehicle-type pricing rules.

**Analysis:** This is a **business logic / insecure design** flaw allowing direct manipulation of monetary values — a rider could set an artificially low (or zero/negative) fare just as easily as the inflated value demonstrated here.

**Severity:** High

**Remediation:** Calculate fare exclusively server-side from trusted inputs (distance, vehicle type, surge pricing); never accept it from the client at booking time.

**Status:** ❌ FAIL (vulnerability confirmed)

---

## TC-11: Login Brute-Force Resistance (Burp Intruder)

**Objective:** Determine whether the driver login endpoint implements rate-limiting or account lockout against repeated failed authentication attempts.

**Steps Performed:** Used Burp Intruder against `POST /api/drivers/login` with a wordlist of email/password payloads, observing response status codes and lengths across all attempts.

**Evidence:** Screenshot — Intruder attack results table showing repeated `401` responses across the payload set with no increasing delay or lockout response observed.

**Observed Result:** All invalid attempts consistently returned `401 Unauthorized` with no HTTP 429 (rate limit), CAPTCHA challenge, or account lockout triggered across the tested payload set.

**Analysis:** The absence of any throttling or lockout mechanism means the endpoint is susceptible to **automated credential brute-forcing**, particularly against accounts with weak/guessable passwords.

**Severity:** Medium

**Remediation:** Implement progressive rate-limiting (e.g., exponential backoff) and/or temporary account lockout after a defined number of failed attempts, plus CAPTCHA on repeated failures.

**Status:** ❌ FAIL (no rate-limiting observed)

---

## TC-12: Information Disclosure — Verbose Backend Errors

**Objective:** Determine what information is disclosed when requesting nonexistent or malformed API paths.

**Steps Performed:** Sent `GET /api/aaaaaaaaaa` and `GET /api/ride/350304540` (incorrect singular path) to the backend directly.

**Evidence:** Repeater tabs — both showing `500` responses with descriptive error messages.

**Observed Result:** `500 Internal Server Error`, `{"success":false,"message":"An unexpected error occurred: No static resource api/aaaaaaaaaa.","data":null}`.

**Analysis:** The error message reveals Spring Boot's internal static-resource-resolution fallback behavior, fingerprinting the backend framework. Low risk on its own, but aids attacker reconnaissance.

**Severity:** Low

**Remediation:** Configure a generic global exception handler that returns a sanitized, consistent error body without internal implementation details; log full details server-side only.

**Status:** ❌ FAIL (information disclosure confirmed)

---

## TC-13: HTTP Method Enumeration via TRACE

**Objective:** Determine which HTTP methods are globally permitted by the backend and whether TRACE is exploitable (XST).

**Steps Performed:** Sent `TRACE / HTTP/1.1` directly to the backend.

**Evidence:** Repeater tab — response showing `400` with `Allow` header.

**Observed Result:** `400 Bad Request`; `Allow: HEAD, DELETE, POST, GET, OPTIONS, PUT` disclosed in the response header. No reflection of the request body occurred (no Cross-Site Tracing).

**Analysis:** TRACE is not exploitable here since the server rejects it outright, but the `Allow` header confirms `DELETE` and `PUT` are enabled at the server level globally — each individual endpoint's authorization for these methods should be independently verified.

**Severity:** Informational

**Remediation:** Explicitly disable TRACE at the web server/reverse proxy layer as defense-in-depth; confirm per-endpoint authorization for PUT/DELETE.

**Status:** ✅ PASS (not exploitable) — Informational note recorded

---

## TC-14: Host Header Validation

**Objective:** Determine whether the backend validates the `Host` header against an expected value.

**Steps Performed:** Sent `GET /api/rides/rider/3` with `Host: evil.local` substituted for the legitimate host, using a valid Bearer token.

**Evidence:** Repeater tab — response showing `200 OK` with valid ride data despite the spoofed Host header.

**Observed Result:** `200 OK` — request processed normally; ride data returned unaffected by the Host header value.

**Analysis:** The backend does not bind requests to an expected Host header, which is a hygiene gap relevant to potential host-header-based attacks (cache poisoning, password-reset-link poisoning if such a flow exists) especially if deployed behind certain proxy/CDN configurations.

**Severity:** Low

**Remediation:** Validate the `Host` header against an explicit allow-list at the application or reverse-proxy layer.

**Status:** ❌ FAIL (no host validation)

---

## TC-15: Path Traversal Attempt

**Objective:** Determine whether path traversal sequences in a URL path parameter can be used to read arbitrary server files.

**Steps Performed:** Sent `GET /api/rides/rider/3GET/../../../../etc/passwd` (malformed traversal attempt).

**Evidence:** Repeater tab — response showing `500` with a Java `IllegalArgumentException` referencing an invalid character in the request line.

**Observed Result:** The malformed request was rejected by the underlying Apache Coyote HTTP parser before reaching application logic; no file contents were disclosed.

**Analysis:** Not exploitable via this vector — the request was malformed at the protocol level and rejected. Recommend re-testing with a syntactically valid traversal payload against any endpoint that accepts file paths/names as parameters (e.g., avatar upload) before fully closing this out.

**Severity:** Informational (not exploitable via tested vector)

**Remediation:** None required for this specific payload; continue testing any file-handling endpoints with valid traversal sequences (`../../../etc/passwd` without protocol-breaking characters).

**Status:** ✅ PASS (not exploitable via tested vector)

---

*[Additional test cases to be appended as provided — TC-16 through TC-48]*
