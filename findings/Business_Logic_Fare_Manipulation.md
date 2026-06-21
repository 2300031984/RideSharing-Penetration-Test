# Finding: Client-Controlled Pricing / Business Logic Flaw (Fare Manipulation)

| Field | Value |
|---|---|
| **Severity** | High |
| **CVSS v3.1 Score** | 7.5 (AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N) |
| **OWASP Category** | A04:2021 – Insecure Design |
| **Affected Endpoints** | `POST /api/rides`, `POST /api/rides/book-scheduled` |
| **Affected Parameter** | `fare` |
| **Status** | Confirmed |

## Description
The ride request and scheduled-ride booking endpoints accept a `fare` value directly from the client request body instead of calculating it server-side from trip distance, vehicle type, and any applicable pricing rules. A tampered request containing an arbitrary fare value (e.g. `9999`) was accepted without validation and a live ride was created using that exact value.

## Impact
- A malicious rider could set `fare` to `0` or a negative value to take a ride for free or even attempt to manipulate driver payouts.
- A malicious actor could inflate fares (as demonstrated with `9999`) to overcharge a victim, or to manipulate driver earnings dashboards/reports if fare also feeds `totalEarnings` calculations.
- This is a direct **financial/business logic vulnerability** with real monetary impact in a production deployment.

## Proof of Concept
1. Intercept a normal ride-booking request and modify the `fare` field in the JSON body:
```http
POST /api/rides HTTP/1.1
Host: localhost:8081
Authorization: Bearer <rider-JWT>
Content-Type: application/json

{
  "pickupAddress": "khscdcsdvj",
  "dropoffAddress": "kvbdhshbdv",
  "vehicleType": "Auto Rickshaw",
  "fare": 9999
}
```
2. Server response: `200/201`, ride created with `"fare":9999.0`, `"status":"REQUESTED"`.
3. Recommended follow-up: repeat with `"fare": 0` and `"fare": -500` to confirm whether negative/zero values are similarly accepted, and check whether the driver-side earnings total reflects the tampered value once the ride completes.

## Evidence
See `/screenshots/business-logic/`

## Mitigation
- Calculate fare exclusively server-side based on trusted inputs (pickup/dropoff coordinates via a mapping/distance service, vehicle type, surge rules) — never accept `fare` as client input.
- If a fare estimate must be shown to the client before confirmation, re-validate/re-calculate it server-side at booking time and reject if it deviates beyond an acceptable tolerance from the server-computed value.
- Add server-side bounds checking and logging/alerting for fare values outside expected ranges as defense-in-depth.

## References
- OWASP Top 10 2021 – A04: Insecure Design
- OWASP API Security Top 10 – API6:2023 Unrestricted Access to Sensitive Business Flows
