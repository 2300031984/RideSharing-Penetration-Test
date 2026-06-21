# 🔐 RideConnect — Web Application Penetration Test

![Burp Suite](https://img.shields.io/badge/Tool-Burp%20Suite-orange)
![OWASP](https://img.shields.io/badge/Standard-OWASP%20Top%2010-blue)
![Spring Boot](https://img.shields.io/badge/Backend-Spring%20Boot-green)
![React](https://img.shields.io/badge/Frontend-React-61DAFB)
![JWT](https://img.shields.io/badge/Auth-JWT-black)
![REST API](https://img.shields.io/badge/API-REST-lightgrey)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen)

## 📌 Project Overview
This repository documents a manual security assessment of **RideConnect (TakeMe)**, a React + Spring Boot ride-sharing web application, performed against a local test instance for educational and portfolio purposes. The assessment followed the **OWASP Web Security Testing Guide (WSTG)** and **OWASP Top 10 (2021)**, using **Burp Suite Community Edition** as the primary testing tool.

> ⚠️ This testing was performed against a personal/local instance of the application with full authorization. No production systems or third-party data were accessed. Sensitive identifiers have been redacted/replaced with placeholders for public sharing.

## 📊 Results at a Glance

| Metric | Value |
|---|---|
| Total Test Cases Executed | **48** |
| Tests Passed (Secure Behavior Confirmed) | 31 (64.6%) |
| Tests Failed (Vulnerability Confirmed) | 13 |
| Informational Observations | 4 |
| **Unique Vulnerabilities Identified** | **16** |
| 🔴 Critical | 2 |
| 🔴 High | 5 |
| 🟠 Medium | 6 |
| 🟡 Low / Informational | 3 |
| Overall Security Score | **20 / 100** (Grade F — Critical Risk, severity-weighted) |

## 🎯 Objectives
- Identify and document security vulnerabilities across the OWASP Top 10 (2021).
- Practice and demonstrate a structured, professional penetration testing methodology end-to-end.
- Produce industry-standard deliverables: executive summary, full technical report, per-vulnerability findings, and remediation guidance.

## 🛠️ Technology Stack (Target Application)
- **Frontend:** React (Vite), served at `127.0.0.1:5173`
- **Backend:** Spring Boot REST API, served at `localhost:8081`
- **Database:** MySQL
- **Auth:** JWT Bearer tokens (HS512)
- **Real-time:** WebSocket (ride status/notifications)
- **Payments:** Stripe (test mode)

## 🧰 Tools Used
- Burp Suite Community Edition (Proxy, Repeater, Intruder, Decoder, HTTP History)
- Browser Developer Tools
- Manual exploitation & verification

## 🧭 Methodology

```
Recon → Proxy Interception → Authentication Testing → Authorization Testing
   → Input Validation → Secure Configuration Review → Manual Verification → Reporting
```

Full phase breakdown is documented in the [Penetration Test Report](./Penetration_Test_Report.pdf), Section 5.

## 🔎 Key Vulnerabilities Found

| # | Vulnerability | Severity | OWASP Category |
|---|---|---|---|
| 1 | Rider Identity Tampering (IDOR) | 🔴 Critical | A01 – Broken Access Control |
| 2 | Unauthorized Ride Acceptance (IDOR) | 🔴 Critical | A01 – Broken Access Control |
| 3 | Driver Profile IDOR | 🔴 High | A01 – Broken Access Control |
| 4 | Driver Scheduled Ride IDOR | 🔴 High | A01 – Broken Access Control |
| 5 | Driver Status Manipulation | 🔴 High | A01 – Broken Access Control |
| 6 | Client-Side Fare Manipulation | 🔴 High | A04 – Insecure Design |
| 7 | Mass Assignment | 🔴 High | A01 – Broken Access Control |
| 8 | Missing Login Rate Limiting | 🟠 Medium | A07 – Auth Failures |
| 9 | Password Hash Disclosure in API Responses | 🟠 Medium | A02 – Cryptographic Failures |
| 10 | Weak File Content Validation | 🟠 Medium | A05 – Security Misconfiguration |
| 11 | Missing Content Security Policy | 🟡 Informational | A05 – Security Misconfiguration |
| 12 | Verbose Error Messages | 🟡 Low | A05 – Security Misconfiguration |
| 13 | Improper HTTP Status Code Handling | 🟡 Low | A05 – Security Misconfiguration |

Full write-ups (Description, Impact, PoC, Evidence, Mitigation, References) for every finding are in [`Vulnerability_Report.pdf`](./Vulnerability_Report.pdf).

**What was confirmed secure:** JWT signature validation, token expiration enforcement, OTP enforcement on ride start, SQL Injection defenses, Stored & Reflected XSS protection, CORS origin validation, clickjacking protection, and HTTP method restrictions — all resisted every tested attack technique.

## 📁 Repository Structure
```
RideConnect-Penetration-Test/
│
├── README.md
├── LICENSE
├── Executive_Summary.pdf               (2 pages — recruiter-facing dashboard)
├── Penetration_Test_Report.pdf         (61 pages — full technical report, all 48 tests)
├── Vulnerability_Report.pdf            (26 pages — one page per unique finding, 16 total)
├── OWASP_Mapping.pdf                   (2 pages — standalone OWASP Top 10 + API Top 10 mapping)
├── Social_and_Resume_Content.md        (LinkedIn post + resume bullets)
│
├── source-docx/                        (editable Word versions of all 4 PDFs above)
│   ├── Executive_Summary.docx
│   ├── Penetration_Test_Report.docx
│   ├── Vulnerability_Report.docx
│   └── OWASP_Mapping.docx
│
├── screenshots/                        (22 Burp Suite evidence captures, organized by category)
│   ├── burp/          — recon, login, SQLi, OTP, brute-force
│   ├── idor/          — profile IDOR, mass assignment, privilege escalation
│   ├── business-logic/ — rider identity tampering, fare manipulation
│   ├── headers/       — JWT validation, TRACE method, host header injection
│   ├── misconfig/     — directory traversal, verbose errors
│   └── xss/           — stored XSS payload and cross-user propagation
│
└── findings/                           (source markdown for individual deep-dive write-ups)
    ├── TEST_CASES.md                   — first-pass structured test log (TC-01 to TC-15)
    ├── Stored_XSS.md
    ├── IDOR.md
    ├── Sensitive_Data_Exposure.md
    ├── Mass_Assignment.md
    ├── Business_Logic_Fare_Manipulation.md
    └── Security_Misconfiguration.md
```

## 📚 Lessons Learned
- Authorization checks must be enforced server-side based on authenticated identity — never trust a client-supplied resource ID. This single root cause accounted for 7 of the 16 unique findings (2 Critical + 5 High).
- Generic model-binding on write endpoints (mass assignment) is a frequently overlooked but high-impact risk in REST APIs.
- Client-side input (e.g., calculated prices) must never be trusted for business-critical operations.
- A severity-weighted scoring model tells a more honest risk story than a simple pass-rate percentage: 64.6% of individual tests passed, yet the presence of 2 Critical + 5 High findings still drives the overall risk rating to "Critical."
- Defense-in-depth (CSP, output encoding, DTOs, rate limiting) meaningfully reduces the blast radius of any single vulnerability.

## ⚠️ Disclaimer
This project was conducted on a personal, locally-hosted test instance of the application strictly for educational and professional portfolio purposes. No unauthorized access to third-party systems occurred. All findings, payloads, and screenshots have been sanitized where necessary.

## 📄 License
See [LICENSE](./LICENSE).
