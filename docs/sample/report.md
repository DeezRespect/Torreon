# Torreón security posture report

*Generated 2026-12-29 02:57 UTC by Torreón 1.0.0 for ACME (demo data)*

| Domain | Grade | Score | Critical | High | Medium | Low |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| portal.acme.example | **A** | 100 | 0 | 0 | 0 | 0 |
| shop.acme.example | **D** | 68 | 0 | 0 | 4 | 6 |
| legacy.acme.example | **F** | 0 | 0 | 5 | 4 | 7 |
| old.acme.example | **none** |  | 0 | 0 | 2 | 0 |

## portal.acme.example: A (100/100)

No issues found.

## shop.acme.example: D (68/100)

### [MEDIUM] Certificate expires in less than 30 days `TRN-002`

- **Evidence:** Expires on 2027-01-22 (23 days left).
- **Recommendation:** Automate renewal (ACME/certbot) and alert at least 30 days before expiry.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [MEDIUM] Content Security Policy missing `HDR-001`

- **Evidence:** No Content-Security-Policy header.
- **Recommendation:** Define a CSP starting with "default-src 'self'" and tighten it per page; roll it out in report-only mode first.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] Site can be embedded in third-party frames `HDR-002`

- **Evidence:** Neither X-Frame-Options nor CSP frame-ancestors is set.
- **Recommendation:** Add "Content-Security-Policy: frame-ancestors 'self'" (or X-Frame-Options: SAMEORIGIN).
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] DMARC is monitoring only (p=none) `EML-002`

- **Evidence:** v=DMARC1; p=none
- **Recommendation:** Move to p=quarantine, then p=reject, after reviewing aggregate reports.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [LOW] HSTS max-age is too short `TRN-005`

- **Evidence:** Strict-Transport-Security: max-age=86400
- **Recommendation:** Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [LOW] Permissions-Policy missing `HDR-005`

- **Evidence:** Camera, microphone, geolocation and other features are not restricted.
- **Recommendation:** Send e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies readable by JavaScript `CKE-001`

- **Evidence:** Without HttpOnly: cart
- **Recommendation:** Add HttpOnly to session and authentication cookies.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies without SameSite `CKE-001`

- **Evidence:** Without SameSite: cart
- **Recommendation:** Set SameSite=Lax (or Strict) to reduce CSRF exposure.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] DMARC has no reporting address `EML-002`

- **Evidence:** No rua= tag, so you receive no aggregate reports.
- **Recommendation:** Add rua=mailto:<address> to see who sends mail as your domain.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [LOW] No security.txt `GOV-001`

- **Evidence:** /.well-known/security.txt answered HTTP 404.
- **Recommendation:** Publish /.well-known/security.txt with Contact: and Expires: fields (RFC 9116).
- **Controls:** ISO 27001 A.6.8, NIST CSF 2.0 ID.RA-08


## legacy.acme.example: F (0/100)

### [HIGH] Certificate expires in less than 14 days `TRN-002`

- **Evidence:** Expires on 2027-01-03 (4 days left).
- **Recommendation:** Automate renewal (ACME/certbot) and alert at least 30 days before expiry.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [HIGH] Outdated protocol negotiated (TLSv1.1) `TRN-003`

- **Evidence:** Best protocol offered to a modern client: TLSv1.1, cipher ECDHE-RSA-AES128-SHA.
- **Recommendation:** Enable TLS 1.2 and 1.3 and disable TLS 1.0/1.1 (deprecated by RFC 8996).
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [HIGH] HTTP does not redirect to HTTPS `TRN-004`

- **Evidence:** http://legacy.acme.example/ answered 200 without redirecting.
- **Recommendation:** Return a 301 redirect from every HTTP URL to its HTTPS equivalent.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [HIGH] SPF allows any sender (+all) `EML-001`

- **Evidence:** v=spf1 +all
- **Recommendation:** Replace '+all' with '-all' (or '~all' while testing).
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [HIGH] No DMARC record `EML-002`

- **Evidence:** No v=DMARC1 record at _dmarc.legacy.acme.example. The domain receives email (MX present).
- **Recommendation:** Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>' and move to p=reject once reports are clean.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [MEDIUM] HSTS header missing `TRN-005`

- **Evidence:** No Strict-Transport-Security header on the HTTPS response.
- **Recommendation:** Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [MEDIUM] Content Security Policy missing `HDR-001`

- **Evidence:** No Content-Security-Policy header.
- **Recommendation:** Define a CSP starting with "default-src 'self'" and tighten it per page; roll it out in report-only mode first.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] Site can be embedded in third-party frames `HDR-002`

- **Evidence:** Neither X-Frame-Options nor CSP frame-ancestors is set.
- **Recommendation:** Add "Content-Security-Policy: frame-ancestors 'self'" (or X-Frame-Options: SAMEORIGIN).
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] Cookies without the Secure flag `CKE-001`

- **Evidence:** Cookies: PHPSESSID
- **Recommendation:** Mark every cookie Secure so it is never sent over plain HTTP.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] X-Content-Type-Options missing `HDR-003`

- **Evidence:** Browsers may MIME-sniff responses.
- **Recommendation:** Send 'X-Content-Type-Options: nosniff'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Weak or missing Referrer-Policy `HDR-004`

- **Evidence:** Referrer-Policy: (not set)
- **Recommendation:** Send 'Referrer-Policy: strict-origin-when-cross-origin'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Permissions-Policy missing `HDR-005`

- **Evidence:** Camera, microphone, geolocation and other features are not restricted.
- **Recommendation:** Send e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies readable by JavaScript `CKE-001`

- **Evidence:** Without HttpOnly: PHPSESSID
- **Recommendation:** Add HttpOnly to session and authentication cookies.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies without SameSite `CKE-001`

- **Evidence:** Without SameSite: PHPSESSID
- **Recommendation:** Set SameSite=Lax (or Strict) to reduce CSRF exposure.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Software versions exposed in headers `DSC-001`

- **Evidence:** Server: Apache/2.4.29 (Ubuntu); x-powered-by: PHP/7.2.24
- **Recommendation:** Remove version details from Server/X-Powered-By so attackers cannot match known CVEs.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.12, NIST CSF 2.0 PR.PS-01

### [LOW] No security.txt `GOV-001`

- **Evidence:** /.well-known/security.txt answered HTTP 404.
- **Recommendation:** Publish /.well-known/security.txt with Contact: and Expires: fields (RFC 9116).
- **Controls:** ISO 27001 A.6.8, NIST CSF 2.0 ID.RA-08


## old.acme.example: no grade

The web server did not answer, so most checks could not run.

### [MEDIUM] No SPF record `EML-001`

- **Evidence:** No v=spf1 TXT record on old.acme.example; anyone can claim to send mail from it.
- **Recommendation:** Publish one TXT record like 'v=spf1 include:<your-provider> -all'.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [MEDIUM] No DMARC record `EML-002`

- **Evidence:** No v=DMARC1 record at _dmarc.old.acme.example.
- **Recommendation:** Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>' and move to p=reject once reports are clean.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5


**Scan notes:** TLS handshake with old.acme.example:443 failed: timed out; GET http://old.acme.example/ failed: unreachable; GET https://old.acme.example/ failed: unreachable; GET https://old.acme.example/.well-known/security.txt failed: unreachable
