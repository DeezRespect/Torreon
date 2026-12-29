# Security posture report

*Generated 2026-12-29 16:10 UTC by Torreon 1.1.1 for ACME (demo data)*

**Today someone could send email as 3 of 4 domains.**

| Domain | Grade | Score | Critical | High | Medium | Low |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| portal.acme.example | **A** | 100 | 0 | 0 | 0 | 0 |
| shop.acme.example | **D** | 68 | 0 | 0 | 4 | 6 |
| legacy.acme.example | **F** | 0 | 0 | 5 | 4 | 7 |
| old.acme.example | **none** |  | 0 | 0 | 2 | 0 |

The grade only covers 16 checks made from outside. An A does not mean the site is secure, and this is not an audit.

## What changed since 2026-12-09

Since 2026-12-09: 4 fixed, 1 improved, 1 new, 1 worse, 14 not verified. On the 3 domains graded both times, the average went from 51 to 56.

**New.** The check ran last time and this was not there.

- Certificate expires in less than 30 days (shop.acme.example). Now: Expires on 2027-01-22 (24 days left).

**Worse.** It was already there, with less severity.

- Certificate expires in less than 14 days (legacy.acme.example). Before: Expires on 2027-01-03 (25 days left). Now: Expires on 2027-01-03 (5 days left).

**No earlier result.** The domain is new to the list, or last time there was nothing to compare with.

- DMARC has no reporting address (shop.acme.example). Now: No rua= tag, so you receive no aggregate reports.

**Not verified.** It was there last time and the check could not run now, so it does not count as fixed.

- Outdated protocol negotiated (TLSv1.1) (old.acme.example). Before: Best protocol offered to a modern client: TLSv1.1, cipher ECDHE-RSA-AES128-SHA.
- HTTP does not redirect to HTTPS (old.acme.example). Before: http://old.acme.example/ answered 200 without redirecting.
- Certificate expires in less than 30 days (old.acme.example). Before: Expires on 2027-01-03 (25 days left).
- HSTS header missing (old.acme.example). Before: No Strict-Transport-Security header on the HTTPS response.
- Content Security Policy missing (old.acme.example). Before: No Content-Security-Policy header.
- Site can be embedded in third-party frames (old.acme.example). Before: Neither X-Frame-Options nor CSP frame-ancestors is set.
- Cookies without the Secure flag (old.acme.example). Before: Without Secure: PHPSESSID.
- Cookies readable by JavaScript (old.acme.example). Before: Without HttpOnly: PHPSESSID.
- Cookies without SameSite (old.acme.example). Before: Without SameSite: PHPSESSID.
- X-Content-Type-Options missing (old.acme.example). Before: Browsers may MIME-sniff responses.
- Weak or missing Referrer-Policy (old.acme.example). Before: No Referrer-Policy header.
- Permissions-Policy missing (old.acme.example). Before: Camera, microphone, geolocation and other features are not restricted.
- Software versions exposed in headers (old.acme.example). Before: Server: Apache/2.4.29 (Ubuntu); x-powered-by: PHP/7.2.24.
- No security.txt (old.acme.example). Before: /.well-known/security.txt answered HTTP 404.

**Improved.** It is still there, with less severity.

- DMARC is monitoring only (p=none) (shop.acme.example). Before: No v=DMARC1 record at \_dmarc.shop.acme.example. The domain receives email (MX present). Now: v=DMARC1; p=none.

**Fixed.** The check ran again and no longer finds it.

- HSTS header missing (portal.acme.example). Before: No Strict-Transport-Security header on the HTTPS response. Now: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.
- Site can be embedded in third-party frames (portal.acme.example). Before: Neither X-Frame-Options nor CSP frame-ancestors is set. Now: frame-ancestors 'self'.
- CSP allows inline scripts (portal.acme.example). Before: script-src: 'self' 'unsafe-inline'. Now: default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'.
- X-Content-Type-Options missing (shop.acme.example). Before: Browsers may MIME-sniff responses. Now: Browsers will not guess content types.

## What someone could do today

- **Send email that looks like yours** (shop.acme.example, legacy.acme.example, old.acme.example). An invoice or a password request with your address as the sender can land in someone's inbox. Each mail provider also applies its own filters, so not every message gets through.
- **Read or change a visit** (legacy.acme.example). A visit that starts without encryption can be read, changed or sent to another site on the way. The attacker has to share the visitor's network, such as an open Wi-Fi. Browsers that try HTTPS first reduce the risk.
- **Take over an open session** (shop.acme.example, legacy.acme.example). Whoever gets a session cookie can act as that visitor without knowing the password. It matters if one of the cookies holds a session. The way in through scripts also needs a flaw in the site, which Torreon does not look for.
- **Hide the site inside another page** (shop.acme.example, legacy.acme.example). A visitor thinks they are clicking on one page while the click lands on yours. The visitor has to open the attacker's page first.
- **Look up known flaws for your software** (legacy.acme.example). The site states the exact version it runs, so the list of its public flaws is one search away. A visible version is not a flaw. It saves the attacker a step.

## Accepted risks

- Permissions-Policy missing on shop.acme.example, until 2027-06-27. Responsible: Web team. Reason: The shop uses no camera, microphone or location.

## portal.acme.example: A (100/100)

No issues found.

## shop.acme.example: D (68/100)

### [MEDIUM] Certificate expires in less than 30 days `TRN-002`

- **Evidence:** Expires on 2027-01-22 (24 days left).
- **Recommended action:** Automate renewal (ACME/certbot) and alert at least 30 days before expiry.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [MEDIUM] Content Security Policy missing `HDR-001`

- **Evidence:** No Content-Security-Policy header.
- **Recommended action:** Define a CSP starting with "default-src 'self'" and tighten it per page; roll it out in report-only mode first.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] Site can be embedded in third-party frames `HDR-002`

- **Evidence:** Neither X-Frame-Options nor CSP frame-ancestors is set.
- **Recommended action:** Add "Content-Security-Policy: frame-ancestors 'self'" (or X-Frame-Options: SAMEORIGIN).
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] DMARC is monitoring only (p=none) `EML-002`

- **Evidence:** v=DMARC1; p=none
- **Recommended action:** Move to p=quarantine, then p=reject, after reviewing aggregate reports.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [LOW] HSTS max-age is too short `TRN-005`

- **Evidence:** Strict-Transport-Security: max-age=86400
- **Recommended action:** Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [LOW] Permissions-Policy missing `HDR-005`

- **Evidence:** Camera, microphone, geolocation and other features are not restricted.
- **Recommended action:** Send e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1
- Accepted by Web team until 2027-06-27: The shop uses no camera, microphone or location

### [LOW] Cookies readable by JavaScript `CKE-001`

- **Evidence:** Without HttpOnly: cart
- **Recommended action:** Add HttpOnly to session and authentication cookies.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies without SameSite `CKE-001`

- **Evidence:** Without SameSite: cart
- **Recommended action:** Set SameSite=Lax (or Strict) to reduce CSRF exposure.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] DMARC has no reporting address `EML-002`

- **Evidence:** No rua= tag, so you receive no aggregate reports.
- **Recommended action:** Add rua=mailto:\<address\> to see who sends mail as your domain.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [LOW] No security.txt `GOV-001`

- **Evidence:** /.well-known/security.txt answered HTTP 404.
- **Recommended action:** Publish /.well-known/security.txt with Contact: and Expires: fields (RFC 9116).
- **Controls:** ISO 27001 A.6.8, NIST CSF 2.0 ID.RA-08


## legacy.acme.example: F (0/100)

### [HIGH] Certificate expires in less than 14 days `TRN-002`

- **Evidence:** Expires on 2027-01-03 (5 days left).
- **Recommended action:** Automate renewal (ACME/certbot) and alert at least 30 days before expiry.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [HIGH] Outdated protocol negotiated (TLSv1.1) `TRN-003`

- **Evidence:** Best protocol offered to a modern client: TLSv1.1, cipher ECDHE-RSA-AES128-SHA.
- **Recommended action:** Enable TLS 1.2 and 1.3 and disable TLS 1.0/1.1 (deprecated by RFC 8996).
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [HIGH] HTTP does not redirect to HTTPS `TRN-004`

- **Evidence:** http://legacy.acme.example/ answered 200 without redirecting.
- **Recommended action:** Return a 301 redirect from every HTTP URL to its HTTPS equivalent.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [HIGH] SPF allows any sender (+all) `EML-001`

- **Evidence:** v=spf1 +all
- **Recommended action:** Replace '+all' with '-all' (or '\~all' while testing).
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [HIGH] No DMARC record `EML-002`

- **Evidence:** No v=DMARC1 record at \_dmarc.legacy.acme.example. The domain receives email (MX present).
- **Recommended action:** Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@\<domain\>' and move to p=reject once reports are clean.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [MEDIUM] HSTS header missing `TRN-005`

- **Evidence:** No Strict-Transport-Security header on the HTTPS response.
- **Recommended action:** Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.
- **Controls:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10

### [MEDIUM] Content Security Policy missing `HDR-001`

- **Evidence:** No Content-Security-Policy header.
- **Recommended action:** Define a CSP starting with "default-src 'self'" and tighten it per page; roll it out in report-only mode first.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] Site can be embedded in third-party frames `HDR-002`

- **Evidence:** Neither X-Frame-Options nor CSP frame-ancestors is set.
- **Recommended action:** Add "Content-Security-Policy: frame-ancestors 'self'" (or X-Frame-Options: SAMEORIGIN).
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [MEDIUM] Cookies without the Secure flag `CKE-001`

- **Evidence:** Without Secure: PHPSESSID
- **Recommended action:** Mark every cookie Secure so it is never sent over plain HTTP.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] X-Content-Type-Options missing `HDR-003`

- **Evidence:** Browsers may MIME-sniff responses.
- **Recommended action:** Send 'X-Content-Type-Options: nosniff'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Weak or missing Referrer-Policy `HDR-004`

- **Evidence:** No Referrer-Policy header.
- **Recommended action:** Send 'Referrer-Policy: strict-origin-when-cross-origin'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Permissions-Policy missing `HDR-005`

- **Evidence:** Camera, microphone, geolocation and other features are not restricted.
- **Recommended action:** Send e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies readable by JavaScript `CKE-001`

- **Evidence:** Without HttpOnly: PHPSESSID
- **Recommended action:** Add HttpOnly to session and authentication cookies.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Cookies without SameSite `CKE-001`

- **Evidence:** Without SameSite: PHPSESSID
- **Recommended action:** Set SameSite=Lax (or Strict) to reduce CSRF exposure.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1

### [LOW] Software versions exposed in headers `DSC-001`

- **Evidence:** Server: Apache/2.4.29 (Ubuntu); x-powered-by: PHP/7.2.24
- **Recommended action:** Remove version details from Server/X-Powered-By so attackers cannot match known CVEs.
- **Controls:** ISO 27001 A.8.9, ISO 27001 A.8.12, NIST CSF 2.0 PR.PS-01

### [LOW] No security.txt `GOV-001`

- **Evidence:** /.well-known/security.txt answered HTTP 404.
- **Recommended action:** Publish /.well-known/security.txt with Contact: and Expires: fields (RFC 9116).
- **Controls:** ISO 27001 A.6.8, NIST CSF 2.0 ID.RA-08


## old.acme.example: no grade

The web server did not answer, so most checks could not run. A score would only reflect what is missing.

### [MEDIUM] No SPF record `EML-001`

- **Evidence:** No v=spf1 TXT record on old.acme.example; anyone can claim to send mail from it.
- **Recommended action:** Publish one TXT record like 'v=spf1 include:\<your-provider\> -all'.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5

### [MEDIUM] No DMARC record `EML-002`

- **Evidence:** No v=DMARC1 record at \_dmarc.old.acme.example.
- **Recommended action:** Publish 'v=DMARC1; p=quarantine; rua=mailto:dmarc@\<domain\>' and move to p=reject once reports are clean.
- **Controls:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5


**4 requests failed:** TLS handshake with old.acme.example:443 failed: timed out; GET http://old.acme.example/ failed: timed out; GET https://old.acme.example/ failed: timed out; GET https://old.acme.example/.well-known/security.txt failed: timed out
