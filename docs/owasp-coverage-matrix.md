# ShakerScan DAST — OWASP Coverage Matrix

**Status:** reconciled 2026-12-07 against the Scan family list (`SCAN_V2_FAMILY_NAMES` in
`api/scan/contracts.py`), the check registry (`api/check_registry.py`) and the findings the Scan
finalizer emits (`api/scan/finalizer.py`, `api/scan/posture_findings.py`). This matrix records
which checks a Scan runs, not accepted recall, precision, or proof depth. Candidate acceptance
belongs in the release workflow and current benchmark/evaluation artifacts.

## Scope

This maps the **Scan**, the one deterministic DAST workflow, against the OWASP Top 10 (2021) and
the OWASP API Security Top 10 (2023). A row counts only:

- the twelve Scan families: `recon`, `nuclei_passive`, `nuclei_active`, `xss`, `sqli`, `bola`,
  `sensitive_exposure`, `nosqli`, `authz_surface`, `graphql`, `recon_active` and
  `server_injection`;
- the baseline checks every Scan makes: response headers and session cookies, two CORS probes,
  TLS for an HTTPS origin, and DNS/email records for a host name.

A row does not count:

- detector modules under `scanner/scanner_tools/` that no Scan family runs, such as the older
  SSRF, command-injection, SSTI, XXE, LDAP, XPath, JWT and deserialization probes. They are
  compatibility code, not Scan coverage;
- registered families that are not Scan families. A Scan refuses all of them: the planned `ssrf`,
  `lfi`, `rce` (alias `command_injection`) and `business_logic`, and also `auth`,
  `endpoint_security`, `headers`, `jwt` and `mass_assignment` (header checks run in the baseline
  instead);
- single Nuclei templates for named products (see [Active Nuclei pack](#active-nuclei-pack)). A
  row is not marked covered for any of them;
- Hunt, AI Gate, and Continuous ASM (Model Intake was extracted in v2.18.0 to the standalone
  `andriyze/shakerscan-model-intake` repository). Continuous ASM endpoint batches can run the
  credential-gated `auth` family, which a Scan refuses.

**Defaults.** The `passive` preset runs `recon`, `nuclei_passive` and `sensitive_exposure`.
`standard_active` adds `xss` and `sqli`, and the open-redirect probe that runs with `xss`. Every
other family is opt-in: `include_families` adds it to the preset (`passive`, or `standard_active`
when active testing is allowed), and the `custom` preset runs exactly the listed families (recon
only: `"preset": "custom", "include_families": ["recon"]`). Every family except `recon`,
`nuclei_passive` and `sensitive_exposure` needs active testing. Some need more:

- a Scan that names `bola` is refused without two distinct credential profiles that both allow
  `authz.verify`;
- `authz_surface` runs only when the Scan has a primary credential. Without one it is selected
  but not planned;
- a Scan that names `recon_active` is refused without a target-bound approval receipt. Its
  virtual-host and DNS-name discovery also need subdomain discovery and a declared apex; without
  them only parameter discovery runs;
- request body fields are tested only when state-changing HTTP is allowed, which also needs a
  target-bound approval receipt.

Legend: ✅ a Scan has meaningful checks for this category · 🟡 partial: some sub-classes only,
opt-in, or needs credentials · ❌ no Scan check

> Note: ✅ means a Scan runs meaningful checks for that category, not that every sub-technique is
> covered. Several ✅ rows still name gaps in their last column.

This matrix does not affect a scan score or grade. A category-level mechanism can produce
unverified candidates, and a particular run may have weak assurance or may not examine the
application at all. Use proof state, current coverage, and `risk_and_assurance/v9` result fields for
run-specific claims. A Scan's `resolved_families` names the families selected for it; the scan
page's Testing tile names the active families that ran.

### Active Nuclei pack

`nuclei_active` selects high and critical templates tagged `exposure`, `misconfig`, `auth-bypass`
or `default-login` from the pinned, checksum-verified template bundle, and runs them without
out-of-band callbacks. On the pinned bundle (nuclei-templates `2935d63a`) that is 636 GET-only
templates, or 1,145 when state-changing HTTP is allowed. Login attempts, GETs that change state and
exploit templates need state-changing HTTP whatever their method, so the GET-only count leaves them
out. An exploit template is one tagged `rce`, `lfi`, `sqli`, `ssrf`, `ssti`, `xxe`,
`deserialization`, `code-injection` or `cmdi`, or one that runs a code, JavaScript or flow step
(such as sending a token found in a page to its issuer): it sends attack input, for example a
shell command in a parameter, whether or not it can match.

A Scan does not always run the whole pack. Each endpoint attempt runs one 30-template window. A
`fast` or `balanced` Scan (`balanced` is the default) runs one window per endpoint in its active
manifest, so a host with fewer endpoints than windows (22 GET-only, 39 with state-changing HTTP)
runs only part of the pack: a host with five endpoints runs about 150 of the 636 GET-only
templates. `thorough` and `deep` Scans run every window. A Scan split into parallel parts runs one
window per endpoint in each part. `nuclei_active.template_windows` on the result says how many
windows ran.

Some templates in the pack also carry another tag. Of those that can match, 19 are tagged `rce`,
15 `lfi`, 24 `sqli` and 5 `jwt`, all written for named products or CVEs; without state-changing
HTTP only 4 of the `jwt` templates run. None can match SSRF (both SSRF templates need callbacks), SSTI, XXE or
deserialization. A verify Scan can also run the CVE checks a candidate names (A06).

## OWASP Top 10 (2021)

| ID | Category | Status | What a Scan checks | Not covered by a Scan |
|----|----------|--------|--------------------|-----------------------|
| A01 | Broken Access Control | 🟡 | Object access compared across two credential profiles (`bola`, opt-in). Authenticated API functions that return the same data to an anonymous request (`authz_surface`, opt-in). Open redirect (with `xss`): the plain external destination, then three that pass a careless allow-list (the application's origin in the destination's query, its host as the user part, a scheme-relative address). CORS (see A05). | Mass assignment, vertical privilege escalation, method-override bypass. Without credentials only open redirect and CORS run. Authenticated benchmark recall is not accepted. |
| A02 | Cryptographic Failures | ✅ | TLS on every HTTPS origin: SSL 3.0, TLS 1.0 and 1.1, missing TLS 1.3 (`tls_13_not_supported`), weak cipher suites, missing forward secrecy (`tls_no_forward_secrecy`), weak DH parameters (`tls_weak_dh_params`), CBC ciphers (`tls_cbc_cipher`), NIST FIPS 203 / RFC 10024 post-quantum hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` → `tls_pqc_not_supported`), certificate expiry, validity window, hostname, chain trust, weak signature and weak key. Scope-aware cleartext HTTP (`tls_cleartext_http`). Missing or weak HSTS. Session cookies without `Secure` on HTTPS. | No Heartbleed, ROBOT, CCS, CRIME, or OCSP stapling checks; the legacy analyzers that did these do not run in a Scan. Data at rest and application cryptography are not visible. |
| A03 | Injection | 🟡 | SQL injection with sqlmap (`sqli`). Reflected XSS, and DOM XSS through URL-fragment parameters, proven in a browser (`xss`). MongoDB-style operator injection (`nosqli`, opt-in). Server-side template injection, path traversal, OS command injection, in-band request forgery and, for a request with an XML body, XML external entity injection (`server_injection`, opt-in): each is proven by a probe sent twice with different random values and a control that must stay silent, and a class without that proof is not reported. Path traversal is tried only through requests that read and request forgery only through GET requests. Inputs: query parameters of GET routes found by discovery, declared in the target's OpenAPI spec or known endpoints, or replayed from a request collection, and templated GET path segments (SQL injection only). Request body fields of other methods, from the spec, known endpoints, requests the crawl saw the application send, or request collections, are tested only when state-changing HTTP is allowed. | LDAP, XPath, CRLF, host-header, SSI/ESI, CSV/formula and RFI have no generic check. `server_injection` sends no out-of-band callback, so a blind template or XML injection that returns nothing is not found; its blind (time) command-injection probe is for a POSIX shell only. Stored XSS: a Scan does not submit the HTML forms it crawls or look for a payload on a later page. Without state-changing HTTP no body field is tested, even from a request collection. Query parameters of non-GET routes are never tested. |
| A04 | Insecure Design | ❌ | — | `business_logic` is planned; a Scan refuses it. Race-condition and price or coupon probes are not run. Much of this category is out of reach for black-box testing. |
| A05 | Security Misconfiguration | ✅ | Every Scan: missing or weak CSP, HSTS, Referrer-Policy and Permissions-Policy, and a weak X-Frame-Options value; CORS probes for a reflected origin, the `null` origin and a wildcard with credentials. The six-template reviewed passive Nuclei pack (Git config and credentials, missing security headers, OpenAPI, server-status, web.config). `sensitive_exposure` (default): `.env`, `.git`, actuator, API specs with secrets, config and backup files, debug pages, metrics, directory listings, GraphQL introspection, verbose error pages. Active Nuclei `misconfig` and `exposure` templates (opt-in). Subdomain takeover when subdomain discovery is allowed. | Default credentials only through opt-in Nuclei `default-login` templates, with state-changing HTTP allowed. No risky-HTTP-method check. No cloud bucket, Kubernetes, Terraform or container-registry checks. No SAML checks. |
| A06 | Vulnerable & Outdated Components | 🟡 | Nuclei templates for named products (`nuclei_active`, opt-in, high and critical, the four tags above; a `fast` or `balanced` Scan of a small host runs only part of them, see [Active Nuclei pack](#active-nuclei-pack)). A verify Scan runs up to ten CVE checks that the vulnerability data names for a candidate ([service intelligence](service-intelligence.md)). Technology and version fingerprints list candidate advisories under Exposure → Services; these are leads, not findings. | No JavaScript library CVE check. No finding from a version number alone. Outside a verify Scan, CVE templates without one of the four tags do not run. |
| A07 | Identification & Authentication Failures | 🟡 | Session cookies without `HttpOnly` or `Secure` (baseline). Nuclei `default-login` and `auth-bypass` templates (`nuclei_active`, opt-in). Default-login templates, and any template that sends a username or password, run only with state-changing HTTP permission, whatever their method: a login attempt can lock the account (47 of the pack's 306 default-login templates send only GETs, most of them as HTTP Basic auth). A `fast` or `balanced` Scan of a small host runs only some of these templates ([Active Nuclei pack](#active-nuclei-pack)). | JSON Web Tokens are checked only with a bearer credential profile (`authz_surface`, opt-in): an altered signature, `alg: none`, and a signing secret from a short list of well-known values; no key-confusion, `kid` or `jku` check. No OAuth/OIDC, session-fixation, brute-force, rate-limit, 2FA-bypass or SAML checks. |
| A08 | Software & Data Integrity Failures | ❌ | — | Deserialization, ViewState and prototype-pollution probes are not run. No SRI or unsigned-update check. |
| A09 | Security Logging & Monitoring Failures | 🟡 | Exposed metrics and actuator endpoints, and error pages that show stack traces (`sensitive_exposure`, default). | Whether the application logs, alerts or detects attacks cannot be seen from outside. No CRLF log-injection check. |
| A10 | SSRF | ❌ | — | No Scan family of its own: `ssrf` is registered as planned and a Scan refuses it. `server_injection` (opt-in) proves one narrow case in-band, a GET parameter that makes the application fetch its own loopback address and return the page; the row stays uncovered because a Scan sends no out-of-band callbacks (Nuclei runs with `-no-interactsh`), so a blind fetch, a fetch of another internal host, and every SSRF template go unseen. |

## OWASP API Security Top 10 (2023)

| ID | Category | Status | Notes |
|----|----------|--------|-------|
| API1 | Broken Object Level Authorization | 🟡 | `bola` (opt-in) requests the same object routes as two credential profiles and compares what each receives. Needs two profiles; authenticated benchmark acceptance remains open. |
| API2 | Broken Authentication | 🟡 | Session cookie flags, opt-in Nuclei `default-login`/`auth-bypass` templates (see A07), and with a bearer credential profile the JSON Web Token checks of `authz_surface` (altered signature, `alg: none`, a well-known signing secret). No OAuth or brute-force checks. |
| API3 | Broken Object Property Level Authorization | 🟡 | One narrow excessive-data-exposure check: `sensitive_exposure` (default) flags a JSON response that lists two or more account records with plaintext passwords (`credential_record_disclosure`, critical). It reads the seed list and the discovered endpoints. No mass-assignment check; `mass_assignment` is not a Scan family. No other check for responses that return more properties than the caller should see. |
| API4 | Unrestricted Resource Consumption | 🟡 | `graphql` (opt-in): missing alias and duplicate-field limits on discovered GraphQL endpoints. No rate-limit detection; resource exhaustion is never attempted, by design. |
| API5 | Broken Function Level Authorization | 🟡 | `authz_surface` (opt-in, needs a primary credential): an authenticated function that returns byte-identical data to an anonymous request, where the app does deny anonymous access elsewhere. No role-to-role comparison. |
| API6 | Unrestricted Access to Sensitive Business Flows | ❌ | `business_logic` is planned; a Scan refuses it. |
| API7 | SSRF | ❌ | Same as A10. |
| API8 | Security Misconfiguration | ✅ | Same as A05, plus GraphQL field suggestions (`graphql`, opt-in). |
| API9 | Improper Inventory Management | 🟡 | `recon` (default): crawl, browser crawl, content discovery and OpenAPI ingestion. `recon_active` (opt-in, needs an approval receipt): parameter discovery, and virtual-host and DNS-name discovery under a declared apex. Subdomain discovery when allowed. Exposed API specs (`sensitive_exposure`). No version or deprecation inventory. |
| API10 | Unsafe Consumption of APIs | ❌ | Trust in upstream APIs is mostly out of reach for black-box testing. |

## Summary

A Scan covers TLS, header, cookie, CORS and exposure posture on every run, and SQL injection and
XSS by default when active testing is allowed. NoSQL injection, server-side injection
(template injection, path traversal, command injection, XXE, in-band request forgery), object-
and function-level
authorization, GraphQL limits and active Nuclei templates are opt-in, and the authorization checks
need credentials. A Scan has no generic check for out-of-band SSRF, LDAP or XPath injection,
deserialization, OAuth, mass assignment or business logic; JSON Web Token handling is checked only
with a bearer credential profile. A
few opt-in Nuclei templates test single named products for some of these (see Scope). The largest
acceptance gaps are authenticated access control, authenticated API discovery, stored XSS and HTML
form inputs.

---
