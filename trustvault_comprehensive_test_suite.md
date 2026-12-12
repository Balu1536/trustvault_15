# TrustVault — Comprehensive Quality, Security & Performance Test Suite

**Version:** 1.0  
**Scope:** End-to-End Functional, Hard-Gate Security (`G1–G5`), Concurrency, Load, Stress, Resilience, and Data Integrity Testing  
**Test Actors:**
* **Alice (`owner@trustvault.io`):** Document Owner (`role: USER`)
* **Bob (`collaborator@trustvault.io`):** Invited Collaborator (`role: USER`)
* **Charlie (`collaborator2@trustvault.io`):** Secondary Collaborator (`role: USER`)
* **Eve (`attacker@trustvault.io`):** Unrelated Authenticated User (`role: USER`)
* **Admin (`admin@trustvault.io`):** System Administrator (`role: ADMIN`)
* **Anon:** Unauthenticated HTTP Client (no session cookie)

---

## 1. Test Coverage Matrix

| Category | Focus Area | Hard Gate Mapping | Execution Type |
| :--- | :--- | :--- | :--- |
| **CAT-01** | Authentication, Passwords & Session Lifecycle | `G1`, `G5` | Automated Integration |
| **CAT-02** | Document Upload, Storage Isolation & Metadata | `G1`, `G4`, `G5` | Automated Integration |
| **CAT-03** | Unauthorized Access & IDOR / BOLA Prevention | `G1` | Automated Security / Pentest |
| **CAT-04** | Immediate Revocation & Link Replay | `G2`, `G5` | Automated Security / Race |
| **CAT-05** | Granular Permission Enforcement (`VIEW` vs. `DOWNLOAD`) | `G3`, `G5` | Automated Security |
| **CAT-06** | Owner-Only Control & Privilege Escalation | `G4`, `G5` | Automated Security |
| **CAT-07** | Tamper-Evident Append-Only Audit Trail | `G5` | Automated Security & DB |
| **CAT-08** | Input Validation, Injection & File Abuse | `G1`, `G4` | Automated Fuzz / Security |
| **CAT-09** | Concurrency & Race Conditions (Revoke vs. Stream) | `G2`, `G5` | Automated Parallel / Async |
| **CAT-10** | Load, Stress, Spike & Soak Testing | `G1–G5` under load | Automated (`k6` / `Artillery`) |
| **CAT-11** | Resilience, Fail-Closed & Fault Injection | `G1`, `G5` | Chaos / Infrastructure |
| **CAT-12** | End-to-End UI & Browser Security Verification | `G1–G5` | Automated E2E (`Playwright`) |

---

## 2. Functional & Hard-Gate Security Test Cases (`CAT-01` to `CAT-07`)

### CAT-01: Authentication, Passwords & Session Lifecycle (`G1`, `G5`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-01.1** | Valid user registration | `POST /api/auth/register` with unique email and strong password (`>= 12 chars`). | `201 Created`; password stored as salted Argon2id/bcrypt hash (never plaintext); `USER_REGISTER` written to `audit_logs`. |
| **TC-01.2** | Duplicate email registration | `POST /api/auth/register` using an already registered email (different casing, e.g., `ALICE@trustvault.io`). | `409 Conflict` (or generic non-enumerating response); no duplicate user created. |
| **TC-01.3** | Valid login & cookie hardening | `POST /api/auth/login` with valid credentials. | `200 OK`; `Set-Cookie` includes `HttpOnly`, `Secure`, `SameSite=Strict`; session row stored server-side; `USER_LOGIN` logged. |
| **TC-01.4** | Invalid password login & audit | `POST /api/auth/login` with wrong password. | `401 Unauthorized`; generic error message; `LOGIN_FAILED` entry recorded with actor email/IP. |
| **TC-01.5** | Unauthenticated API access | Call `GET /api/documents`, `POST /api/documents`, `GET /api/documents/:id/view` without cookie. | `401 Unauthorized` on every endpoint; zero metadata or file bytes returned. |
| **TC-01.6** | Server-side logout invalidation | Capture valid session cookie $\rightarrow$ `POST /api/auth/logout` $\rightarrow$ replay captured cookie on `GET /api/documents`. | `401 Unauthorized`; session row deleted from server store; `USER_LOGOUT` logged. |
| **TC-01.7** | Expired session rejection | Manually set `expires_at` in past in DB for active session $\rightarrow$ call `GET /api/documents`. | `401 Unauthorized`; expired session purged/rejected immediately. |
| **TC-01.8** | Forged / tampered session cookie | Modify 1 byte of session ID cookie $\rightarrow$ call `GET /api/documents`. | `401 Unauthorized`; rejected cleanly without server stack trace. |

---

### CAT-02: Document Upload, Storage Isolation & Metadata (`G1`, `G4`, `G5`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-02.1** | Private-by-default upload | Alice uploads `board_deck.pdf` via `POST /api/documents`. | `201 Created`; `owner_id == Alice.id`; zero entries in `sharing_permissions`; `DOCUMENT_UPLOAD` logged. |
| **TC-02.2** | Cryptographic UUIDv4 ID generation | Upload 5 documents sequentially and inspect generated `id` fields. | All IDs conform to RFC 4122 UUIDv4; zero sequential or predictable patterns. |
| **TC-02.3** | Direct storage path isolation | Attempt direct HTTP `GET` to `/uploads/<storage_key>`, `/storage/<uuid>`, or static file path. | `404 Not Found` or `403 Forbidden`; storage directory is completely outside public web root. |
| **TC-02.4** | Integrity checksum persistence | Upload file with known SHA-256 hash; inspect DB `documents.sha256_hash` and downloaded bytes. | Stored hash matches uploaded file; downloaded bytes match bit-for-bit. |
| **TC-02.5** | Oversized file rejection | Upload file exceeding configured limit (e.g., `55 MB` when max is `50 MB`). | `413 Payload Too Large`; partial file cleaned up from disk; no orphan DB row. |
| **TC-02.6** | Empty (0-byte) file handling | Upload a `0-byte` file. | `400 Bad Request` (or handled cleanly without crashing stream reader). |

---

### CAT-03: Unauthorized Access & IDOR / BOLA Prevention (`G1`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-03.1** | Unshared document view (IDOR) | Alice uploads `doc_A`. Eve (authenticated) calls `GET /api/documents/:doc_A/view`. | `403 Forbidden` (or `404` if masking); zero bytes streamed; `ACCESS_DENIED` logged. |
| **TC-03.2** | Unshared document download (IDOR) | Eve calls `GET /api/documents/:doc_A/download`. | `403 Forbidden`; `ACCESS_DENIED` logged. |
| **TC-03.3** | Unshared document metadata fetch | Eve calls `GET /api/documents/:doc_A` (metadata endpoint). | `403 Forbidden`; filename, size, and owner email are not leaked. |
| **TC-03.4** | List query isolation (`My Documents`) | Alice owns `doc_A` (private) and `doc_B` (shared with Bob). Eve calls `GET /api/documents`. | Both `owned` and `shared` lists for Eve are empty (`[]`). |
| **TC-03.5** | Parameter pollution / array ID injection | Eve calls `GET /api/documents/view?id=:eve_doc&id=:alice_doc` or JSON body override `{"owner_id": "eve_id"}`. | Server uses strictly the route param `:id` and authenticated `req.user.id`; `403 Forbidden`. |

---

### CAT-04: Immediate Revocation & Link Replay (`G2`, `G5`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-04.1** | Instant view revocation | Alice shares `doc_A` (`VIEW`) with Bob $\rightarrow$ Bob views (`200`) $\rightarrow$ Alice calls `POST /api/documents/:doc_A/revoke` for Bob $\rightarrow$ Bob immediately calls `/view`. | Bob's post-revoke request returns `403 Forbidden` within `< 50ms`; `SHARE_REVOKE` and `ACCESS_DENIED_REVOKED` logged. |
| **TC-04.2** | Direct download URL replay post-revoke | Alice shares `doc_A` (`DOWNLOAD`) with Bob $\rightarrow$ Bob copies exact download URL $\rightarrow$ Alice revokes Bob $\rightarrow$ Bob replays URL via `curl`. | `403 Forbidden`; zero file bytes transferred. |
| **TC-04.3** | Dashboard list update post-revoke | After revocation, Bob calls `GET /api/documents` (`Shared with me`). | `doc_A` is immediately removed from Bob's response payload. |
| **TC-04.4** | Selective multi-user revocation | Alice shares `doc_A` with Bob and Charlie. Alice revokes Bob only. | Bob gets `403 Forbidden`; Charlie continues receiving `200 OK`. |
| **TC-04.5** | Multi-session revocation | Bob logs in on Browser 1 and Browser 2. Alice revokes Bob. Both browsers request `/view`. | Both Browser 1 and Browser 2 receive `403 Forbidden` immediately. |
| **TC-04.6** | Re-grant after revocation | Alice revokes Bob (`403`), then shares `doc_A` with Bob again (`VIEW`). | Bob regains `/view` (`200 OK`); audit log shows full `GRANT -> REVOKE -> GRANT` sequence. |

---

### CAT-05: Granular Permission Enforcement (`G3`, `G5`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-05.1** | View-only user blocked from download | Alice shares `doc_A` with Bob at `VIEW` level. Bob calls `GET /api/documents/:doc_A/download`. | `403 Forbidden`; `ACCESS_DENIED` logged with reason `INSUFFICIENT_PERMISSION`. |
| **TC-05.2** | View-only response headers | Bob (`VIEW`) calls `GET /api/documents/:doc_A/view`. | `200 OK`; headers enforce `Content-Disposition: inline`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. |
| **TC-05.3** | Download-granted user allowed both | Alice shares `doc_A` with Bob at `DOWNLOAD` level. Bob calls `/view` and `/download`. | Both return `200 OK`; `/download` sets `Content-Disposition: attachment; filename="..."`. |
| **TC-05.4** | Live permission downgrade (`DOWNLOAD` $\rightarrow$ `VIEW`) | Bob starts with `DOWNLOAD` (`200` on `/download`). Alice updates Bob's permission to `VIEW`. Bob calls `/download`. | `/download` immediately returns `403 Forbidden`; `/view` continues returning `200 OK`. |
| **TC-05.5** | Invalid permission enum injection | Alice calls `POST /api/documents/:doc_A/share` with `{"permission": "ADMIN"}` or `{"permission": "OWNER"}`. | `400 Bad Request`; schema rejects any value outside `['VIEW', 'DOWNLOAD']`. |

---

### CAT-06: Owner-Only Control & Privilege Escalation (`G4`, `G5`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-06.1** | View-only user attempts to share | Bob (`VIEW`) calls `POST /api/documents/:doc_A/share` to invite Eve. | `403 Forbidden`; Eve receives no access. |
| **TC-06.2** | Download user attempts to reshare | Bob (`DOWNLOAD`) calls `POST /api/documents/:doc_A/share` to invite Eve. | `403 Forbidden`; only owner can grant access. |
| **TC-06.3** | Collaborator attempts to revoke another user | Bob (`DOWNLOAD`) calls `POST /api/documents/:doc_A/revoke` targeting Charlie. | `403 Forbidden`; Charlie's access remains intact. |
| **TC-06.4** | Non-owner attempts document deletion | Bob (`DOWNLOAD`) and Eve (outsider) call `DELETE /api/documents/:doc_A`. | `403 Forbidden`; document row and storage blob remain untouched. |
| **TC-06.5** | Owner deletes shared document | Alice calls `DELETE /api/documents/:doc_A` while Bob has active share. | `200`/`204`; storage blob deleted, `sharing_permissions` cleaned up, `DOCUMENT_DELETE` logged; Bob subsequently gets `404`/`403`. |
| **TC-06.6** | Self-share prevention | Alice calls `POST /api/documents/:doc_A/share` with her own email/ID. | `400 Bad Request` (owner already has implicit full rights). |

---

### CAT-07: Tamper-Evident Append-Only Audit Trail (`G5`)

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-07.1** | Complete 1-to-1 event trail | Perform: Login $\rightarrow$ Upload $\rightarrow$ Share $\rightarrow$ View $\rightarrow$ Download $\rightarrow$ Revoke $\rightarrow$ Denied Download. | Exactly 7 ordered entries exist for the session/document with non-null `actor_id`, `action`, `document_id`, `timestamp`, and `entry_hash`. |
| **TC-07.2** | No HTTP mutation endpoints | Send `PUT`, `PATCH`, `DELETE` to `/api/documents/:doc_A/audit` and `/api/audit/:seq_id`. | `404 Not Found` or `405 Method Not Allowed`. |
| **TC-07.3** | DB trigger blocks `UPDATE` | Connect as app DB user and run `UPDATE audit_logs SET action = 'VIEW' WHERE seq_id = 1;`. | PostgreSQL throws exception (`Audit logs are append-only and cannot be modified`). |
| **TC-07.4** | DB trigger blocks `DELETE` / `TRUNCATE` | Connect as app DB user and run `DELETE FROM audit_logs WHERE seq_id = 1;`. | PostgreSQL throws exception; row count remains unchanged. |
| **TC-07.5** | SHA-256 hash chain verification | Verify `entry_hash == SHA256(canonical_row_N + entry_hash_N-1)` across all rows. | 100% of rows pass cryptographic chain verification. |
| **TC-07.6** | Tamper detection on out-of-band edit | Temporarily disable trigger in test DB, alter 1 character in row #3's `actor_id`, run `GET /api/documents/:doc_A/audit/verify`. | API flags `chainValid: false` and identifies sequence `#3` as the broken link. |
| **TC-07.7** | Audit log read access control | Bob (`DOWNLOAD`) and Eve call `GET /api/documents/:doc_A/audit`. Alice (owner) and Admin call the same endpoint. | Bob & Eve receive `403 Forbidden`; Alice & Admin receive `200 OK` with full timeline. |

---

## 3. Security Hardening & Adversarial Test Cases (`CAT-08`)

### CAT-08: Input Validation, Injection & File Abuse

| Test ID | Scenario | Preconditions & Steps | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-08.1** | Path traversal in filename | Upload file named `../../../../etc/passwd` or `..\windows\system32\drivers\etc\hosts`. | Filename sanitized for display; storage key uses server-generated UUIDv4; zero filesystem traversal. |
| **TC-08.2** | Stored XSS in document title / filename | Upload file named `<img src=x onerror=alert(1)>.pdf`; render in My Documents and Audit Log. | Rendered as escaped plain text; no script execution. |
| **TC-08.3** | Malicious HTML/SVG upload execution | Upload `.html` or `.svg` containing `<script>fetch('/api/documents')</script>`; Bob opens `/view`. | Served with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`; script cannot access cookies or API. |
| **TC-08.4** | SQL injection in search & filters | Call `GET /api/documents?q=' OR 1=1 --` and `POST /api/auth/login` with `' OR '1'='1`. | Parameterized queries treat input as literal string; no unauthorized rows returned. |
| **TC-08.5** | CSRF protection on state mutations | Submit cross-origin form `POST` to `/api/documents/:id/share` without valid CSRF token / `SameSite=Strict` cookie. | Blocked (`403 Forbidden`); cookie not sent on cross-site request. |

---

## 4. Concurrency, Load, Stress & Resilience Test Cases (`CAT-09` to `CAT-11`)

### CAT-09: Concurrency & Race Conditions (`G2`, `G5`)

| Test ID | Scenario | Execution Method | Expected Result |
| :--- | :--- | :--- | :--- |
| **TC-09.1** | Concurrent Revoke vs. View/Download race | Fire 50 parallel requests: 49 `GET /download` by Bob + 1 `POST /revoke` by Alice at `t = 0ms`. | Every request processed after `revoke` transaction commits returns `403 Forbidden`; zero requests bypass check; audit count equals exact request count (`200`s + `403`s + `1` revoke). |
| **TC-09.2** | Concurrent audit log writes (hash-chain contention) | 50 authenticated users simultaneously perform `VIEW` and `DOWNLOAD` actions on shared documents. | All 50 audit entries are serialized cleanly (via DB sequence/advisory lock) with zero duplicate `prev_hash` forks and `100%` intact SHA-256 chain. |
| **TC-09.3** | Duplicate simultaneous share grants | Alice sends two identical `POST /share` requests for Bob at the exact same millisecond. | `UNIQUE(document_id, recipient_id)` constraint prevents duplicate permission rows; idempotent `200`/`201` response. |
| **TC-09.4** | Delete document during active download stream | Bob begins downloading a `25 MB` file while Alice calls `DELETE /api/documents/:id`. | Server either completes stream safely or aborts cleanly without unhandled process crash (`ENOTFOUND` / `ENOENT` caught); subsequent requests return `404`/`403`. |

---

### CAT-10: Load, Stress, Spike & Soak Testing

*Recommended Tooling:* `k6` or `Artillery` running against the deployed staging/production stack with realistic file sizes (`100 KB`, `2 MB`, `20 MB`).

| Test ID | Test Type | Workload Profile | Pass / Fail SLA Thresholds |
| :--- | :--- | :--- | :--- |
| **TC-10.1** | **Baseline Load Test** (Normal traffic) | **50 concurrent virtual users (VUs)** for **10 minutes**: 50% list documents, 25% view document, 15% download, 5% upload (`1 MB`), 5% share/revoke. | • `p95` API latency `< 200 ms`<br>• `p99` API latency `< 450 ms`<br>• Error rate (`5xx`) = `0.00%`<br>• `100%` audit trail completeness (events sent == rows in `audit_logs`) |
| **TC-10.2** | **Spike Test** (Sudden burst) | Ramp from **10 VUs $\rightarrow$ 300 VUs in 15 seconds**, hold for 2 minutes, ramp back down to 10 VUs. | • Zero `502`/`504` gateway crashes<br>• Rate limiter gracefully throttles excess requests with `429 Too Many Requests` without failing open<br>• Recovery to `< 200 ms` latency within `30s` of spike end |
| **TC-10.3** | **Stress Test** (Breaking point discovery) | Step up **+50 VUs every 2 minutes** up to **500 VUs** performing mixed read/write/audit operations until saturation. | • Identify maximum sustainable RPS<br>• **Critical Security Invariant:** Even at 100% CPU/DB saturation, **zero unauthorized (`G1–G4`) requests succeed** (system must fail closed with `503`/`429`, never bypass auth) |
| **TC-10.4** | **Large-File Streaming Stress** | **40 concurrent VUs** downloading `25 MB` files simultaneously. | • Server uses `fs.createReadStream` / chunked streaming (not buffering whole files in RAM)<br>• Node/Python heap memory stays bounded (`< 512 MB`) with zero OOM crashes |
| **TC-10.5** | **Soak / Endurance Test** | **30 concurrent VUs** sustained continuously for **2 hours** with periodic uploads, shares, revocations, and audit chain verifications. | • Zero memory leaks or unclosed file descriptors (`EMFILE`)<br>• PostgreSQL connection pool remains stable<br>• Full audit SHA-256 hash chain verifies `true` at end of 2-hour run |

---

### CAT-11: Resilience, Fail-Closed & Fault Injection (`G1`, `G5`)

| Test ID | Scenario | Fault Injected | Expected Result (Fail-Closed) |
| :--- | :--- | :--- | :--- |
| **TC-11.1** | Audit log write failure blocks file access | Simulate DB constraint/disk failure during `audit_logs` `INSERT` while Bob requests `/download`. | **Fail-Closed (`G5`):** Download is aborted (`500 Internal Server Error`) and zero file bytes are sent—no unlogged document access can ever occur. |
| **TC-11.2** | Storage file missing on disk | Manually remove blob from storage folder while DB metadata exists; authorized user requests `/view`. | Clean `404 Not Found` or `500` error without leaking internal server filesystem paths in JSON error. |
| **TC-11.3** | Database connection drop | Temporarily pause PostgreSQL for `5 seconds` during active requests, then resume. | Requests fail closed (`503 Service Unavailable`) during outage; app reconnects automatically via connection pool once DB recovers. |
| **TC-11.4** | Server restart persistence | Upload document, share with Bob, revoke Charlie $\rightarrow$ restart application server container $\rightarrow$ verify permissions and audit trail. | All sessions, permissions, revocations, files, and audit logs persist intact across restarts. |

---

## 5. End-to-End Browser & UI Security Tests (`CAT-12`)

### CAT-12: Playwright E2E Verification (`G1–G5`)

| Test ID | Scenario | Browser Automation Steps | Expected UI & Network Result |
| :--- | :--- | :--- | :--- |
| **TC-12.1** | Client storage cleanliness | Log in as Alice, upload and view documents; inspect `localStorage`, `sessionStorage`, and `document.cookie` via Playwright. | `localStorage` and `sessionStorage` contain zero tokens/secrets; session cookie is invisible to `document.cookie` (`HttpOnly`). |
| **TC-12.2** | View-only UI vs. API parity | Log in as Bob (`VIEW`), open `/documents/:id/view`. Verify Download button is disabled, then execute `fetch('/api/documents/:id/download')` in browser console. | UI disables button AND console `fetch` receives `403 Forbidden`. |
| **TC-12.3** | Live revocation UX flow | Context A (Alice) revokes Context B (Bob) while Bob is viewing the document; Bob refreshes or clicks next page. | Context B immediately transitions to the **Access revoked** (`403 Forbidden`) screen. |
| **TC-12.4** | Audit log UI immutability | Log in as Alice, open Audit Log drawer; assert DOM contains zero `<button>` or `<input>` elements for editing or deleting rows. | Audit table is strictly read-only and displays the **Chain Verified** badge. |

---

## 6. Recommended Execution Commands

```bash
# 1. Run functional & hard-gate security integration suite (CAT-01 to CAT-09)
npm run test:security

# 2. Run Playwright E2E browser security suite (CAT-12)
npm run test:e2e

# 3. Run k6 baseline load & revocation spike tests (CAT-10)
k6 run tests/load/baseline_and_spike.js
```