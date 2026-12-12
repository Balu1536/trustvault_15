# TrustVault — Complete Project Guide

## 1. What is TrustVault & Where is it Used?
**TrustVault** is a secure, zero-trust confidential document-sharing web application.  
Unlike normal file-sharing apps where anyone with a link can view or download a file, TrustVault enforces **every security rule on the server** in real time.

### Common Use Cases
- Sharing confidential company files (board decks, contracts, financial reports, HR records) with specific colleagues.
- Giving someone **View Only** access without letting them download the file.
- **Instantly revoking** access so a previously working link stops working immediately.
- Keeping an uneditable, tamper-evident **Audit Log** for compliance and security reviews.

---

## 2. Tech Stack Used

| Layer | Technology | Why It Is Used |
| :--- | :--- | :--- |
| **Frontend (UI)** | React 18, TypeScript, Tailwind CSS, Vite, React Router, Lucide Icons | Clean, fast, minimal SaaS interface (inspired by Linear/Stripe). |
| **Backend (API)** | Node.js 22, Express, TypeScript | Handles authentication, file uploads/streaming, and permission checks. |
| **Validation & Security** | `zod`, `bcryptjs`, `helmet`, `cors`, `cookie-parser`, `express-rate-limit`, `multer` | Input validation, password hashing, security headers, cookies, rate limiting, and file uploads. |
| **Database** | PostgreSQL 17/19 (`pg`) | Stores users, server-side sessions, document metadata, share permissions, and audit logs. |
| **File Storage** | Local isolated private folder (`backend/private_storage`) | Files are stored outside the public web folder so no one can open them directly by URL. |
| **Containerization** | Docker, Docker Compose, Nginx | Packages PostgreSQL, Backend, Storage, and Frontend into one easy-to-run setup. |
| **Testing** | Node.js Test Runner (`node --test`), `supertest`, Playwright | Automated security, concurrency, database trigger, and browser E2E tests. |

---

## 3. How the Application Flow Works (Step-by-Step)

1. **Register & Sign In (`/login`)**
   - User enters email and password (minimum 12 characters to register).
   - Server hashes the password using `bcryptjs`, creates a random 64-char `session_id` in PostgreSQL (`sessions` table), and sends it as an `HttpOnly; Secure; SameSite=Strict` cookie.
   - Nothing is stored in `localStorage` or `sessionStorage`.

2. **Upload a Document (`/documents`)**
   - Owner uploads a file.
   - Server cleans the filename (to block `../` path traversal), generates a random UUIDv4 document ID and storage key, calculates a SHA-256 checksum, and saves the file into `backend/private_storage/`.
   - The file is **Private** by default (`owner_id` is locked to the uploader).

3. **Share with a Colleague (Share Drawer)**
   - Only the document owner can share.
   - Owner enters a colleague's email and picks **View Only** (`VIEW`) or **Download** (`DOWNLOAD`).
   - Server saves this rule in `sharing_permissions` and writes a `SHARE_GRANT` audit entry.

4. **View vs. Download (`/documents/:id/view`)**
   - **View Only (`VIEW`):** Recipient can open `/api/documents/:id/view` (`Content-Disposition: inline`). The UI disables the Download button, and if they try calling `/api/documents/:id/download` directly, the server blocks it with `403 Forbidden`.
   - **Download (`DOWNLOAD`):** Recipient can both view and download (`/api/documents/:id/download` with `Content-Disposition: attachment`).

5. **Instant Revocation**
   - When the owner clicks **Revoke**, the server immediately deletes the row in `sharing_permissions` and logs `SHARE_REVOKE`.
   - If the colleague refreshes or tries the old link even milliseconds later, the server returns `403 Forbidden` and the UI shows the **Access revoked** screen.

6. **Tamper-Evident Audit Log**
   - Every action (`USER_LOGIN`, `DOCUMENT_UPLOAD`, `SHARE_GRANT`, `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, `SHARE_REVOKE`, `ACCESS_DENIED`, etc.) writes one row to `audit_logs`.
   - Each row's `entry_hash` is a `SHA-256` hash of its own data + the previous row's `entry_hash`.
   - PostgreSQL triggers block any `UPDATE`, `DELETE`, or `TRUNCATE` on `audit_logs`.

---

## 4. Project Files & Modules Explained

### Root Files
- `package.json`: Workspace scripts (`dev:backend`, `dev:frontend`, `migrate`, `test:security`, `test:e2e`) and `rollup` WASM override.
- `docker-compose.yml`: Runs `postgres`, `backend`, and `frontend` together with persistent volumes (`trustvault_pgdata` and `trustvault_storage`).
- `.env.example`: Sample environment variables for Docker.
- `README.md`: Quick-start setup and run commands.
- `THREATS.md`: Maps security threats (IDOR, path traversal, privilege escalation, log tampering) to code defenses and test IDs.
- `PROMPTS.md`: Honest log of bugs and edge cases found and fixed during development.

### Backend (`backend/`)
- `migrations/001_initial_schema.sql`: Creates all 5 PostgreSQL tables (`users`, `sessions`, `documents`, `sharing_permissions`, `audit_logs`) and append-only / immutable-owner database triggers.
- `src/config.ts`: Loads environment settings (DB URL, port, storage folder, max upload size, cookie flags).
- `src/db/pool.ts`: PostgreSQL connection pool.
- `src/db/migrate.ts`: Runs SQL migrations safely on startup or via `npm run migrate`.
- `src/storage/StorageManager.ts`: Saves, streams, hashes (SHA-256), and deletes files in `private_storage/` with path-traversal protection.
- `src/services/AuditLogger.ts`: Appends hash-chained audit logs using PostgreSQL advisory locks (`pg_advisory_xact_lock`) and verifies chain integrity (`verifyChainIntegrity()`).
- `src/services/AuthService.ts`: Handles user registration, login, password verification, session creation, validation, and logout.
- `src/services/AccessControlEngine.ts`: Central security brain—checks live database ownership and permissions for every view, download, share, revoke, delete, and audit request.
- `src/services/DocumentService.ts`: Business logic for uploading, listing (`owned` / `shared`), sharing, revoking, and deleting documents.
- `src/middleware/auth.ts`: `requireAuth` middleware that checks the `tv_session` cookie on every protected route.
- `src/middleware/errorHandler.ts`: Cleanly handles validation, upload size (`413`), DB outage (`503`), and unexpected errors without leaking file paths.
- `src/routes/auth.ts`: `/api/auth/register`, `/login`, `/logout`, `/me`.
- `src/routes/documents.ts`: `/api/documents` endpoints (list, upload, metadata, `/view`, `/download`, `/shares`, `/share`, `/revoke`, `DELETE`, `/audit`, `/audit/verify`).
- `src/app.ts` & `src/server.ts`: Express app setup (Helmet, CORS, rate limiter, routes) and server entry point.
- `tests/milestone1_audit.test.ts` & `tests/security_suite.test.ts`: 26 automated tests covering auth, IDOR, revocation, permissions, DB triggers, concurrency, and fail-closed behavior.
- `Dockerfile` & `.dockerignore`: Builds the backend container as a non-root `node` user with persistent `/app/private_storage`.

### Frontend (`frontend/`)
- `src/api/client.ts`: `apiFetch` helper sending cookies (`credentials: 'include'`) and triggering the global `403` handler.
- `src/components/Global403Interceptor.tsx`: Catches `403 Forbidden` responses and shows the **Access revoked** screen.
- `src/components/PermissionPill.tsx`: Displays `Private`, `View only`, `Download allowed`, and `Shared` badges.
- `src/components/ShareAndAuditDrawer.tsx`: Slide-over drawer for inviting/revoking colleagues and viewing the read-only SHA-256 audit log with the **Chain Verified** badge.
- `src/pages/Login.tsx`: Sign-in & registration screen.
- `src/pages/MyDocuments.tsx`: Dashboard with **Owned by me** and **Shared with me** tabs, search filter, upload button, and row actions.
- `src/pages/DocumentViewer.tsx`: Document reader with disabled download button for view-only users.
- `src/pages/AccessRevoked403.tsx`: Clean `403` empty state screen.
- `tests/e2e.spec.ts`: Playwright browser E2E test verifying storage cleanliness, disabled download parity, live revocation, and read-only audit UI.
- `Dockerfile`, `nginx.conf`, `.dockerignore`: Serves the built React app via Nginx and proxies `/api/` to the backend.

---

## 5. How to Install & Run

### Option A: Using Docker (Recommended)
Make sure **Docker Desktop** is running, then run:
```powershell
docker compose up --build -d
```
Open **http://localhost:8080**.
- Stop containers: `docker compose down`
- Stop and wipe DB + stored files: `docker compose down -v`

### Option B: Local Development (Without Docker)
1. Install dependencies:
   ```powershell
   npm install
   ```
2. Run database migrations (requires PostgreSQL running on `localhost:5432`):
   ```powershell
   npm run migrate
   ```
3. Start Backend and Frontend in two terminals:
   ```powershell
   npm run dev:backend
   npm run dev:frontend
   ```
   Open **http://localhost:5173**.

### Running Automated Tests
```powershell
npm run test:security   # 26 backend security & concurrency tests
npm run test:e2e        # Playwright browser E2E tests
```

---

## 6. Problems We Solved During Development

1. **PostgreSQL `JSONB` Key-Order Drift in Audit Hashing:**
   - *Problem:* PostgreSQL `JSONB` reorders JSON keys internally, which could break SHA-256 hash verification when reading rows back.
   - *Solution:* Built a recursive `canonicalize()` function in `AuditLogger.ts` that sorts all JSON keys alphabetically before hashing on both insert and verification.

2. **Concurrent Audit Log Writes (Race Condition):**
   - *Problem:* If 50 users view/download files at the exact same millisecond, two transactions could read the same `prev_hash` and fork the hash chain.
   - *Solution:* Used `pg_advisory_xact_lock` inside `AuditLogger.log()` so concurrent writes wait in line and form one unbroken chain.

3. **Safe File Streaming When Deleted Mid-Download:**
   - *Problem:* If an owner deletes a file while someone is downloading it, `fs.createReadStream` can throw `ENOENT` and crash the server.
   - *Solution:* Added stream `error` and response `close` handlers in `routes/documents.ts` to clean up streams safely without crashing or leaking server folder paths.

4. **Windows Application Control Blocking Native `.node` Binaries:**
   - *Problem:* Windows blocked `rollup.win32-x64-msvc.node`, stopping `vitest` and `vite build`.
   - *Solution:* Switched backend tests to Node 22's built-in `node --test` runner with `tsx`, and added a root `overrides` mapping `rollup` to `@rollup/wasm-node` so Vite builds cleanly.

5. **Playwright E2E Button & Refresh Timing:**
   - *Problem:* `getByRole('button', { name: 'Share' })` accidentally matched `"Shared with me (0)"`, and Bob's open tab needed a reload to fetch newly shared files.
   - *Solution:* Used `{ name: 'Share', exact: true }` and reloaded Bob's page before checking the shared tab.
