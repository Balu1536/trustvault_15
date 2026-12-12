# Development & Security Engineering Log (`PROMPTS.md`)

An honest log of subtle bugs, environment constraints, and security edge cases caught and fixed during the build of TrustVault.

1. **PostgreSQL `JSONB` Key-Order Drift in SHA-256 Audit Hash Verification (`AuditLogger.ts`)**
   - *Issue:* PostgreSQL `JSONB` normalizes object key ordering and strips whitespace upon storage. Hashing `JSON.stringify(details)` at insert time and re-hashing `JSON.stringify(row.details_json)` during `verifyChainIntegrity()` would fail verification whenever keys were not inserted in PostgreSQL's internal order.
   - *Fix:* Added a recursive `canonicalize()` helper in `backend/src/services/AuditLogger.ts` that sorts all object keys lexicographically before computing `SHA-256` on both `log()` and `verifyChainIntegrity()`, and passed an explicit millisecond-precision `Date` to `created_at` so timestamp ISO strings match bit-for-bit.

2. **`Secure` Cookie Handling in HTTP Integration Tests (`security_suite.test.ts`)**
   - *Issue:* `Set-Cookie` enforces `HttpOnly; Secure; SameSite=Strict` (`TC-01.3`), which caused `supertest.agent(app)` over plain `http://127.0.0.1` to withhold the cookie on subsequent requests (returning `401`).
   - *Fix:* Kept `Secure` enabled in `backend/src/routes/auth.ts` and updated the test harness helper `loginAgent()` in `backend/tests/security_suite.test.ts` to forward the captured `tv_session` cookie explicitly, preserving production cookie hardening while testing all endpoints end-to-end.

3. **Windows Application Control Policy Blocking Native `.node` Addons (`vitest` / `rollup`)**
   - *Issue:* Windows Application Control blocked loading `@rollup/rollup-win32-x64-msvc.node`, crashing both `vitest` and `vite build`.
   - *Fix:* Used Node.js 22's built-in test runner (`node --import tsx --test`) for the backend security/concurrency suite and added a root `package.json` `overrides` entry mapping `rollup` to `@rollup/wasm-node` so Vite builds and runs cleanly without native `.node` binaries.

4. **Safe Stream Cleanup During Concurrent Delete (`routes/documents.ts`)**
   - *Issue:* Deleting a document while a download stream is active (`TC-09.4`) or requesting a missing blob (`TC-11.2`) can emit `ENOENT` on `fs.ReadStream` and crash an unhandled Node process.
   - *Fix:* Attached explicit `stream.on('error')` and `res.on('close')` handlers in `/view` and `/download` to destroy streams cleanly and return `404` without exposing `config.storageDir` filesystem paths.
