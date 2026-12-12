# TrustVault — Zero-Trust Confidential Document Sharing

TrustVault is a server-enforced, zero-trust confidential document-sharing application implementing hard-gate security guarantees (`G1–G5`):
- **G1:** Non-public isolated storage (`backend/private_storage`), UUIDv4 document IDs, stateful `HttpOnly; Secure; SameSite=Strict` session cookies.
- **G2:** Synchronous live PostgreSQL permission checks on every request with instant revocation.
- **G3:** Explicit `VIEW` vs `DOWNLOAD` enum enforced on separate `/view` (`inline`, `nosniff`, `no-store`, `CSP sandbox`) and `/download` (`attachment`) endpoints.
- **G4:** Immutable `owner_id` bound at upload and enforced at both API and PostgreSQL trigger levels.
- **G5:** Append-only `audit_logs` protected by PostgreSQL `BEFORE UPDATE OR DELETE OR TRUNCATE` triggers and serialized SHA-256 hash chaining (`pg_advisory_xact_lock`).

## Quick Start

### Option A: One-Command Docker Setup (Recommended)
Includes PostgreSQL, the TrustVault backend (with automatic migrations), persistent private document storage (`trustvault_storage` volume), and the Nginx-served React frontend:

```bash
docker compose up --build -d
```

Then open **http://localhost:8080**.

To stop without deleting database or uploaded document storage:
```bash
docker compose down
```

To reset everything (including database and stored files):
```bash
docker compose down -v
```

*(Optional)* Copy `.env.example` to `.env` to customize ports, database credentials, or set `COOKIE_SECURE=true` behind HTTPS.

### Option B: Local Development Setup

### 1. Prerequisites
- Node.js 22+
- PostgreSQL 15+ (running on `localhost:5432`)

### 2. Install Dependencies
```bash
npm install
```

### 3. Database Setup & Migrations
Create the `trustvault` and `trustvault_test` databases, then run:
```bash
npm run migrate
```
*(Optional)* Configure `backend/.env` using `DATABASE_URL=postgresql://postgres:postgres@localhost:5432/trustvault`.

### 4. Run Development Servers
In two terminals:
```bash
npm run dev:backend   # http://localhost:4000
npm run dev:frontend  # http://localhost:5173
```

### 5. Run Automated Security & E2E Tests
```bash
# Backend G1-G5 security, IDOR, trigger, concurrency & fault-injection tests
npm run test:security

# Frontend Playwright E2E browser security tests (with backend + frontend running)
npm run test:e2e

# k6 load, spike, stress & soak tests (with backend running and k6 installed)
k6 run tests/load/baseline_and_spike.js
k6 run -e SCENARIO=stress tests/load/baseline_and_spike.js
```
