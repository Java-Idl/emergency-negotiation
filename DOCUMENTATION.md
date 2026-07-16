# Emergency Resource Reallocation Network — Developer Manual & API Guide

This document provides a comprehensive overview of the system architecture, complete API endpoints, and a detailed audit of allowed security trade-offs in this development build.

---

## 1. System Architecture

The application is built as a serverless micro-agent system designed for low latency, local consistency, and high visibility:

```mermaid
graph TD
    Client[Web Browser Client] -->|HTTP REST / Static Assets| Worker[Cloudflare Worker Gateway]
    Worker -->|Audit Logs & Session Auth| D1[(Cloudflare D1 Database)]
    Worker -->|Negotiation State & SQL Queries| DO[SQLite-backed Durable Object]
    DO -->|Dynamic weights & preemption triage| Gemini[Gemini 1.5 Flash API]
```

- **Cloudflare Worker (Gateway)**: Serves static UI files and handles session routing, CORS negotiation, and user authentication checks.
- **SQLite-backed Durable Object**: Acts as the single-point-of-consistency Coordinator. It maintains all resource portfolios, active requests, round-by-round bids, and preemption logs in local SQLite storage (`ctx.storage.sql`).
- **Cloudflare D1 Database**: Handles cold user accounts and transactional audit logs.
- **Gemini 1.5 Flash (Active Loops)**: Dynamically synthesizes bidding weights, mediates triage preemption conflicts, and generates natural-language justification logs.

---

## 2. API Endpoint Directory

All mutating endpoints require an active session cookie with the `admin` (Orchestrator) role.

### 🔑 Authentication Routes

#### `POST /api/auth/login`
Authenticates a user and sets a secure HTTP-Only session cookie.
- **Headers**: `Content-Type: application/json`
- **Request Body**:
  ```json
  {
    "username": "admin",
    "password": "your-password"
  }
  ```
- **Response (200 OK)**:
  ```json
  {
    "success": true,
    "user": {
      "username": "admin",
      "role": "admin"
    }
  }
  ```
- **Response (401 Unauthorized)**:
  ```json
  { "error": "Invalid credentials" }
  ```

#### `GET /api/auth/logout`
Clears the session cookie, logging the user out.
- **Response (200 OK)**:
  ```json
  { "success": true }
  ```

#### `GET /api/auth/me`
Retrieves details of the currently logged-in user.
- **Response (200 OK - Logged In)**:
  ```json
  {
    "user": {
      "username": "admin",
      "role": "admin"
    }
  }
  ```
- **Response (200 OK - Guest/Visitor)**:
  ```json
  {
    "user": {
      "username": "guest",
      "role": "viewer"
    }
  }
  ```

---

### 📊 State & Audit Routes

#### `GET /api/state`
Retrieves the complete active system state across all tables and D1 audit logs.
- **Response (200 OK)**:
  ```json
  {
    "resources": [
      { "id": "OR-01", "type": "Operating Room", "subtype": "OR", "name": "Surgical Suite 1", "capacity": 100, "status": "STANDBY", "location": "Floor 2", "dependencies_json": "[\"Staff:Surgeon\"]", "allocated_to": null }
    ],
    "requests": [],
    "bids": [],
    "decisions": [],
    "negotiation_rounds": [],
    "env": { "scenario_context": "Standard Operations", "weights": "{...}" },
    "auditLogs": [
      { "id": "AUD-123456", "user_id": "admin", "action": "SCENARIO_CHANGE", "target": "Winter Blizzard", "timestamp": 1784186407336 }
    ]
  }
  ```

#### `GET /api/explain`
Retrieves or synthesizes the Gemini explanation narrative for a specific decision.
- **Query Parameters**: `decisionId` (string, required)
- **Response (200 OK)**:
  ```json
  {
    "explanation": "OR-01 was allocated to REQ-4819. Round 1 candidate ICU-01 was bypassed due to staffing shortages."
  }
  ```

---

### 🚨 Orchestrator / Command Routes (Admin Role Required)

#### `POST /api/queue/add`
Appends a new emergency request to the queue in `PENDING` state.
- **Request Body**:
  ```json
  {
    "type": "Trauma",
    "urgency": 90
  }
  ```
- **Response (200 OK)**:
  ```json
  {
    "success": true,
    "requestId": "REQ-4819"
  }
  ```

#### `POST /api/queue/negotiate`
Triggers negotiation and resource allocation for a queued pending request.
- **Request Body**:
  ```json
  {
    "requestId": "REQ-4819"
  }
  ```
- **Response (200 OK)**:
  ```json
  {
    "success": true,
    "requestId": "REQ-4819",
    "decisionId": "DEC-9102",
    "winning_resource_id": "OR-01",
    "round_num": 2,
    "preemptions": []
  }
  ```

#### `POST /api/negotiate`
Creates an emergency request and immediately executes the negotiation sequence.
- **Request Body**:
  ```json
  {
    "type": "ICU Bed",
    "urgency": 85
  }
  ```
- **Response (200 OK)**: Same schema as `/api/queue/negotiate`.

#### `POST /api/queue/release`
Releases allocated resources and marks a locked request as `RESOLVED`.
- **Request Body**:
  ```json
  {
    "requestId": "REQ-4819"
  }
  ```
- **Response (200 OK)**:
  ```json
  { "success": true }
  ```

#### `POST /api/scenario`
Updates the global environmental scenario context.
- **Request Body**:
  ```json
  {
    "scenario": "Epidemic Outbreak - Staff Shortage"
  }
  ```
- **Response (200 OK)**:
  ```json
  { "success": true }
  ```

#### `POST /api/resource/add`
Registers a new autonomous resource agent.
- **Request Body**:
  ```json
  {
    "id": "OR-03",
    "type": "Operating Room",
    "subtype": "OR",
    "name": "Surgical Suite 3",
    "location": "Floor 2",
    "status": "STANDBY",
    "dependencies_json": "[\"Staff:Surgeon\"]"
  }
  ```
- **Response (200 OK)**:
  ```json
  { "success": true }
  ```

#### `POST /api/reset`
Resets the scenario database, clears requests, and re-seeds baseline resources.
- **Response (200 OK)**:
  ```json
  { "success": true }
  ```

---

## 3. Allowed Security Flaws (Development Build Audit)

As a development prototype, several security protocols have been intentionally simplified to facilitate local testing and debugging. **These flaws must be hardened prior to staging or production release.**

### 🚨 Critical Vulnerability Log

| Vulnerability Type | Description & Dev Implementation | Staging/Production Remedy |
| :--- | :--- | :--- |
| **Primary Resource Double-Allocation (SL-1 Critical)** | ✅ Fixed: the winning (primary) resource now passes the same occupancy/preemption check as its dependencies before being locked. An occupied resource can only be taken by a strictly higher-urgency request (with Gemini mediation in the near-tie band); the displaced request is released to `PREEMPTED` and its resources freed, preserving the at-most-one-owner invariant. | — |
| **Plaintext Local Secrets** | Local Gemini API keys are stored in plaintext in the `.dev.vars` file in the project root. | Transition to secret binding variables managed in encrypted environments (e.g. `wrangler secret put`). |
| **Weak Session Token Signing** | ✅ Fixed: there is no fallback secret. The Worker fails closed (HTTP 500) unless `env.SECRET` is configured. | Set a random, unique key via `wrangler secret put SECRET`. |
| **Login Brute Force** | ✅ Fixed: `/api/auth/login` locks a client IP for 15 min after 5 failures in a rolling 15-min window (HTTP 429 + `Retry-After`); failed and blocked attempts are now audited. | — |
| **Gemini Key in URL** | ✅ Fixed: the API key is sent in the `x-goog-api-key` header on all three call sites, never in the request URL (which leaks into logs). | — |
| **LLM Prompt Injection** | ✅ Fixed: untrusted scenario/type text is sanitized and fenced as data in prompts; synthesized weights are strictly bounds-checked; the numeric urgency comparison is authoritative over the model's preempt/deny output. | — |
| **No Rate Limiting (Gemini cost)** | The paid Gemini generation in `/api/explain` now requires a session, but there is still no per-user throttle on repeated negotiations. | Add Cloudflare Rate Limiting rules to cap negotiation/explain frequency per user. |
| **Weak Password Hashing** | ✅ Fixed: passwords are hashed with PBKDF2-SHA256 (100k iterations) and a per-user random salt, verified in constant time. Stored as `pbkdf2$<iter>$<salt>$<hash>`. | — |
| **Stored XSS in Frontend** | ✅ Fixed: all untrusted values (resource names, request types, audit targets) are escaped via `escapeHtml()` before HTML interpolation; a Content-Security-Policy and `X-Content-Type-Options`/`X-Frame-Options`/`Referrer-Policy` headers are sent with all assets. | Add a build step to drop the CDN Tailwind so `script-src` can remove `'unsafe-inline'`/`'unsafe-eval'`. |
| **Broad CORS Settings** | ✅ Fixed: `Access-Control-Allow-Origin` is echoed only for an allowlist (same-origin + localhost dev); wildcard is never combined with credentials. | — |
| **Unauthenticated Data Exposure** | ✅ Fixed: audit logs in `/api/state` are returned only to an authenticated admin; the paid Gemini path in `/api/explain` requires a session (anonymous callers get the cached baseline). | — |
| **Session Revocation & Cookie Flags** | ✅ Fixed: session cookie is now `Secure`; sessions carry a server-side revocation timestamp so logout/compromise invalidates existing tokens, and the current role is re-read from D1 on every request (constant-time signature check). | — |
| **Predictable Resource IDs** | ✅ Fixed: request/bid/decision/round/audit IDs use 96-bit CSPRNG values (`crypto.getRandomValues`) instead of a 4-digit `Math.random()`. | — |
| **Missing Input Validation** | ✅ Fixed: all mutating endpoints validate types, urgency range (0–100), scenario length, and the resource payload (status enum + dependencies array) before use. | — |
| **Audit Log Tampering** | ✅ Fixed: `/api/reset` no longer deletes the audit log; the trail is append-only and the reset itself is recorded. | — |
| **Missing API Security Headers** | ✅ Fixed: API JSON responses send `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, and `Cache-Control: no-store` (static assets already carried CSP + framing headers). | — |
| **Verbose Error Leakage** | ✅ Fixed: endpoints return generic error messages; internal details are logged server-side only. | — |
| **Lack of CSRF Protection** | ✅ Fixed: state-changing POSTs are rejected (403) when they carry a cross-origin `Origin` header; same-origin and non-browser requests pass, backed by `SameSite=Lax` cookies. | — |
| **Logout via GET** | ✅ Fixed: `/api/auth/logout` is now POST-only (state-changing + audited). | — |
| **Destructive Schema-Drift Handling** | ✅ Fixed: the Durable Object now migrates additively with `ALTER TABLE ADD COLUMN` instead of dropping tables, so schema drift no longer erases live allocation data. | — |
| **Read-All Database Explorer** | The UI contains a raw DB Explorer showing all tables. | Limit access to the Explorer to super-administrators, and sanitize sensitive user tables before outputting. |
