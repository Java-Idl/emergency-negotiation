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

#### `POST /api/auth/logout`
Clears the session cookie and revokes the user's active sessions server-side. POST-only (state-changing + audited).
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

## 3. Security Posture

Security hardening for this build (auth, session revocation, brute-force lockout,
CORS allowlist, CSRF origin checks, prompt-injection fencing, input validation,
rate limiting, security headers, XSS output escaping) is implemented in
`src/index.js` and `public/index.html`.

The detailed audit log of findings and remediations is maintained internally in
`SECURITY-NOTES.md` (not distributed with the repository).
