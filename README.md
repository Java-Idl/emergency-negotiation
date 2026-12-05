# Emergency Resource Reallocation Network

An interactive, multi-agent negotiation system that lets hospital administrators rapidly, ethically, and transparently reallocate critical resources (beds, ventilators, medical staff) during emergencies. It runs on **Cloudflare Workers** with a **SQLite-backed Durable Object** for strongly-consistent negotiation state and **Cloudflare D1** for cold data (users and audit logs).

> **Agents & AI IDEs:** to build and run locally, jump straight to [Quickstart](#quickstart-local-dev). It works with **zero configuration** — no API key and no Cloudflare account required.

## Tech stack

- **Runtime:** Cloudflare Workers (module worker, plain JavaScript — no bundler/framework)
- **Tooling:** [Wrangler](https://developers.cloudflare.com/workers/wrangler/) `^3.57`
- **State:** SQLite-backed Durable Object (`NegotiationCoordinator`) for negotiation logic
- **Cold storage:** Cloudflare D1 (users, audit logs)
- **UI:** single static file (`public/index.html`), vanilla JS
- **Optional LLM:** Google Gemini 1.5 Flash (falls back to deterministic rules when absent)

## Prerequisites

- **Node.js 18+** and **npm** (Wrangler 3 requires Node 18 or newer)
- A **Cloudflare account** — only needed to `deploy` to the cloud; **not** required for local development
- A **Gemini API key** — optional; enables the LLM decision loops

## Quickstart (local dev)

Run these from the project root:

```bash
npm install
```

```bash
cp .dev.vars.example .dev.vars
```

Edit `.dev.vars` and set `SECRET` (any long random string, e.g. `openssl rand -hex 32`) and `ADMIN_PASSWORD` (your choice of admin password). Both are required — the Worker refuses requests without `SECRET`.

```bash
npm run seed:local
```

```bash
npm run dev
```

Then open **http://localhost:8787** and log in as **`admin`** with the `ADMIN_PASSWORD` you set.

- `npm run seed:local` creates the `users` and `audit_log` tables in the local D1 database. No credentials are seeded; the `admin` account is bootstrapped on first request from `ADMIN_PASSWORD`.
- `npm run dev` starts Wrangler's local dev server (local SQLite simulation for both D1 and the Durable Object).
- No `GEMINI_API_KEY` and no Cloudflare login are needed for local dev — the app runs fully offline using deterministic negotiation rules.

## Optional: enable the Gemini LLM loops

Edit `.dev.vars` and set:

```env
GEMINI_API_KEY="your-gemini-api-key"
```

Wrangler loads `.dev.vars` automatically on `npm run dev`. If the key is missing, the coordinator automatically falls back to deterministic rules — nothing breaks.

## Project structure

```
.
├── src/index.js        # Worker gateway (fetch handler) + NegotiationCoordinator Durable Object
├── public/index.html   # Single-file web UI (dashboard, network canvas, queue board)
├── schema.sql          # D1 cold-data schema (users, audit_log)
├── wrangler.toml       # Worker config: D1, Durable Object, and assets bindings
├── package.json        # npm scripts
├── .dev.vars.example   # Template for local secrets (SECRET, ADMIN_PASSWORD, GEMINI_API_KEY)
├── DOCUMENTATION.md    # Full API reference + dev-build security audit
└── README.md
```

## npm scripts

| Script | Command | Purpose |
| :--- | :--- | :--- |
| `dev` | `wrangler dev` | Start the local dev server at `http://localhost:8787`. |
| `seed:local` | `wrangler d1 execute emergency_db --local --file=schema.sql` | Seed the **local** D1 database. |
| `seed:remote` | `wrangler d1 execute emergency_db --remote --file=schema.sql` | Seed the **remote** D1 database (needs Cloudflare auth). |
| `seed` | both of the above | Seed local and remote in one command. |
| `deploy` | `wrangler deploy` | Deploy the Worker to Cloudflare. |

## Architecture (brief)

**Group Agent coalition.** Hospital resources are grouped into 5 core group agents arranged around a central Emergency Hub: Operating Room (`group_or`), ICU Bed (`group_icu`), Staff (`group_staff`), Equipment (`group_equipment`), and ER Facility (`group_er`). Each node reports `STANDBY`, `PARTIAL (X/N)`, or `EXHAUSTED` based on live database state.

**Negotiation loop.** When an emergency is staged, the Emergency Hub runs negotiation rounds:
- **Round 1 (Bidding):** each relevant resource computes a bid score:
  `Score = (Urgency/100) × w_urgency × 10 + Availability × w_avail × 10 + (1/Distance) × w_dist × 10`
- **Round 2 (Dependency resolution):** the top bidder tests operational dependencies (surgeon, anesthesiology, ventilator, …).
- **Preemption / bypass:** if a dependency is occupied, the system attempts ethical preemption; if denied, the candidate is bypassed and a new round is held.

**Optional Gemini decision loops** (active only when `GEMINI_API_KEY` is set; all in `src/index.js`):
- **Dynamic weight synthesis** — `getSynthesizedWeights` adjusts the bidding coefficients from the scenario context.
- **Ethical preemption mediation** — `mediatePreemption` acts as an automated ethics board (`PREEMPT` / `DENY`) when urgencies are close.
- **Natural-language justification** — the `/api/explain` route translates raw bids and round history into plain English.

See [`DOCUMENTATION.md`](./DOCUMENTATION.md) for the full architecture diagram and details.

## API summary

All mutating endpoints require an active `admin` session cookie. Full request/response schemas are in [`DOCUMENTATION.md`](./DOCUMENTATION.md).

| Method & Path | Purpose |
| :--- | :--- |
| `POST /api/auth/login` | Authenticate and set a session cookie. |
| `GET /api/auth/logout` | Clear the session cookie. |
| `GET /api/auth/me` | Return the current user (or guest/viewer). |
| `GET /api/state` | Full system state: resources, requests, bids, decisions, rounds, audit logs. |
| `POST /api/queue/add` | Add an emergency request to the queue (`PENDING`). |
| `POST /api/queue/negotiate` | Run negotiation for a queued request. |
| `POST /api/negotiate` | Create a request and negotiate immediately. |
| `POST /api/queue/release` | Release allocated resources; mark request `RESOLVED`. |
| `POST /api/scenario` | Update the global environmental scenario context. |
| `POST /api/resource/add` | Register a new resource agent. |
| `POST /api/reset` | Reset the scenario and re-seed baseline resources. |
| `GET /api/explain` | Get/synthesize the decision justification for `decisionId`. |

## Verify it works

1. Log in as **`admin`** with the password from `ADMIN_PASSWORD`.
2. Click **ADD EMERGENCY** and allocate an **ICU Bed**.
3. Watch the negotiation complete — node statuses update and the request shows as **LOCKED** on the Queue Board.
4. Click **RELEASE** next to the request.
5. The request is marked `RESOLVED` and all occupied nodes revert to `STANDBY` in real time.

## Login credentials

No credentials are hardcoded or seeded. The `admin` account (role: orchestrator, full control) is created automatically on first request from the `ADMIN_PASSWORD` secret. Additional users (e.g. read-only `viewer` accounts) must be inserted into the D1 `users` table manually with a SHA-256 password hash.

## Remote deployment (optional)

Local dev needs none of this. To deploy to **your own** Cloudflare account:

1. Create your own D1 database:
   ```bash
   npx wrangler d1 create emergency_db
   ```
2. Replace the `database_id` in `wrangler.toml` with the ID printed by the command above (the committed ID belongs to the original author's account).
3. Seed the remote database:
   ```bash
   npm run seed:remote
   ```
4. (Optional) Set the Gemini secret in the Worker environment:
   ```bash
   npx wrangler secret put GEMINI_API_KEY
   ```
5. Deploy:
   ```bash
   npm run deploy
   ```

## Further reading

- [`DOCUMENTATION.md`](./DOCUMENTATION.md) — full developer manual, complete API reference, and a dev-build security audit (this is a prototype; several protections are intentionally relaxed for local testing and must be hardened before production).
