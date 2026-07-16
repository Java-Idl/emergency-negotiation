# PS-004: Emergency Resource Reallocation Dashboard

An interactive, multi-agent negotiation system for emergency hospital resource reallocation. Hospital resources (beds, ventilators, staff) are modeled as active agents that calculate bids and compete for allocation requests. 

This project is built to run on **Cloudflare Workers** using a **SQLite-backed Durable Object** for hot negotiation state (giving atomic consistency) and **Cloudflare D1** for cold data (users, session logs).

---

## Technical Stack & Architecture

1. **Cloudflare Worker**: Serves API routes and acts as a gateway. Serves static files using `ASSETS`.
2. **Durable Object (SQLite Storage)**: Runs a single global coordinator instance with strongly-consistent private SQL storage (`ctx.storage.sql`). Owns `resources`, `requests`, `bids`, and `decisions` tables. Handles negotiation logic.
3. **Cloudflare D1 Database**: Owns `users` and `audit_log` tables.
4. **Scoring Engine**: Evaluates bids using a deterministic formula:
   $$\text{score} = (\text{urgency} \times 0.4) + (\text{availability} \times 0.4) + \left(\frac{1}{\text{distance}} \times 0.2\right)$$
5. **Counter-Round Negotiation**: If the top bidding resource fails a dependent staff availability check, it is bypassed, and a counter-round is run to re-negotiate with other candidates.
6. **LLM Explainability**: Automatically translates scores and round data into plain English explanations ("Morphic Insights"). It calls **Gemini 1.5 Flash** if `GEMINI_API_KEY` is provided, caching it locally in the database.

---

## Local Setup & Seeding

Follow these steps in your terminal to initialize and run the system locally:

### 1. Install Dependencies
```bash
npm install
```

### 2. Create the Local D1 Database
Create the database and retrieve its ID:
```bash
npx wrangler d1 create emergency_db
```
Open `wrangler.toml` and replace `database_id = "change-me-to-your-d1-id"` with the outputted database ID.

### 3. Seed Database & Durable Object Tables
Run the seeding script to initialize the D1 schema, pre-create the user table, and seed credentials (`admin`/`admin123`):
```bash
# Seed the local development environment
npm run seed:local
```

### 4. Run the Dev Server
```bash
npm run dev
```
Open your browser and navigate to the address outputted by Wrangler (typically `http://localhost:8787` or `http://localhost:8080`).

---

## Production Deployment

To publish your application to Cloudflare:

### 1. Apply D1 Migrations to Production
```bash
npm run seed:remote
```

### 2. Set Secrets
If you have a Gemini API Key for natural language explanations, bind it to your Worker:
```bash
npx wrangler secret put GEMINI_API_KEY
```

### 3. Deploy
```bash
npm run deploy
```

---

## Demo Walkthrough Script

1. **Observer Mode (Default)**:
   - Notice the system starts as an **Observer**. The "NEW SYNTHESIS" and "RESET FLOW" buttons are disabled (40% opacity).
   - In this mode, you can inspect previous decisions and navigate the dashboard in a read-only state.
2. **Switch to Orchestrator (Admin)**:
   - Click the **ORCHESTRATOR** role toggle in the header.
   - You will be prompted with a claymorphic login modal.
   - Enter credentials:
     - **Username**: `admin`
     - **Password**: `admin123`
   - Click **AUTHENTICATE**. The UI will unlock, granting administrator authority.
3. **Trigger Negotiation (Synthesis)**:
   - Click **NEW SYNTHESIS**.
   - Select **Trauma** (which requires bed & staff) or **ICU Bed**.
   - Set the Urgency to **90%** and click **BROADCAST**.
   - **Bidding Animation**: Traces and pulses connect from the candidate nodes to the central request node, with active floating bid values appearing on-screen.
   - **Counter-Round Negotiation**: The system will attempt to award the request to `ICU-01`, but `ICU-01` will experience a dependency staffing failure ("staffing matrix collapse"). The system automatically runs Round 2, bypassing `ICU-01` and electing `ICU-02` as the optimal host.
   - The winner highlights, the audit logs record the transaction, and the right-hand panel locks.
4. **Morphic Insight & Explainability**:
   - Click on the newly created decision.
   - Check the **Morphic Insight** card: It displays the plain-English explanation, detailing why ICU-02 was chosen after ICU-01's staffing failure.
   - Check the **Candidate Nodes Matrix**: See the detailed list of candidates and their bidding scores.
