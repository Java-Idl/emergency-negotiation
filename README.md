# Emergency Resource Reallocation Network

An interactive, multi-agent negotiation system that enables hospital administrators to rapidly, ethically, and transparently reallocate critical resources (beds, ventilators, medical staff) during emergencies.

This project is built to run on **Cloudflare Workers** using a **SQLite-backed Durable Object** for strongly-consistent state management and negotiation logic, and **Cloudflare D1** for cold data (users, session cookies, and audit logs).

---

## 🏗️ Architecture & Core Components

### 1. Group Agent Coalition (Network Canvas)
To scale gracefully and keep the visualization clean, hospital resources are grouped into **5 Core Group Agents** arranged in a perfect circular pentagon around the central **Emergency Hub**:
- **Operating Room Agent** (`group_or`): Represents surgical suites (e.g., `OR-01`, `OR-02`).
- **ICU Bed Agent** (`group_icu`): Represents critical care beds (e.g., `ICU-01`, `ICU-02`).
- **Staff Agent** (`group_staff`): Represents medical personnel (nurses, surgeons, anesthesiologists).
- **Equipment Agent** (`group_equipment`): Represents medical devices (e.g., ventilators).
- **ER Facility Agent** (`group_er`): Represents emergency facilities (e.g., resuscitation bays).

*Status Indicators*: Nodes dynamically calculate their status as `STANDBY (N)` (all free), `PARTIAL (X/N)` (some allocated), or `EXHAUSTED` (all occupied) based on active database states.
*Portfolio Inspector*: Clicking any Group Agent slides open a list of its internal sub-resources, their exact locations, and their live availability.

### 2. Multi-Agent Negotiation Loop
When an emergency is staged, the central **Emergency Hub** initiates negotiation rounds:
- **Round 1 (Bidding)**: Relevant resource agents calculate a bid score using a dynamic formula:
  $$\text{Score} = (\text{Urgency}/100) \times w_{\text{urgency}} \times 10 + \text{Availability} \times w_{\text{avail}} \times 10 + \left(\frac{1}{\text{Distance}}\right) \times w_{\text{dist}} \times 10$$
- **Round 2 (Dependency Resolution)**: The top-bidding resource (e.g., `OR-01`) tests its operational dependencies (e.g., surgeon, anesthesiology, ventilator).
- **Bypassing / Preemption**: If a dependency is occupied, the system attempts ethical preemption. If preemption is denied, the candidate is **bypassed**, and the system holds a subsequent negotiation round.

---

## 🤖 Gemini API Key Integration (Active Loops)

If `GEMINI_API_KEY` is bound to the Worker environment, the coordinator engages three distinct LLM decision loops. Without the key, the system automatically falls back to deterministic rules and hardcoded strings.

### Loop A: Dynamic Weight Synthesis
- **Location**: [src/index.js:L283-341](file:///c:/Users/java/projects/projects/j-ss/src/index.js#L283-L341) (`getSynthesizedWeights`)
- **Function**: Adjusts the bidding coefficients ($w_{\text{urgency}}$, $w_{\text{avail}}$, $w_{\text{dist}}$) based on the environmental scenario context (e.g., Blizzard, Epidemic Outbreak) and the incoming case details.
- **Example**: In a winter blizzard with traffic gridlock, Gemini increases $w_{\text{dist}}$ to prioritize nearby resources, whereas in extreme trauma cases, it maximizes $w_{\text{urgency}}$.

### Loop B: Ethical Preemption Triage Mediation
- **Location**: [src/index.js:L343-407](file:///c:/Users/java/projects/projects/j-ss/src/index.js#L343-L407) (`mediatePreemption`)
- **Function**: Triggered when a high-urgency request needs a dependency that is currently locked by another request, and the urgency difference is small (within 15 points). Gemini acts as an automated clinical ethics board to approve (`PREEMPT`) or reject (`DENY`) the reallocation.
- **Example Prompt**:
  ```text
  Should incoming request REQ-9021 (Urgency: 90) preempt active request REQ-4412 (Urgency: 85) for Surgeon Evans under Winter Power Outage conditions?
  ```

### Loop C: Natural Language Decision Justification
- **Location**: [src/index.js:L1165-1207](file:///c:/Users/java/projects/projects/j-ss/src/index.js#L1165-L1207) (`/api/explain`)
- **Function**: Translates raw bidding matrices, round histories, and preemption logs into plain English explanations ("AI Decision Justification"), cached in the Durable Object.

---

## ⚙️ Environment Configuration

### Local Development
To load the Gemini API Key locally, create a `.dev.vars` file in the root directory (based on `.dev.vars.example`):
```env
GEMINI_API_KEY="AIzaSyYourActualGeminiKeyHere"
```
*Note*: Wrangler automatically loads `.dev.vars` during `npm run dev`. If the key is missing, you will see a fallback notice in the console log:
`"Fallback comparison due to mediation timeout..."` or `"Bidding weights utilized were Urgency: 0.4..."`

### Production Deployment
Bind the secret directly to the Cloudflare Worker:
```bash
npx wrangler secret put GEMINI_API_KEY
```

---

## 💻 Local Setup & Seeding

### 1. Install Dependencies
```bash
npm install
```

### 2. Initialize Local D1 Database
```bash
npx wrangler d1 create emergency_db
```
Open `wrangler.toml` and replace `database_id = "change-me-to-your-d1-id"` with the outputted database ID.

### 3. Seed Credentials & Schema
Reseeds local database tables and adds the administrator (`admin` / `admin123`):
```bash
npm run seed:local
```

### 4. Run Development Server
```bash
npm run dev
```
Open `http://localhost:8787` in your browser.

---

## 🩺 Verifying Reallocation Releasing

To test resource releasing:
1. Log in as **admin** / **admin123**.
2. Click **ADD EMERGENCY** -> Allocate an **ICU Bed**.
3. Watch the negotiation complete. The node statuses update, and the request appears as **LOCKED** on the Queue Board.
4. Click **RELEASE** next to the request.
5. The request is immediately marked `RESOLVED` in the SQLite database, and all occupied nodes revert to `STANDBY` in real time.
