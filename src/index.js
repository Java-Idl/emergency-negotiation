import { DurableObject } from "cloudflare:workers";

// Cloudflare Worker backend with SQLite-backed Durable Object

// Helper to sign data for session cookies
async function signData(data, secret) {
  const encoder = new TextEncoder();
  const keyData = encoder.encode(secret);
  const key = await crypto.subtle.importKey(
    "raw",
    keyData,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return Array.from(new Uint8Array(signature))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

// Helper to verify session cookies
async function verifySession(cookieHeader, secret) {
  if (!cookieHeader) return null;
  const cookies = {};
  cookieHeader.split(";").forEach(c => {
    const parts = c.split("=");
    if (parts.length === 2) cookies[parts[0].trim()] = parts[1].trim();
  });

  const session = cookies["session"];
  if (!session) return null;

  const parts = decodeURIComponent(session).split(":");
  if (parts.length !== 4) return null;

  const [username, role, expires, sig] = parts;
  if (Date.now() > parseInt(expires)) return null;

  const expectedSig = await signData(`${username}:${role}:${expires}`, secret);
  if (sig !== expectedSig) return null;

  return { username, role };
}

// Helper to hash password using PBKDF2 (100,000 iterations of SHA-256)
async function pbkdf2Hash(password, saltHex, iterations = 100000) {
  const encoder = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );

  let salt;
  if (saltHex) {
    salt = new Uint8Array(saltHex.length / 2);
    for (let i = 0; i < salt.length; i++) {
      salt[i] = parseInt(saltHex.substring(i * 2, i * 2 + 2), 16);
    }
  } else {
    salt = crypto.getRandomValues(new Uint8Array(16));
  }

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: iterations,
      hash: "SHA-256"
    },
    baseKey,
    256 // 32 bytes
  );

  const hashHex = Array.from(new Uint8Array(derivedBits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
  const actualSaltHex = Array.from(salt)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
  return `pbkdf2:${iterations}:${actualSaltHex}:${hashHex}`;
}

// Verify password (supports PBKDF2 and legacy SHA-256)
async function verifyPassword(password, storedHash) {
  if (storedHash.startsWith("pbkdf2:")) {
    const parts = storedHash.split(":");
    if (parts.length !== 4) return false;
    const [_, iterationsStr, saltHex, hashHex] = parts;
    const iterations = parseInt(iterationsStr);
    const computed = await pbkdf2Hash(password, saltHex, iterations);
    return computed === storedHash;
  } else {
    // Legacy SHA-256
    const encoder = new TextEncoder();
    const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(password));
    const legacyHash = Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");
    return legacyHash === storedHash;
  }
}

// Helper to get Durable Object stub
function getNegotiationStub(env) {
  const doId = env.NEGOTIATION.idFromName("global");
  return env.NEGOTIATION.get(doId);
}

// ----------------- Durable Object -----------------
export class NegotiationCoordinator extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
    this.initializeDatabase();
  }

  initializeDatabase() {
    // Check if the existing tables are stale (missing columns like round_num in bids or subtype in resources)
    try {
      const bidsInfo = Array.from(this.ctx.storage.sql.exec("PRAGMA table_info(bids)"));
      const hasRoundNum = bidsInfo.some(col => col.name === "round_num");

      const resInfo = Array.from(this.ctx.storage.sql.exec("PRAGMA table_info(resources)"));
      const hasSubtype = resInfo.some(col => col.name === "subtype");

      if ((bidsInfo.length > 0 && !hasRoundNum) || (resInfo.length > 0 && !hasSubtype)) {
        this.ctx.storage.sql.exec("DROP TABLE IF EXISTS resources");
        this.ctx.storage.sql.exec("DROP TABLE IF EXISTS requests");
        this.ctx.storage.sql.exec("DROP TABLE IF EXISTS bids");
        this.ctx.storage.sql.exec("DROP TABLE IF EXISTS decisions");
        this.ctx.storage.sql.exec("DROP TABLE IF EXISTS negotiation_rounds");
        this.ctx.storage.sql.exec("DROP TABLE IF EXISTS environment");
      }
    } catch (e) {
      console.warn("Table inspection failed (normal if tables don't exist yet):", e);
    }

    // Initialize SQLite tables in Durable Object storage
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS resources (
        id TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        subtype TEXT NOT NULL,
        name TEXT NOT NULL,
        capacity INTEGER NOT NULL,
        status TEXT NOT NULL,
        location TEXT NOT NULL,
        dependencies_json TEXT,
        allocated_to TEXT
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS requests (
        id TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        urgency INTEGER NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        allocated_resource_id TEXT,
        preempted_request_id TEXT
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS bids (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        round_num INTEGER NOT NULL,
        resource_id TEXT NOT NULL,
        score REAL NOT NULL,
        status TEXT NOT NULL, -- 'ACTIVE', 'BYPASSED', 'PREEMPTED_DEPENDENCY', 'WINNER'
        breakdown_json TEXT NOT NULL
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS decisions (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        winning_resource_id TEXT NOT NULL,
        round_num INTEGER NOT NULL,
        explanation TEXT,
        downstream_impact_json TEXT,
        created_at INTEGER NOT NULL
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS negotiation_rounds (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        round_num INTEGER NOT NULL,
        resource_id TEXT NOT NULL,
        bid_score REAL NOT NULL,
        status TEXT NOT NULL, -- 'PENDING', 'SELECTED', 'BYPASSED', 'PREEMPTED_DEPENDENCY', 'WINNER'
        bypass_reason TEXT,
        timestamp INTEGER NOT NULL
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS environment (
        key TEXT PRIMARY KEY,
        value TEXT
      );
    `);

    // Check if seeded
    const countCursor = this.ctx.storage.sql.exec("SELECT count(*) as count FROM resources");
    const countResult = Array.from(countCursor)[0];
    if (!countResult || countResult.count === 0) {
      this.resetScenario();
    }
  }

  // RPC method to reset DO state
  async resetScenario() {
    this.ctx.storage.sql.exec("DELETE FROM resources");
    this.ctx.storage.sql.exec("DELETE FROM requests");
    this.ctx.storage.sql.exec("DELETE FROM bids");
    this.ctx.storage.sql.exec("DELETE FROM decisions");
    this.ctx.storage.sql.exec("DELETE FROM negotiation_rounds");
    this.ctx.storage.sql.exec("DELETE FROM environment");

    // Initialize environment settings
    this.ctx.storage.sql.exec(`
      INSERT OR REPLACE INTO environment (key, value) VALUES
      ('scenario_context', 'Standard Operations'),
      ('weights', '{"w_urgency":0.4,"w_avail":0.4,"w_dist":0.2,"reason":"Default baseline weights."}')
    `);

    // Seed realistic resources representing all required components
    this.ctx.storage.sql.exec(`
      INSERT INTO resources (id, type, subtype, name, capacity, status, location, dependencies_json, allocated_to) VALUES
      ('ICU-01', 'ICU Bed', 'Bed', 'ICU Bed A', 100, 'STANDBY', 'Wing A', '["Staff:Nurse"]', NULL),
      ('ICU-02', 'ICU Bed', 'Bed', 'ICU Bed B', 100, 'STANDBY', 'Wing B', '["Staff:Nurse"]', NULL),
      ('ICU-03', 'ICU Bed', 'Bed', 'ICU Bed C', 100, 'STANDBY', 'Wing C', '["Staff:Nurse"]', NULL),
      
      ('OR-01', 'Operating Room', 'OR', 'Surgical Suite 1', 100, 'STANDBY', 'Floor 2', '["Staff:Surgeon", "Staff:Anesthesiologist", "Equipment:Ventilator"]', NULL),
      ('OR-02', 'Operating Room', 'OR', 'Surgical Suite 2', 100, 'STANDBY', 'Floor 2', '["Staff:Surgeon", "Staff:Anesthesiologist"]', NULL),
      
      ('Staff-Nurse-A', 'Staff', 'Nurse', 'Nurse Clara (ICU Specialist)', 100, 'STANDBY', 'Wing A', '[]', NULL),
      ('Staff-Nurse-B', 'Staff', 'Nurse', 'Nurse John (ICU Specialist)', 100, 'STANDBY', 'Wing B', '[]', NULL),
      ('Staff-Surgeon-A', 'Staff', 'Surgeon', 'Dr. Evans (Trauma Surgeon)', 100, 'STANDBY', 'Surgical Dept', '[]', NULL),
      ('Staff-Anesth-A', 'Staff', 'Anesthesiologist', 'Dr. Miller (Anesthesiologist)', 100, 'STANDBY', 'Surgical Dept', '[]', NULL),
      ('Staff-ERDoc-A', 'Staff', 'ER Doctor', 'Dr. Green (ER Physician)', 100, 'STANDBY', 'ER Wing', '[]', NULL),
      
      ('Vent-01', 'Equipment', 'Ventilator', 'Ventilator 1', 100, 'STANDBY', 'Storage Room 1', '[]', NULL),
      ('Vent-02', 'Equipment', 'Ventilator', 'Ventilator 2', 100, 'STANDBY', 'Storage Room 2', '[]', NULL),
      
      ('ER-Bay-01', 'Emergency Facility', 'ER Bay', 'ER Resuscitation Bay 1', 100, 'STANDBY', 'ER Wing', '["Staff:ER Doctor"]', NULL)
    `);
    return { success: true };
  }

  // RPC method to set scenario context
  async setScenarioContext(scenario) {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO environment (key, value) VALUES ('scenario_context', ?)",
      scenario
    );
    return { success: true };
  }

  // RPC method to add or replace a resource
  async addResource(res) {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO resources (id, type, subtype, name, capacity, status, location, dependencies_json, allocated_to) VALUES (?, ?, ?, ?, 100, ?, ?, ?, NULL)",
      res.id,
      res.type,
      res.subtype,
      res.name,
      res.status,
      res.location,
      res.dependencies_json || "[]"
    );
    return { success: true };
  }

  // RPC method to release resources allocated to a request
  async releaseRequest(requestId) {
    // 1. Mark request as RESOLVED
    this.ctx.storage.sql.exec(
      "UPDATE requests SET status = 'RESOLVED' WHERE id = ?",
      requestId
    );
    // 2. Set all resources allocated to this request back to STANDBY and clear allocated_to
    this.ctx.storage.sql.exec(
      "UPDATE resources SET status = 'STANDBY', allocated_to = NULL WHERE allocated_to = ?",
      requestId
    );
    return { success: true };
  }

  // RPC method to get complete DO state
  async getState() {
    const resources = Array.from(this.ctx.storage.sql.exec("SELECT * FROM resources"));
    const requests = Array.from(this.ctx.storage.sql.exec("SELECT * FROM requests ORDER BY created_at DESC"));
    const bids = Array.from(this.ctx.storage.sql.exec("SELECT * FROM bids"));
    const decisions = Array.from(this.ctx.storage.sql.exec("SELECT * FROM decisions ORDER BY created_at DESC"));
    const negotiation_rounds = Array.from(this.ctx.storage.sql.exec("SELECT * FROM negotiation_rounds ORDER BY timestamp ASC"));

    const envRows = Array.from(this.ctx.storage.sql.exec("SELECT * FROM environment"));
    const envMap = {};
    envRows.forEach(row => {
      envMap[row.key] = row.value;
    });

    return { resources, requests, bids, decisions, negotiation_rounds, env: envMap };
  }

  // RPC method to get single decision
  async getDecision(decisionId) {
    const rows = Array.from(
      this.ctx.storage.sql.exec("SELECT * FROM decisions WHERE id = ?", decisionId)
    );
    return rows[0] || null;
  }

  // RPC method to cache explanation
  async updateDecisionExplanation(decisionId, explanation) {
    this.ctx.storage.sql.exec(
      "UPDATE decisions SET explanation = ? WHERE id = ?",
      explanation,
      decisionId
    );
  }

  // Active loop: call Gemini to synthesize weight rules dynamically
  async getSynthesizedWeights(type, urgency, scenarioContext) {
    const defaultWeights = { w_urgency: 0.4, w_avail: 0.4, w_dist: 0.2, reason: "Default baseline weights." };
    if (!this.env || !this.env.GEMINI_API_KEY) {
      console.warn("⚠️ [Gemini API] GEMINI_API_KEY is not defined. Using default weights fallback.");
      return defaultWeights;
    }
    if (this.env.GEMINI_API_KEY.includes("YourActualGeminiKeyHere") || this.env.GEMINI_API_KEY.trim() === "") {
      console.warn("⚠️ [Gemini API] GEMINI_API_KEY is still set to placeholder/empty. Please update .dev.vars with a valid key.");
      return defaultWeights;
    }

    try {
      const prompt = `You are the Coordinator Agent of an Emergency Multi-Agent Negotiation platform in a hospital.
Current Emergency Scenario Context: "${scenarioContext}"
Incoming Request:
- Type of Resource Required: "${type}"
- Urgency Level: ${urgency}/100

We calculate resource bidding scores using:
Score = (Urgency/100) * w_urgency * 10 + Availability * w_avail * 10 + (1 / Distance) * w_dist * 10

Analyze the scenario and incoming request, and determine the optimal weights (w_urgency, w_avail, w_dist) to prioritize the correct properties.
Rules:
1. The weights must be positive floats.
2. The weights must sum to exactly 1.0.
3. Provide your output strictly as a JSON object, with no markdown formatting:
{"w_urgency": float, "w_avail": float, "w_dist": float, "reason": "text explaining the clinical/operational justification"}

Examples:
- In gridlock/severe traffic, increase w_dist (distance weight) to prioritize nearby resources.
- In extreme life-threatening cases (urgency > 90), maximize w_urgency.
- In low-supply periods, maximize w_avail to prioritize idle, fully-functional resources.`;

      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${this.env.GEMINI_API_KEY}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }]
          })
        }
      );

      if (response.ok) {
        const data = await response.json();
        const text = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || "";
        const cleaned = text.replace(/^```json/, "").replace(/^```/, "").replace(/```$/, "").trim();
        try {
          const parsed = JSON.parse(cleaned);
          if (typeof parsed.w_urgency === "number" && typeof parsed.w_avail === "number" && typeof parsed.w_dist === "number") {
            const sum = parsed.w_urgency + parsed.w_avail + parsed.w_dist;
            console.log("✅ [Gemini API] Weights synthesized successfully:", parsed);
            return {
              w_urgency: parsed.w_urgency / sum,
              w_avail: parsed.w_avail / sum,
              w_dist: parsed.w_dist / sum,
              reason: parsed.reason || "AI synthesized weights."
            };
          }
        } catch (jsonErr) {
          console.error("❌ [Gemini API] Failed to parse synthesized weights JSON from response:", cleaned, jsonErr);
        }
      } else {
        const errorText = await response.text();
        console.error(`❌ [Gemini API] Error response (HTTP ${response.status}):`, errorText);
      }
    } catch (err) {
      console.error("❌ [Gemini API] Exception in getSynthesizedWeights:", err);
    }
    return defaultWeights;
  }

  // Active loop: clinical preemption triage mediation using Gemini
  async mediatePreemption(incomingReq, activeReq, resource, scenarioContext) {
    const fallbackResponse = {
      decision: incomingReq.urgency > activeReq.urgency ? "PREEMPT" : "DENY",
      justification: `Fallback math comparison: incoming urgency ${incomingReq.urgency} vs active urgency ${activeReq.urgency}.`
    };

    if (!this.env || !this.env.GEMINI_API_KEY) {
      console.warn("⚠️ [Gemini API] GEMINI_API_KEY is not defined. Using default preemption fallback.");
      return fallbackResponse;
    }
    if (this.env.GEMINI_API_KEY.includes("YourActualGeminiKeyHere") || this.env.GEMINI_API_KEY.trim() === "") {
      console.warn("⚠️ [Gemini API] GEMINI_API_KEY is still set to placeholder/empty. Using default preemption fallback.");
      return fallbackResponse;
    }

    try {
      const prompt = `You are the Clinical Ethics and Triage Mediation Board for an emergency multi-agent reallocation platform.
We have an operational resource conflict:
Resource to allocate: ${resource.name} (Type: ${resource.type}, Subtype: ${resource.subtype})

Current occupying assignment:
- Request ID: ${activeReq.id}
- Request Type: ${activeReq.type}
- Urgency: ${activeReq.urgency}/100

Proposed incoming assignment (wants to preempt/displace the current assignment):
- Request ID: ${incomingReq.id}
- Request Type: ${incomingReq.type}
- Urgency: ${incomingReq.urgency}/100

Hospital Scenario Context: "${scenarioContext}"

Should the incoming request preempt the active request and displace the current patient/task?
Answer rules:
1. Provide a clear decision: "PREEMPT" to approve preemption, or "DENY" to reject it.
2. Provide a 1-2 sentence clinical justification.
3. Provide your output strictly as a JSON object, with no markdown formatting:
{"decision": "PREEMPT" | "DENY", "justification": "text"}`;

      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${this.env.GEMINI_API_KEY}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }]
          })
        }
      );

      if (response.ok) {
        const data = await response.json();
        const text = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || "";
        const cleaned = text.replace(/^```json/, "").replace(/^```/, "").replace(/```$/, "").trim();
        try {
          const parsed = JSON.parse(cleaned);
          if (parsed.decision === "PREEMPT" || parsed.decision === "DENY") {
            console.log("✅ [Gemini API] Preemption mediation resolved:", parsed);
            return {
              decision: parsed.decision,
              justification: parsed.justification || "Mediation resolved."
            };
          }
        } catch (jsonErr) {
          console.error("❌ [Gemini API] Failed to parse preemption JSON response:", cleaned, jsonErr);
        }
      } else {
        const errorText = await response.text();
        console.error(`❌ [Gemini API] Preemption error response (HTTP ${response.status}):`, errorText);
      }
    } catch (err) {
      console.error("❌ [Gemini API] Exception in mediatePreemption:", err);
    }

    return fallbackResponse;
  }

  // RPC method to add a request in PENDING state
  async addRequest(type, urgency) {
    const requestId = "REQ-" + Math.floor(1000 + Math.random() * 9000);
    const createdAt = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT INTO requests (id, type, urgency, status, created_at) VALUES (?, ?, ?, 'PENDING', ?)",
      requestId,
      type,
      urgency,
      createdAt
    );
    return { success: true, requestId };
  }

  // RPC method to run negotiation for an existing request ID
  async runNegotiation(requestId) {
    // 1. Fetch request details
    const reqRow = Array.from(
      this.ctx.storage.sql.exec("SELECT * FROM requests WHERE id = ?", requestId)
    )[0];
    if (!reqRow) {
      return { success: false, error: "Request not found" };
    }
    const type = reqRow.type;
    const urgency = reqRow.urgency;

    // Set request status to NEGOTIATING
    this.ctx.storage.sql.exec(
      "UPDATE requests SET status = 'NEGOTIATING' WHERE id = ?",
      requestId
    );

    // Clean previous bids and rounds for this request in case of re-negotiation
    this.ctx.storage.sql.exec("DELETE FROM bids WHERE request_id = ?", requestId);
    this.ctx.storage.sql.exec("DELETE FROM negotiation_rounds WHERE request_id = ?", requestId);

    // 2. Retrieve scenario context
    const scenarioRow = Array.from(this.ctx.storage.sql.exec("SELECT value FROM environment WHERE key = 'scenario_context'"))[0];
    const scenarioContext = scenarioRow ? scenarioRow.value : "Standard Operations";

    // 3. Synthesize weights using Gemini active loop
    const weights = await this.getSynthesizedWeights(type, urgency, scenarioContext);
    const w_urgency = weights.w_urgency;
    const w_avail = weights.w_avail;
    const w_dist = weights.w_dist;

    // 4. Save weight decision log
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO environment (key, value) VALUES ('weights', ?)",
      JSON.stringify({ w_urgency, w_avail, w_dist, reason: weights.reason })
    );

    // 5. Select candidate resources of the correct type
    const requestTypeMapping = {
      'Trauma': ['Operating Room'],
      'ICU Bed': ['ICU Bed'],
      'Ventilator': ['Equipment'],
      'Staff': ['Staff'],
      'Operating Room': ['Operating Room'],
      'ER Bay': ['Emergency Facility']
    };

    const targetTypes = requestTypeMapping[type] || [type];
    const queryPlaceholders = targetTypes.map(() => "?").join(",");
    const candidates = Array.from(
      this.ctx.storage.sql.exec(
        `SELECT * FROM resources WHERE type IN (${queryPlaceholders})`,
        ...targetTypes
      )
    );

    if (candidates.length === 0) {
      this.ctx.storage.sql.exec(
        "UPDATE requests SET status = 'FAILED' WHERE id = ?",
        requestId
      );
      return {
        success: false,
        requestId,
        error: `No candidate resources found for request type: ${type}`
      };
    }

    const statusAvailability = {
      'STANDBY': 1.0,
      'AVAILABLE': 1.0,
      'OPTIMUM': 0.9,
      'RESERVED': 0.5,
      'OCCUPIED': 0.2
    };

    const resourceDistances = {
      'ICU-01': 3,
      'ICU-02': 5,
      'ICU-03': 8,
      'OR-01': 4,
      'OR-02': 6,
      'Staff-Nurse-A': 2,
      'Staff-Nurse-B': 4,
      'Staff-Surgeon-A': 5,
      'Staff-Anesth-A': 6,
      'Staff-ERDoc-A': 3,
      'Vent-01': 2,
      'Vent-02': 7,
      'ER-Bay-01': 3
    };

    let excludedResourceIds = [];
    let winningResource = null;
    let roundNum = 1;
    let loopCount = 0;
    let winningBid = null;
    let preemptionDetails = null;

    // Loop up to 5 rounds to evaluate candidates
    while (roundNum <= 5 && loopCount < 10) {
      loopCount++;
      let activeBids = [];
      const score_urgency = (urgency / 100) * w_urgency * 10;

      for (const res of candidates) {
        if (excludedResourceIds.includes(res.id)) continue;

        const baseAvail = statusAvailability[res.status] || 0.5;
        const dist = resourceDistances[res.id] || 5;

        const score_avail = baseAvail * w_avail * 10;
        const score_dist = (1 / dist) * w_dist * 10;
        const score = parseFloat((score_urgency + score_avail + score_dist).toFixed(3));

        const breakdown = {
          urgency_contrib: parseFloat(score_urgency.toFixed(3)),
          availability_contrib: parseFloat(score_avail.toFixed(3)),
          distance_contrib: parseFloat(score_dist.toFixed(3)),
          distance: dist,
          availability: baseAvail
        };

        activeBids.push({
          id: "BID-" + Math.floor(1000 + Math.random() * 9000),
          request_id: requestId,
          round_num: roundNum,
          resource_id: res.id,
          score: score,
          breakdown_json: JSON.stringify(breakdown)
        });
      }

      if (activeBids.length === 0) break;

      // Sort bids descending
      activeBids.sort((a, b) => b.score - a.score);

      // Record calculated bids
      for (const bid of activeBids) {
        this.ctx.storage.sql.exec(
          "INSERT INTO bids (id, request_id, round_num, resource_id, score, status, breakdown_json) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)",
          bid.id,
          bid.request_id,
          bid.round_num,
          bid.resource_id,
          bid.score,
          bid.breakdown_json
        );
      }

      const topBid = activeBids[0];
      const candidateResource = candidates.find(c => c.id === topBid.resource_id);

      // Evaluate dependencies
      const deps = JSON.parse(candidateResource.dependencies_json || "[]");
      let dependencyCheckFailed = false;
      let bypassReason = "";
      let preemptedLocks = [];

      for (const depStr of deps) {
        const [depType, depSubtype] = depStr.split(":");
        const depResources = Array.from(
          this.ctx.storage.sql.exec(
            "SELECT * FROM resources WHERE type = ? AND subtype = ?",
            depType,
            depSubtype
          )
        );

        let freeDep = depResources.find(r => r.status === 'STANDBY' || !r.allocated_to);

        if (freeDep) {
          preemptedLocks.push({
            resourceId: freeDep.id,
            preemption: false
          });
        } else {
          // Attempt preemption
          let bestPreemptCandidate = null;
          let lowestUrgency = Infinity;
          let occupiedRequest = null;

          for (const occupiedDep of depResources) {
            if (occupiedDep.allocated_to) {
              const activeReqRow = Array.from(
                this.ctx.storage.sql.exec(
                  "SELECT * FROM requests WHERE id = ?",
                  occupiedDep.allocated_to
                )
              )[0];
              if (activeReqRow && activeReqRow.urgency < lowestUrgency) {
                lowestUrgency = activeReqRow.urgency;
                bestPreemptCandidate = occupiedDep;
                occupiedRequest = activeReqRow;
              }
            }
          }

          if (bestPreemptCandidate && occupiedRequest) {
            let preemptionApproved = false;
            let mediationReason = "";
            const urgencyDiff = urgency - occupiedRequest.urgency;

            if (urgencyDiff > 0) {
              if (urgencyDiff < 15) {
                // Call Gemini to mediate ethical triage decision
                const mediationResult = await this.mediatePreemption(
                  { id: requestId, urgency, type },
                  occupiedRequest,
                  bestPreemptCandidate,
                  scenarioContext
                );
                preemptionApproved = mediationResult.decision === "PREEMPT";
                mediationReason = `Mediation: ${mediationResult.decision}. Reason: ${mediationResult.justification}`;
              } else {
                preemptionApproved = true;
                mediationReason = `Automatic preemption: Urgency delta of ${urgencyDiff} points exceeds ethical limits.`;
              }
            } else {
              preemptionApproved = false;
              mediationReason = `Mediation Denied: Urgency score (${urgency}) does not exceed current occupant (${occupiedRequest.urgency}).`;
            }

            if (preemptionApproved) {
              preemptedLocks.push({
                resourceId: bestPreemptCandidate.id,
                preemption: true,
                preemptedRequestId: occupiedRequest.id,
                justification: mediationReason
              });
            } else {
              dependencyCheckFailed = true;
              bypassReason = `Dependency ${depStr} is occupied by higher-priority request ${occupiedRequest.id}. ${mediationReason}`;
              break;
            }
          } else {
            dependencyCheckFailed = true;
            bypassReason = `No resources registered for dependency ${depStr}.`;
            break;
          }
        }
      }

      if (dependencyCheckFailed) {
        // Log round details
        this.ctx.storage.sql.exec(
          "INSERT INTO negotiation_rounds (id, request_id, round_num, resource_id, bid_score, status, bypass_reason, timestamp) VALUES (?, ?, ?, ?, ?, 'BYPASSED', ?, ?)",
          "RND-" + Math.floor(1000 + Math.random() * 9000),
          requestId,
          roundNum,
          candidateResource.id,
          topBid.score,
          bypassReason,
          Date.now()
        );

        // Update bid status to BYPASSED
        this.ctx.storage.sql.exec(
          "UPDATE bids SET status = 'BYPASSED' WHERE request_id = ? AND round_num = ? AND resource_id = ?",
          requestId,
          roundNum,
          candidateResource.id
        );

        excludedResourceIds.push(candidateResource.id);
        roundNum++;
        continue;
      }

      // Found a candidate that satisfies dependencies
      winningResource = candidateResource;
      winningBid = topBid;

      this.ctx.storage.sql.exec(
        "INSERT INTO negotiation_rounds (id, request_id, round_num, resource_id, bid_score, status, bypass_reason, timestamp) VALUES (?, ?, ?, ?, ?, 'WINNER', NULL, ?)",
        "RND-" + Math.floor(1000 + Math.random() * 9000),
        requestId,
        roundNum,
        winningResource.id,
        winningBid.score,
        Date.now()
      );

      // Update bid status to WINNER
      this.ctx.storage.sql.exec(
        "UPDATE bids SET status = 'WINNER' WHERE request_id = ? AND round_num = ? AND resource_id = ?",
        requestId,
        roundNum,
        winningResource.id
      );

      // Lock resource and process preemptions
      let preemptionSummary = [];
      for (const lock of preemptedLocks) {
        if (lock.preemption) {
          // Free resources currently locked to preempted request
          this.ctx.storage.sql.exec(
            "UPDATE resources SET allocated_to = ? WHERE id = ?",
            requestId,
            lock.resourceId
          );
          this.ctx.storage.sql.exec(
            "UPDATE requests SET status = 'PREEMPTED', allocated_resource_id = NULL WHERE id = ?",
            lock.preemptedRequestId
          );

          const otherResources = Array.from(
            this.ctx.storage.sql.exec(
              "SELECT id FROM resources WHERE allocated_to = ?",
              lock.preemptedRequestId
            )
          );
          for (const otherRes of otherResources) {
            this.ctx.storage.sql.exec(
              "UPDATE resources SET status = 'STANDBY', allocated_to = NULL WHERE id = ?",
              otherRes.id
            );
          }

          preemptionSummary.push({
            resourceId: lock.resourceId,
            preemptedRequestId: lock.preemptedRequestId,
            justification: lock.justification
          });
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE resources SET status = 'OCCUPIED', allocated_to = ? WHERE id = ?",
            requestId,
            lock.resourceId
          );
        }
      }

      this.ctx.storage.sql.exec(
        "UPDATE resources SET status = 'OCCUPIED', allocated_to = ? WHERE id = ?",
        requestId,
        winningResource.id
      );

      preemptionDetails = preemptionSummary;
      break;
    }

    if (!winningResource) {
      this.ctx.storage.sql.exec(
        "UPDATE requests SET status = 'FAILED' WHERE id = ?",
        requestId
      );
      return {
        success: false,
        requestId,
        error: "All candidate resources failed dependency validation."
      };
    }

    // Lock request
    this.ctx.storage.sql.exec(
      "UPDATE requests SET status = 'LOCKED', allocated_resource_id = ? WHERE id = ?",
      winningResource.id,
      requestId
    );

    // Save final decision
    const decisionId = "DEC-" + Math.floor(1000 + Math.random() * 9000);
    const defaultExplanation = `${winningResource.id} selected as winner in Round ${roundNum} (Score: ${winningBid.score}).`;

    this.ctx.storage.sql.exec(
      "INSERT INTO decisions (id, request_id, winning_resource_id, round_num, explanation, downstream_impact_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      decisionId,
      requestId,
      winningResource.id,
      roundNum,
      defaultExplanation,
      JSON.stringify(preemptionDetails || []),
      Date.now()
    );

    return {
      success: true,
      requestId,
      decisionId,
      winning_resource_id: winningResource.id,
      round_num: roundNum,
      preemptions: preemptionDetails
    };
  }

  // Combined add and negotiate for compatibility
  async submitRequest(type, urgency) {
    const addRes = await this.addRequest(type, urgency);
    return await this.runNegotiation(addRes.requestId);
  }
}

// Simple memory-based IP rate limiting for API endpoints
const ipLimits = new Map();
function isRateLimited(ip, limit = 60, windowMs = 60 * 1000) {
  const now = Date.now();
  if (!ipLimits.has(ip)) {
    ipLimits.set(ip, []);
  }
  const timestamps = ipLimits.get(ip).filter(t => now - t < windowMs);
  if (timestamps.length >= limit) {
    return true;
  }
  timestamps.push(now);
  ipLimits.set(ip, timestamps);
  return false;
}

// Generate secure fallback session secret in memory if not set in environment
let memorySecret = "";
function getSecret(env) {
  if (env.SECRET) return env.SECRET;
  if (!memorySecret) {
    const arr = new Uint8Array(32);
    crypto.getRandomValues(arr);
    memorySecret = Array.from(arr).map(b => b.toString(16).padStart(2, "0")).join("");
  }
  return memorySecret;
}

// ----------------- Worker Routing -----------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const secret = getSecret(env);

    const clientIp = request.headers.get("CF-Connecting-IP") || "anonymous";

    // 1. IP Rate Limiting for API routes
    if (url.pathname.startsWith("/api/")) {
      const isHighOverhead = ["/api/negotiate", "/api/queue/negotiate", "/api/explain"].includes(url.pathname);
      const limit = isHighOverhead ? 10 : 60;
      if (isRateLimited(clientIp, limit)) {
        return new Response(JSON.stringify({ error: "Rate limit exceeded. Please try again later." }), {
          status: 429,
          headers: { "Content-Type": "application/json" }
        });
      }
    }

    // 2. CSRF Protection for state-modifying POST requests (except login)
    if (request.method === "POST" && url.pathname.startsWith("/api/") && url.pathname !== "/api/auth/login") {
      const origin = request.headers.get("Origin");
      if (origin) {
        try {
          const originUrl = new URL(origin);
          const isLocalhost = (host) => host === "localhost" || host.startsWith("localhost:") || host === "127.0.0.1" || host.startsWith("127.0.0.1:");
          if (originUrl.host !== url.host && !isLocalhost(originUrl.host)) {
            return new Response(JSON.stringify({ error: "CSRF verification failed: Origin mismatch" }), {
              status: 403,
              headers: { "Content-Type": "application/json" }
            });
          }
        } catch (e) {
          return new Response(JSON.stringify({ error: "CSRF verification failed: Invalid Origin" }), {
            status: 403,
            headers: { "Content-Type": "application/json" }
          });
        }
      }
    }

    // 3. Dynamic CORS Origin checking (Credentials Safe)
    let allowedOrigin = url.origin;
    const originHeader = request.headers.get("Origin");
    if (originHeader) {
      try {
        const originUrl = new URL(originHeader);
        const isLocalhost = (host) => host === "localhost" || host.startsWith("localhost:") || host === "127.0.0.1" || host.startsWith("127.0.0.1:");
        if (originUrl.host === url.host || isLocalhost(originUrl.host)) {
          allowedOrigin = originHeader;
        }
      } catch (e) {}
    }

    const corsHeaders = {
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Credentials": "true",
      "Content-Type": "application/json"
    };

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": allowedOrigin,
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Cookie",
          "Access-Control-Allow-Credentials": "true"
        }
      });
    }

    // Programmatic auto-seeding of local D1 database
    try {
      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL
        )
      `).run();

      await env.DB.prepare(`
        CREATE TABLE IF NOT EXISTS audit_log (
          id TEXT PRIMARY KEY,
          user_id TEXT,
          action TEXT NOT NULL,
          target TEXT,
          timestamp INTEGER NOT NULL
        )
      `).run();

      const adminUser = await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first();
      if (!adminUser) {
        await env.DB.prepare(`
          INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES
          ('user_admin_01', 'admin', '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9', 'admin'),
          ('user_viewer_01', 'viewer', '65375049b9e4d7cad6c9ba286fdeb9394b28135a3e84136404cfccfdcc438894', 'viewer')
        `).run();
      }
    } catch (dbErr) {
      console.error("D1 auto-seeding check failed:", dbErr);
    }

    // Get session
    const sessionUser = await verifySession(request.headers.get("Cookie"), secret);

    // Helper to log audit actions
    const logAudit = async (user, action, target) => {
      try {
        const id = "AUD-" + Math.floor(100000 + Math.random() * 900000);
        const username = user ? user.username : "guest";
        await env.DB.prepare(
          "INSERT INTO audit_log (id, user_id, action, target, timestamp) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(id, username, action, target, Date.now())
          .run();
      } catch (err) {
        console.error("Audit log failed", err);
      }
    };

    // --- API Routes ---

    // Auth Login
    if (url.pathname === "/api/auth/login" && request.method === "POST") {
      try {
        const { username, password } = await request.json();

        // Fetch user from D1
        const dbUser = await env.DB.prepare("SELECT * FROM users WHERE username = ?")
          .bind(username)
          .first();

        if (dbUser) {
          const isValid = await verifyPassword(password, dbUser.password_hash);
          if (isValid) {
            // Automatically upgrade password hash from legacy SHA-256 to PBKDF2 on successful login
            if (!dbUser.password_hash.startsWith("pbkdf2:")) {
              const upgradedHash = await pbkdf2Hash(password);
              try {
                await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?")
                  .bind(upgradedHash, dbUser.id)
                  .run();
                console.log(`Password hash upgraded to PBKDF2 for user: ${username}`);
              } catch (dbErr) {
                console.error("Failed to upgrade password hash:", dbErr);
              }
            }

            const expires = Date.now() + 86400 * 1000;
            const dataToSign = `${username}:${dbUser.role}:${expires}`;
            const sig = await signData(dataToSign, secret);
            const sessionVal = encodeURIComponent(`${dataToSign}:${sig}`);

            await logAudit(dbUser, "USER_LOGIN", username);

            return new Response(JSON.stringify({ success: true, user: { username, role: dbUser.role } }), {
              headers: {
                ...corsHeaders,
                "Set-Cookie": `session=${sessionVal}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400`
              }
            });
          }
        }

        return new Response(JSON.stringify({ error: "Invalid credentials" }), {
          status: 401,
          headers: corsHeaders
        });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Auth Logout
    if (url.pathname === "/api/auth/logout") {
      if (sessionUser) {
        await logAudit(sessionUser, "USER_LOGOUT", sessionUser.username);
      }
      return new Response(JSON.stringify({ success: true }), {
        headers: {
          ...corsHeaders,
          "Set-Cookie": `session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`
        }
      });
    }

    // Auth Me
    if (url.pathname === "/api/auth/me") {
      if (sessionUser) {
        return new Response(JSON.stringify({ user: sessionUser }), { headers: corsHeaders });
      }
      return new Response(JSON.stringify({ user: { username: "guest", role: "viewer" } }), { headers: corsHeaders });
    }

    // Get Combined State
    if (url.pathname === "/api/state" && request.method === "GET") {
      if (!sessionUser) {
        return new Response(JSON.stringify({ error: "Unauthorized. Session cookie required." }), {
          status: 401,
          headers: corsHeaders
        });
      }
      const doStub = getNegotiationStub(env);
      const doState = await doStub.getState();

      // Retrieve audit logs from D1
      let auditLogs = [];
      try {
        const { results } = await env.DB.prepare("SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 20").all();
        auditLogs = results || [];
      } catch (err) {
        console.error("Failed to read audit logs from D1", err);
      }

      return new Response(JSON.stringify({
        ...doState,
        auditLogs
      }), { headers: corsHeaders });
    }

    // Add request to pending queue
    if (url.pathname === "/api/queue/add" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      try {
        const { type, urgency } = await request.json();
        const doStub = getNegotiationStub(env);
        const result = await doStub.addRequest(type, parseInt(urgency));

        await logAudit(sessionUser, "QUEUE_ADD", `Req: ${result.requestId}, Type: ${type}, Urgency: ${urgency}`);

        return new Response(JSON.stringify(result), { headers: corsHeaders });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Negotiate specific queued request
    if (url.pathname === "/api/queue/negotiate" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      try {
        const { requestId } = await request.json();
        const doStub = getNegotiationStub(env);
        const decision = await doStub.runNegotiation(requestId);

        await logAudit(sessionUser, "NEGOTIATE_TRIGGER", `Req: ${requestId}, Winner: ${decision.winning_resource_id}`);

        return new Response(JSON.stringify(decision), { headers: corsHeaders });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Trigger Negotiation immediately (creates and runs)
    if (url.pathname === "/api/negotiate" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      try {
        const { type, urgency } = await request.json();
        const doStub = getNegotiationStub(env);
        const decision = await doStub.submitRequest(type, parseInt(urgency));

        await logAudit(sessionUser, "NEGOTIATE_TRIGGER", `Req: ${decision.requestId}, Winner: ${decision.winning_resource_id}`);

        return new Response(JSON.stringify(decision), { headers: corsHeaders });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Set scenario context env variable
    if (url.pathname === "/api/scenario" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      try {
        const { scenario } = await request.json();
        const doStub = getNegotiationStub(env);
        await doStub.setScenarioContext(scenario);

        await logAudit(sessionUser, "SCENARIO_CHANGE", scenario);

        return new Response(JSON.stringify({ success: true }), { headers: corsHeaders });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Add Resource Agent
    if (url.pathname === "/api/resource/add" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      try {
        const resource = await request.json();
        const doStub = getNegotiationStub(env);
        await doStub.addResource(resource);

        await logAudit(sessionUser, "RESOURCE_CREATE", `Agent: ${resource.id} (${resource.type}) added`);

        return new Response(JSON.stringify({ success: true }), { headers: corsHeaders });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Release resources for request
    if (url.pathname === "/api/queue/release" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      try {
        const { requestId } = await request.json();
        const doStub = getNegotiationStub(env);
        await doStub.releaseRequest(requestId);

        await logAudit(sessionUser, "REQUEST_RELEASE", `Req: ${requestId} resolved, resources set standby`);

        return new Response(JSON.stringify({ success: true }), { headers: corsHeaders });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Reset Scenario
    if (url.pathname === "/api/reset" && request.method === "POST") {
      if (!sessionUser || sessionUser.role !== "admin") {
        return new Response(JSON.stringify({ error: "Unauthorized. Admin role required." }), {
          status: 403,
          headers: corsHeaders
        });
      }

      const doStub = getNegotiationStub(env);
      await doStub.resetScenario();

      // Clear D1 Audit Log
      try {
        await env.DB.prepare("DELETE FROM audit_log").run();
      } catch (e) {
        console.error(e);
      }

      await logAudit(sessionUser, "SCENARIO_RESET", "Global state reseeded");

      return new Response(JSON.stringify({ success: true }), { headers: corsHeaders });
    }

    // Decision Explain / Narrative API
    if (url.pathname === "/api/explain" && request.method === "GET") {
      const decisionId = url.searchParams.get("decisionId");
      if (!decisionId) {
        return new Response(JSON.stringify({ error: "Missing decisionId parameter" }), {
          status: 400,
          headers: corsHeaders
        });
      }

      const doStub = getNegotiationStub(env);
      const decision = await doStub.getDecision(decisionId);
      if (!decision) {
        return new Response(JSON.stringify({ error: "Decision not found" }), {
          status: 404,
          headers: corsHeaders
        });
      }

      if (decision.explanation && !decision.explanation.startsWith("DEC-") && decision.explanation.length > 80) {
        return new Response(JSON.stringify({ explanation: decision.explanation }), { headers: corsHeaders });
      }

      // Fetch state context
      const doState = await doStub.getState();
      const req = doState.requests.find(r => r.id === decision.request_id);
      const winRes = doState.resources.find(r => r.id === decision.winning_resource_id);
      const rounds = doState.negotiation_rounds.filter(r => r.request_id === decision.request_id);

      const scenarioContext = doState.env.scenario_context || "Standard Operations";
      const weights = JSON.parse(doState.env.weights || "{}");

      // Generate narrative
      let explanationText = "";

      const hasKey = env.GEMINI_API_KEY && env.GEMINI_API_KEY.trim() !== "" && !env.GEMINI_API_KEY.includes("YourActualGeminiKeyHere");

      if (hasKey) {
        try {
          const prompt = `You are the Explainability Engine of an emergency resource allocation system.
Analyze this allocation decision and generate a professional, reassuring, clinical explanation (2-3 sentences) of why it was made.
Decision Details:
- Decision ID: ${decision.id}
- Request: ${req.id} (Type: ${req.type}, Urgency: ${req.urgency}/100)
- Winning Resource: ${winRes ? winRes.name + ' (' + winRes.id + ')' : 'None'}
- Negotiation Rounds: ${decision.round_num}
- Environmental Scenario: "${scenarioContext}"
- Weights used: Urgency=${weights.w_urgency}, Availability=${weights.w_avail}, Distance=${weights.w_dist} (Reason: ${weights.reason})

Bidding and Round History:
${rounds.map(r => `- Round ${r.round_num}: Agent ${r.resource_id} bid score was ${r.bid_score}. Status: ${r.status}${r.bypass_reason ? '. Reason: ' + r.bypass_reason : ''}`).join("\n")}

Downstream Preemptions/Impacts:
${decision.downstream_impact_json && decision.downstream_impact_json !== '[]' ? JSON.stringify(JSON.parse(decision.downstream_impact_json), null, 2) : "None"}

Please explain:
1. Why the winning resource was chosen.
2. Why any previous round candidates were bypassed (if any).
3. The clinical reasoning for any preemption/displacement that occurred.
Stylize it in a clear, authoritative, yet reassuring clinical tone. Provide plain text only.`;

          const geminiResponse = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${env.GEMINI_API_KEY}`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                contents: [{ parts: [{ text: prompt }] }]
              })
            }
          );

          if (geminiResponse.ok) {
            const data = await geminiResponse.json();
            explanationText = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || "";
            console.log("✅ [Gemini API] Decision justification generated successfully.");
          } else {
            const errorText = await geminiResponse.text();
            console.error(`❌ [Gemini API] Decision explanation error response (HTTP ${geminiResponse.status}):`, errorText);
          }
        } catch (err) {
          console.error("❌ [Gemini API] Exception in decision explanation:", err);
        }
      } else {
        console.warn("⚠️ [Gemini API] GEMINI_API_KEY is not defined or is placeholder. Using hardcoded fallback justification.");
      }

      // Fallback rule-based explanation
      if (!explanationText) {
        let preemptionNotice = "";
        if (decision.downstream_impact_json && decision.downstream_impact_json !== '[]') {
          const preempts = JSON.parse(decision.downstream_impact_json);
          preemptionNotice = ` This allocation required preempting ${preempts.map(p => p.resourceId).join(", ")} from ${preempts.map(p => p.preemptedRequestId).join(", ")}.`;
        }
        explanationText = `${decision.winning_resource_id} was selected as the optimal resource in Round ${decision.round_num} under "${scenarioContext}" parameters. Bidding weights utilized were Urgency: ${weights.w_urgency || 0.4}, Availability: ${weights.w_avail || 0.4}, Distance: ${weights.w_dist || 0.2}.${preemptionNotice}`;
      }

      // Cache explanation in DO
      await doStub.updateDecisionExplanation(decision.id, explanationText);

      return new Response(JSON.stringify({ explanation: explanationText }), { headers: corsHeaders });
    }

    // Serve static assets via the ASSETS binding
    return env.ASSETS.fetch(request);
  }
}
