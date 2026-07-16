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

// Helper to hash password (SHA-256)
async function hashPassword(password) {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(password));
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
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
    this.initializeDatabase();
  }

  initializeDatabase() {
    // Initialize SQLite tables in Durable Object storage
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS resources (
        id TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        name TEXT NOT NULL,
        capacity INTEGER NOT NULL,
        status TEXT NOT NULL,
        location TEXT NOT NULL
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS requests (
        id TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        urgency INTEGER NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
    `);

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS bids (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        score REAL NOT NULL,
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
        created_at INTEGER NOT NULL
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

    // Baseline Scenario
    this.ctx.storage.sql.exec(`
      INSERT INTO resources (id, type, name, capacity, status, location) VALUES
      ('ICU-01', 'ICU Bed', 'ICU Bed A', 100, 'RESERVED', 'Wing A'),
      ('ICU-02', 'ICU Bed', 'ICU Bed B', 100, 'OPTIMUM', 'Wing B'),
      ('Vent-03', 'Ventilator', 'Ventilator 3', 80, 'STANDBY', 'Storage Room 2'),
      ('Staff-A', 'Staff', 'Staff Member A', 100, 'STANDBY', 'Duty Room');
    `);
    return { success: true };
  }

  // RPC method to get complete DO state
  async getState() {
    const resources = Array.from(this.ctx.storage.sql.exec("SELECT * FROM resources"));
    const requests = Array.from(this.ctx.storage.sql.exec("SELECT * FROM requests ORDER BY created_at DESC"));
    const bids = Array.from(this.ctx.storage.sql.exec("SELECT * FROM bids"));
    const decisions = Array.from(this.ctx.storage.sql.exec("SELECT * FROM decisions ORDER BY created_at DESC"));
    return { resources, requests, bids, decisions };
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

  // RPC method to handle negotiation transaction
  async submitRequest(type, urgency) {
    const requestId = "REQ-" + Math.floor(1000 + Math.random() * 9000);
    const createdAt = Date.now();

    // Create the request
    this.ctx.storage.sql.exec(
      "INSERT INTO requests (id, type, urgency, status, created_at) VALUES (?, ?, ?, 'PENDING', ?)",
      requestId,
      type,
      urgency,
      createdAt
    );

    // Get all resources
    const allResources = Array.from(this.ctx.storage.sql.exec("SELECT * FROM resources"));

    // Find resources relevant to request type
    // If request type is 'Trauma', we look at ICU Beds or Ventilators.
    // For simplicity, let's map candidate resources:
    // ICU Beds bid on 'Trauma' and 'ICU Bed' requests.
    // Ventilator bids on 'Ventilator' or 'Trauma' (supportive).
    // Staff bids on 'Staff' or 'Trauma'.
    let candidates = [];
    if (type === 'Trauma' || type === 'ICU Bed') {
      candidates = allResources.filter(r => r.type === 'ICU Bed');
    } else {
      candidates = allResources.filter(r => r.type === type);
    }

    if (candidates.length === 0) {
      // Fallback: let all resources bid
      candidates = allResources;
    }

    // Parameters for bidding
    const w_urgency = 0.4;
    const w_avail = 0.4;
    const w_dist = 0.2;

    // Define availability scores by status
    const statusAvailability = {
      'OPTIMUM': 1.0,
      'AVAILABLE': 1.0,
      'STANDBY': 0.8,
      'RESERVED': 0.2,
      'OCCUPIED': 0.1
    };

    // Define distances from Core Mass
    const resourceDistances = {
      'ICU-01': 5,
      'ICU-02': 2,
      'Vent-03': 10,
      'Staff-A': 1
    };

    // Bidding round execution
    let excludedResourceIds = [];
    let winningResource = null;
    let roundNum = 1;
    let finalBids = [];
    let loopCount = 0;

    // We loop up to 5 times to prevent infinite negotiation rounds
    while (roundNum <= 5 && loopCount < 10) {
      loopCount++;
      let activeBids = [];
      const score_urgency = (urgency / 100) * w_urgency * 10;

      for (const res of candidates) {
        if (excludedResourceIds.includes(res.id)) continue;

        const baseAvail = statusAvailability[res.status] || 0.5;
        const dist = resourceDistances[res.id] || 5;

        // Calculate score
        // score = (urgency / 100) * w_urgency * 10 + baseAvail * w_avail * 10 + (1 / dist) * w_dist * 10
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
          resource_id: res.id,
          score: score,
          breakdown_json: JSON.stringify(breakdown)
        });
      }

      if (activeBids.length === 0) break;

      // Sort bids by score descending
      activeBids.sort((a, b) => b.score - a.score);
      finalBids.push(...activeBids);

      const topBid = activeBids[0];
      const candidateResource = candidates.find(c => c.id === topBid.resource_id);

      // Perform DEPENDENCY CHECK
      // Scenario Check: ICU-01 lacks staffing if Staff-A is not free
      // For this demo, let's trigger a failure on ICU-01 to demonstrate counter-round negotiation.
      // If ICU-01 wins and has roundNum === 1, force a dependency failure due to "staffing matrix collapse".
      if (candidateResource.id === 'ICU-01' && roundNum === 1) {
        excludedResourceIds.push(candidateResource.id);
        roundNum++;
        continue;
      }

      // If no failure, we have our winner
      winningResource = candidateResource;
      break;
    }

    // If we didn't find any candidate, fall back to first candidate
    if (!winningResource && candidates.length > 0) {
      winningResource = candidates[0];
    }

    // Save final bids to DO SQL
    for (const bid of finalBids) {
      this.ctx.storage.sql.exec(
        "INSERT INTO bids (id, request_id, resource_id, score, breakdown_json) VALUES (?, ?, ?, ?, ?)",
        bid.id,
        bid.request_id,
        bid.resource_id,
        bid.score,
        bid.breakdown_json
      );
    }

    // Create decision
    const decisionId = "DEC-" + Math.floor(1000 + Math.random() * 9000);
    const explanation = winningResource
      ? `${winningResource.id} merged as the optimal host after ${roundNum > 1 ? 'Round ' + (roundNum - 1) + ' bypass. ' : ''}negotiation rounds. Score: ${finalBids.find(b => b.resource_id === winningResource.id)?.score}`
      : "No optimal resource found.";

    this.ctx.storage.sql.exec(
      "INSERT INTO decisions (id, request_id, winning_resource_id, round_num, explanation, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      decisionId,
      requestId,
      winningResource ? winningResource.id : null,
      roundNum,
      explanation,
      createdAt
    );

    // Update resource state
    if (winningResource) {
      this.ctx.storage.sql.exec(
        "UPDATE resources SET status = 'OCCUPIED' WHERE id = ?",
        winningResource.id
      );
    }

    // Update request state
    this.ctx.storage.sql.exec(
      "UPDATE requests SET status = 'LOCKED' WHERE id = ?",
      requestId
    );

    return {
      success: true,
      requestId,
      decisionId,
      winning_resource_id: winningResource ? winningResource.id : null,
      round_num: roundNum
    };
  }
}

// ----------------- Worker Routing -----------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const secret = env.SECRET || "emergency-negotiation-secret-987";

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Cookie",
          "Access-Control-Allow-Credentials": "true"
        }
      });
    }

    // Get session
    const sessionUser = await verifySession(request.headers.get("Cookie"), secret);

    // Setup CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": url.origin, // Allow credentials
      "Access-Control-Allow-Credentials": "true",
      "Content-Type": "application/json"
    };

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
        const hash = await hashPassword(password);

        // Fetch user from D1
        const dbUser = await env.DB.prepare("SELECT * FROM users WHERE username = ?")
          .bind(username)
          .first();

        if (dbUser && dbUser.password_hash === hash) {
          const expires = Date.now() + 86400 * 1000;
          const dataToSign = `${username}:${dbUser.role}:${expires}`;
          const sig = await signData(dataToSign, secret);
          const sessionVal = encodeURIComponent(`${dataToSign}:${sig}`);

          await logAudit(dbUser, "USER_LOGIN", username);

          return new Response(JSON.stringify({ success: true, user: { username, role: dbUser.role } }), {
            headers: {
              ...corsHeaders,
              "Set-Cookie": `session=${sessionVal}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`
            }
          });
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
          "Set-Cookie": `session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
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

    // Trigger Negotiation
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

      // If explanation exists and starts with cached narrative, return it
      // (Unless it's just the default rule-based one and we want to try to override with Gemini if present)
      if (decision.explanation && !decision.explanation.startsWith("DEC-")) {
        // If it starts with the ID, it's just the default generated message we want to expand.
        // If it's a rich description, return it!
        if (decision.explanation.includes("merged as the optimal host") && decision.explanation.length > 80) {
          return new Response(JSON.stringify({ explanation: decision.explanation }), { headers: corsHeaders });
        }
      }

      // Generate narrative
      let explanationText = "";

      if (env.GEMINI_API_KEY) {
        try {
          const prompt = `You are the explainability engine of an emergency resource allocation system.
Analyze this allocation decision and generate a professional, concise, reassuring explanation (1-2 sentences) of why it was made, styled in claymorphic/morphic terminology.
Decision Details:
- Decision ID: ${decision.id}
- Request ID: ${decision.request_id}
- Winner: ${decision.winning_resource_id}
- Round Number: ${decision.round_num}
- Default explanation details: ${decision.explanation}

Provide a plain text explanation suitable for a dashboard display.`;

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
          }
        } catch (err) {
          console.error("Gemini API call failed", err);
        }
      }

      // Fallback rule-based explanation
      if (!explanationText) {
        if (decision.winning_resource_id === "ICU-02" && decision.round_num > 1) {
          explanationText = "ICU-02 merged as the optimal host following the collapse of ICU-01's staffing matrix. The metamorphic alignment shows 98% compatibility with current trauma requirements.";
        } else {
          explanationText = `${decision.winning_resource_id} selected as the optimal host in Round ${decision.round_num} based on optimal capacity availability and core mass proximity parameters.`;
        }
      }

      // Cache explanation in DO
      await doStub.updateDecisionExplanation(decision.id, explanationText);

      return new Response(JSON.stringify({ explanation: explanationText }), { headers: corsHeaders });
    }

    // Serve static assets via the ASSETS binding
    return env.ASSETS.fetch(request);
  }
}
