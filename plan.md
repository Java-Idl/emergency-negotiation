FINAL PLAN — PS-004: Multi-Agent Negotiation for Emergency Resource Reallocation

Stack: vanilla html-css-js · SQLite (better-sqlite3) · D3 or raw canvas for viz · Render for deploy (not Vercel — filesystem persistence) · polling, not WebSockets.

Data model (SQLite):

resources(id, type, name, capacity, status, tenant/location)
requests(id, type, urgency, status, created_at)
bids(id, request_id, resource_id, score, urgency_w, availability_w, distance_w, breakdown_json)
decisions(id, request_id, winning_resource_id, round_num, explanation, created_at)
users(id, username, password_hash, role) -- admin | viewer
audit_log(id, user_id, action, target, timestamp) -- append-only, no UPDATE/DELETE route

Build order (5h, front-load the demo moment):

    Scoring engine + concurrency lock (~1h)
        Deterministic weighted bid: score = urgency*w1 + availability*w2 + (1/distance)*w3
        Wrap allocation in a DB transaction/row lock — non-negotiable, prevents double-booking on stage.

    Live negotiation visualization (~1.5h) — build this second, not last, so it survives if time runs short
        Canvas/D3: resource nodes fixed, incoming request pulses in, bid edges animate with scores, winner node highlights + locks.
        Poll /api/state every 1–2s, no sockets.

    Auth split: admin vs viewer (~1h)
        Admin triggers/approves allocations, viewer read-only on dashboard + decision log.
        This is your real attack surface for Phase 2 — build it correctly (server derives role from session, never trusts client-sent role).

    Counter-round negotiation (~30m)
        If winning resource fails a dependency check (e.g. ICU bed wins, no staff free), re-broadcast excluding it. Makes "negotiation" claim literally true, not just an auction.

    Audit log + seed/reset button (~30m)
        Append-only log table (no update/delete endpoints).
        Reset button reloads a canned scenario — demo insurance.

    LLM explanation endpoint (~30m)
        One route: send decision + score breakdown to your own API key → plain-English summary, cached per decision, shown in explainability panel.
        README: disclose provider + model version, state clearly the scoring engine itself is deterministic/rule-based by design (not the AI feature) to avoid the BYOK build-phase flag.

Demo script (2 min): seed scenario → 2 simultaneous emergency requests fire → watch bids animate live → one triggers counter-round → click a decision → explanation panel shows math + LLM summary → flip to viewer login, show it can't allocate.

Known limitations to state upfront in README (turns weaknesses into credibility): single-node concurrency lock (fine for demo scale, not distributed-safe), scoring weights are static/tunable not learned, LLM call is explanation-only, not decision-making.

Ready to scaffold the repo (schema + routes) whenever you say go.


What it is, in plain terms:

Hospitals have limited stuff — ICU beds, operating rooms, staff, equipment. During an emergency (mass casualty event, sudden surge, equipment failure), multiple urgent needs compete for the same limited resources, and decisions get made under pressure, often without a clear record of why one patient/department got priority over another.

Your platform simulates this as a negotiation instead of a manual decision:

The core idea:
Every resource (an ICU bed, a surgeon, a ventilator) is treated as its own "agent" — not a passive row in a database, but something that actively bids for requests based on its own state. When an emergency request comes in ("need ICU bed, urgency 9/10"), every eligible resource-agent calculates a score for how well it can serve that request — based on urgency, its own availability, distance, cost — and the highest-scoring bid wins. The resource locks, the decision and its full reasoning get logged.

If the winning resource turns out to be unusable for some downstream reason (bed wins the bid, but no staff is free to run it), the system re-runs the negotiation excluding that resource — a second round, which is what makes it negotiation rather than just an auction.

Why this matters (the pitch):
The real problem in emergency reallocation isn't just "make a decision fast" — it's "make a decision fast and be able to explain it afterward" for accountability, audits, and trust. Most systems either automate silently (a black box) or stay fully manual (slow, inconsistent). This gives you speed with a visible, inspectable reasoning trail per decision.

What makes it demoable and not just a backend script:
A live visual — resource nodes on screen, a request pulses in, you watch bids animate as scored edges, the winner highlights and locks in real time. That's the "wow" moment: judges see the negotiation happen instead of reading a log.

Where AI actually fits (and where it deliberately doesn't):
The scoring/negotiation logic is fully deterministic and rule-based — that's intentional, because in a life-critical system you want explainable math, not an opaque model making the call. The one place you use a real LLM call (satisfying the hackathon's BYOK rule) is turning the score breakdown into a plain-English explanation for a human dashboard — "why did OR-2 win over OR-4" in a sentence, not a black box.

Roles: an admin view (can see/trigger reallocation) and a viewer view (read-only) — this also gives you a real access-control boundary, which matters in the event's live attack/defend phase.

End-to-end story for a judge in under 2 minutes: emergency request comes in → agents bid live on screen → winner locks → click the decision → see the score math and the AI's plain-English summary → show the viewer role can't touch any of it.
