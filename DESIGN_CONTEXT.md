# Emergency Resource Reallocation Network

## Design Context

### Users
**ER charge nurses and floor coordinators** operating the system during live, high-stakes incidents. These are trained clinical professionals who:
- Are under cognitive load and time pressure during use
- Need to trust the system implicitly — wrong information or confusing UI can cost lives
- Are not tech-averse, but their primary attention is on patient outcomes, not the software
- May be checking the screen while physically moving around a unit
- Require fast information scanning — no hunting for data

The secondary user is a **hospital administrator / Orchestrator** who oversees the network, manages scenarios, and has full control authority.

---

### Brand Personality
**Precise · Clinical · Authoritative**

This system carries weight. It represents life-or-death decisions. The UI must feel:
- Like a trusted medical instrument, not a consumer app
- Controlled and reliable — no decorative noise
- Confident in every piece of data it presents

---

### Emotional Goals
**Calm confidence** — even in a mass-casualty scenario, the interface should communicate that the system is handling it, resources are being allocated, and the user is in control. Panic from the UI is unacceptable. The visual language should reduce anxiety, not amplify it.

---

### Aesthetic Direction
- **Light mode only** — the app is used in bright hospital environments
- **Claymorphism design language** already established: soft neumorphic shadows, blob shapes, warm ivory/cream surfaces (`#faf7f5`, `#fdfaf8`)
- **Warm-neutral palette** centred on terracotta primary (`#b05e41`), soft brown secondary (`#8c6c5a`), amber tertiary (`#a67c52`)
- **Typography**: Inter for UI text (clear, humanist, trustworthy), JetBrains Mono for numeric data (scores, IDs, timestamps) — monospace data is instantly scannable
- **Material Symbols** for all iconography — consistent, filled/outlined weight variation conveys hierarchy
- **Animations must reinforce state, not entertain**: ping for live status, dash animation for active negotiation flows, pulse for pending actions — never decorative

**Anti-reference**: Avoid anything that looks like a consumer social or gaming app. No neon colours, no dark glassmorphism, no flashy gradients. This is not a dashboard for showing off — it is a command surface for high-stakes clinical decisions.

---

### Design Principles

1. **Information before aesthetics** — Every visual element must earn its place by communicating state, priority, or hierarchy. Decoration that does not carry meaning must be eliminated.

2. **Status is always visible** — At any moment, an ER coordinator glancing at the screen must immediately understand: which resources are occupied, which requests are pending, and what the system is currently doing. No hunting, no drilling down.

3. **Trust is built through transparency** — Show the reasoning (bid scores, round histories, AI justification). The system's authority comes from being legible, not opaque. Every allocation decision should be explainable in plain language.

4. **Calm under pressure** — Animations, colour choices, and copy must reduce cognitive load during crises. Use motion to confirm actions, not to attract attention. Urgency should be communicated through data (urgency scores, status badges) not through visual panic.

5. **Role-aware surfaces** — The Orchestrator (admin) and Observer (viewer) must always have a visually distinct experience. Control actions should feel consequential — not easily triggered by accident.
