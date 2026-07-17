// Per-type Group Agents. Each agent owns the bidding logic for its own
// resource type; the Hub (NegotiationCoordinator) aggregates proposals
// across agents instead of scoring every resource in one shared loop.
// Scoring math is unchanged from the previous centralized implementation —
// this is a structural decentralization, not a behavior change.

const GROUP_AGENT_TYPES = [
  "Operating Room",
  "ICU Bed",
  "Staff",
  "Equipment",
  "Emergency Facility"
];

const STATUS_AVAILABILITY = {
  STANDBY: 1.0,
  AVAILABLE: 1.0,
  OPTIMUM: 0.9,
  RESERVED: 0.5,
  OCCUPIED: 0.2
};

// Create an agent for one resource type. `type` must be one of
// GROUP_AGENT_TYPES (matches public/index.html's groupAgents list 1:1).
function createGroupAgent(type) {
  return {
    type,

    // Score every candidate resource this agent owns for the given request.
    // Pure function: no DB access, independently testable.
    proposeBids(candidateResourcesOfMyType, request, weights) {
      const { urgency } = request;
      const { w_urgency, w_avail, w_dist } = weights;
      const score_urgency = (urgency / 100) * w_urgency * 10;

      return candidateResourcesOfMyType
        .filter(res => res.type === type)
        .map(res => {
          const baseAvail = STATUS_AVAILABILITY[res.status] || 0.5;
          const dist = res.distance || 5;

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

          return { resourceId: res.id, score, breakdown };
        });
    }
  };
}

export { GROUP_AGENT_TYPES, STATUS_AVAILABILITY, createGroupAgent };
