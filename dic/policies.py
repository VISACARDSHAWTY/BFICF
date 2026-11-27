from dic.config import ACTION_OWNERS, PROPOSAL_VOTING_SECONDS, VECTOR_RESOURCE_KEYS
from dic.ports import PlanContext, ProposalPlan, VoteContext

PRIMARY = ("QUARANTINE", "PATCH", "REVOKE", "MONITOR")

PREFERENCE = {
    "CYBER": ("QUARANTINE", "REVOKE", "MONITOR"),
    "HARDWARE": ("QUARANTINE", "REVOKE", "MONITOR"),
    "SOFTWARE": ("PATCH", "QUARANTINE", "MONITOR"),
}

PROPOSED_ACTIONS = {
    "CYBER": ["QUARANTINE", "BLOCK_TRAFFIC"],
    "HARDWARE": ["QUARANTINE", "MONITOR"],
    "SOFTWARE": ["PATCH", "MONITOR"],
}


class RuleBasedVotePolicy:
    

    def __init__(self, min_signal=0.3, low_severity=2):
        self.min_signal = min_signal
        self.low_severity = low_severity

    def decide(self, ctx: VoteContext):
        if ctx.severity <= self.low_severity:
            return "MONITOR", f"severity {ctx.severity} <= {self.low_severity}"
        if ctx.signal is not None and ctx.signal < self.min_signal:
            return "MONITOR", f"local signal {ctx.signal:.2f} < {self.min_signal}"

        offered = [a for a in ctx.proposal_actions if a in PRIMARY]
        for choice in PREFERENCE.get(ctx.incident_type, ("MONITOR",)):
            if choice in offered or choice == "MONITOR":
                return choice, f"{ctx.classification}: preferred offered action {choice}"
        return "MONITOR", "no preferred action offered"


class RuleBasedPlanner:
    def __init__(self, voting_duration=None, action_owners=None):
        self.voting_duration = voting_duration or PROPOSAL_VOTING_SECONDS
        self.owners = action_owners or ACTION_OWNERS

    @staticmethod
    def _resource(vector):
        for key in VECTOR_RESOURCE_KEYS:
            value = (vector or {}).get(key)
            if isinstance(value, str) and value:
                return value
        return None

    def propose(self, ctx: PlanContext):
        resource = self._resource(ctx.vector)
        if resource is None:
            return None                     
        incident_type = ctx.classification.replace("CRITICAL_", "")
        actions = list(PROPOSED_ACTIONS.get(incident_type, ["MONITOR"]))
        return ProposalPlan(
            target_domain=ctx.domain,
            target_resource=resource,
            actions=actions,
            details={"incident_id_hash": ctx.incident_id_hash, "classification": ctx.classification,
                     "reason": "automatic proposal by the registering domain"},
            voting_duration=self.voting_duration)

    def plan_execution(self, ctx: PlanContext):
        actions = [ctx.decided_action]
        if "BLOCK_TRAFFIC" in ctx.proposal_actions and "BLOCK_TRAFFIC" not in actions:
            actions.append("BLOCK_TRAFFIC")
        return [{
            "responsible_domain": self.owners[action],
            "action": action,
            "details": {"incident_id_hash": ctx.incident_id_hash, "proposal_target": ctx.target_resource_hash,
                        "instruction": action.lower()},
        } for action in actions]
