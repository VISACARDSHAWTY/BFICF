
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class CorrelationResult:
    result: dict
    confidence: str                  
    affected_domains: list
    algorithm_version: str = "v1"


class CorrelationEngine(Protocol):
    def compute(self, incident_id: str, context: dict) -> CorrelationResult: ...


class NullCorrelationEngine:
    def compute(self, incident_id, context):
        raise NotImplementedError(
            "No correlation engine configured (Phase 6). Submit the result yourself via POST /correlation/submit.")


@dataclass
class VoteContext:
    domain: str
    incident_type: str               
    severity: int
    classification: str
    proposal_actions: list         
    has_local_evidence: bool = False
    signal: float | None = None      
    extra: dict = field(default_factory=dict)


class VotePolicy(Protocol):
    def decide(self, ctx: VoteContext) -> tuple[str, str]: ...      


class SignalProvider(Protocol):
    def signal(self, incident_id_hash: str) -> float | None: ...


@dataclass
class ProposalPlan:
    target_domain: str
    target_resource: str
    actions: list
    details: Any
    voting_duration: int


@dataclass
class PlanContext:
    domain: str
    incident_id_hash: str
    classification: str
    vector: dict | None
    proposal_actions: list
    target_resource_hash: str
    decided_action: str | None = None
    extra: dict = field(default_factory=dict)


class ResponsePlanner(Protocol):
    def propose(self, ctx: PlanContext) -> ProposalPlan | None: ...
    def plan_execution(self, ctx: PlanContext) -> list: ...         


class RecoveryEvaluator(Protocol):
    def produce(self, device: str, device_hash: str, context: dict) -> dict: ...
    def validate(self, artifacts: dict, metadata: dict | None, context: dict) -> tuple[bool, str]: ...
    def final_assessment(self, artifacts: dict, metadata: dict | None, context: dict) -> tuple[bool, dict]: ...
