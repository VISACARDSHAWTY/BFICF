import functools
import logging
import threading
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request

from gateway import (incidents, evidence as gw_evidence, correlations, response_proposals as rp, voting, execution,
                     decisions, devices, recovery as gw_recovery)
from gateway.errors import GatewayRevert, TransactionReverted, TransactionTimeout
from gateway.utils import incident_id_hash

from dic import config
from dic.controller import Conflict, DomainController
from dic.models import (CloseRequest, CorrelationSubmitRequest, DeviceQuarantineRequest, DeviceRequest,
                        EvidenceRequest, ExecutionAttestationRequest, ExecutionPlanRequest,
                        ExecutionReceiptRequest, IncidentRequest, ProposalRequest, RecoveryFinalizationRequest,
                        RecoveryRequest, RecoveryStartRequest, RecoveryValidationRequest, VoteCommitRequest,
                        VoteRevealRequest)
from dic.ports import PlanContext
from dic.transport import HttpTransport
from dic.util import h, to_jsonable

log = logging.getLogger("dic.api")


def _http_error(exc):
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, Conflict):
        return HTTPException(409, {"error": "CONFLICT", "detail": str(exc)})
    if isinstance(exc, GatewayRevert):
        return HTTPException(409, {"error": "CHAIN_REVERT", "reason": exc.reason, "function": exc.function})
    if isinstance(exc, TransactionTimeout):
        return HTTPException(504, {"error": "TIMEOUT", "detail": str(exc)})
    if isinstance(exc, TransactionReverted):
        return HTTPException(502, {"error": "TX_REVERTED", "detail": str(exc)})
    if isinstance(exc, PermissionError):
        return HTTPException(403, str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(400, str(exc))
    if isinstance(exc, LookupError):
        return HTTPException(404, str(exc))
    log.exception("unhandled error")
    return HTTPException(500, "Internal error (see the DIC log)")


def guarded(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return to_jsonable(fn(*args, **kwargs))
        except Exception as exc:                        
            raise _http_error(exc) from exc
    return wrapper


def create_app(controller: DomainController | None = None, api_key: str | None = None, run_loop: bool = True):
    key = api_key if api_key is not None else config.API_KEY
    lock = threading.Lock()

    @asynccontextmanager
    async def lifespan(app):
        if controller is not None:
            app.state.controller = controller
        if run_loop and getattr(app.state, "controller", None) is None:
            app.state.controller = DomainController(config.ACTIVE_DOMAIN, transport=HttpTransport())
        if run_loop and getattr(app.state, "controller", None) is not None:
            app.state.controller.start()
        yield
        if getattr(app.state, "controller", None) is not None:
            app.state.controller.stop()

    app = FastAPI(title="BFICF Domain Incident Controller", lifespan=lifespan)
    if controller is not None:
        app.state.controller = controller

    def get_controller(request: Request) -> DomainController:
        with lock:
            if getattr(request.app.state, "controller", None) is None:
                request.app.state.controller = DomainController(config.ACTIVE_DOMAIN, transport=HttpTransport())
            return request.app.state.controller

    def secure(request: Request, x_api_key: str | None = Header(default=None),
               domain: str | None = Query(default=None, description="accepted only if it equals this DIC's domain")):
        if key and x_api_key != key:
            raise HTTPException(401, "Missing or invalid X-API-Key")
        c = get_controller(request)
        if domain and domain.upper() != c.domain:
            raise HTTPException(400, f"This DIC serves {c.domain}; it cannot act as {domain.upper()}")
        return c

    @app.get("/health")
    def health(request: Request):
        c = getattr(request.app.state, "controller", None)
        return {"status": "healthy", "domain": c.domain if c else config.ACTIVE_DOMAIN, "auth": bool(key)}

    @app.get("/status")
    @guarded
    def status(c: DomainController = Depends(secure)):
        return c.status()

    @app.post("/incident")
    @guarded
    def submit_incident(incident: IncidentRequest, c: DomainController = Depends(secure)):
        return c.register_incident(incident)

    @app.get("/incident/{incident_id}")
    @guarded
    def retrieve_incident(incident_id: str, c: DomainController = Depends(secure)):
        row = c.store.get_incident_by_hash(incident_id) if incident_id.startswith("0x") else c.store.get_incident(incident_id)
        if row is None:
            raise LookupError("Incident not found")
        return row

    @app.get("/incident/{incident_id}/blockchain")
    @guarded
    def retrieve_blockchain_incident(incident_id: str, c: DomainController = Depends(secure)):
        return incidents.get_incident(c.client, incident_id)

    @app.get("/incident/{incident_id}/state")
    @guarded
    def retrieve_incident_state(incident_id: str, c: DomainController = Depends(secure)):
        return {"incident_id": incident_id, "state": incidents.get_incident_state(c.client, incident_id)}

    @app.post("/incident/{incident_id}/evidence")
    @guarded
    def add_evidence(incident_id: str, request: EvidenceRequest, c: DomainController = Depends(secure)):
        return c.commit_evidence(incident_id, request.evidence, request.kind)

    @app.get("/incident/{incident_id}/evidence")
    @guarded
    def list_evidence(incident_id: str, hash: str | None = None, c: DomainController = Depends(secure)):
        out = {"incident_id": incident_id, "committed_on_chain": gw_evidence.get_evidence_count(c.client, incident_id),
               "local": c.store.list_evidence(h(incident_id_hash(incident_id)))}
        if hash:
            out["verified"] = gw_evidence.verify_evidence(c.client, incident_id, hash)
        return out

    @app.post("/incident/{incident_id}/close")
    @guarded
    def close_incident(incident_id: str, request: CloseRequest, c: DomainController = Depends(secure)):
        return incidents.close_incident(c.client, incident_id, request.closure_record or {
            "incident_id": incident_id, "closed_by": c.domain})

    @app.post("/admin/incident/{incident_id}/reopen")
    @guarded
    def reopen_incident(incident_id: str, c: DomainController = Depends(secure)):
        return incidents.reopen_incident(c.client, incident_id)

    @app.post("/admin/incident/{incident_id}/force-escalate")
    @guarded
    def force_escalate(incident_id: str, c: DomainController = Depends(secure)):
        return incidents.force_escalate_approved(c.client, incident_id)

    @app.get("/observed/incidents")
    @guarded
    def observed_incidents(c: DomainController = Depends(secure)):
        return c.store.list_observed_incidents()

    @app.post("/correlation/submit")
    @guarded
    def submit_correlation(request: CorrelationSubmitRequest, c: DomainController = Depends(secure)):
        return c.submit_correlation(request.incident_id, request.result, request.confidence,
                                    request.affected_domains, request.algorithm_version)

    @app.get("/correlation/{incident_id}")
    @guarded
    def correlation_status(incident_id: str, c: DomainController = Depends(secure)):
        return correlations.get_correlation_status(c.client, incident_id)

    @app.post("/correlation/{incident_id}/attest")
    @guarded
    def attest_correlation(incident_id: str, c: DomainController = Depends(secure)):
        pending = correlations.get_correlation_status(c.client, incident_id)["pending"]
        if not pending["active"]:
            raise ValueError("No pending correlation result for this incident")
        return correlations.attest_correlation(c.client, incident_id, pending["result_hash"])

    @app.post("/proposal")
    @guarded
    def create_proposal(request: ProposalRequest, c: DomainController = Depends(secure)):
        return c.propose(request.incident_id, request.target_domain, request.target_resource, request.actions,
                         request.details, request.voting_duration)

    @app.get("/proposal/{proposal_id}")
    @guarded
    def retrieve_proposal(proposal_id: int, c: DomainController = Depends(secure)):
        return rp.get_response_proposal(c.client, proposal_id)

    @app.post("/proposal/{proposal_id}/expire")
    @guarded
    def expire_proposal(proposal_id: int, c: DomainController = Depends(secure)):
        return rp.expire_proposal(c.client, proposal_id)

    @app.post("/vote/commit")
    @guarded
    def submit_vote_commit(request: VoteCommitRequest, c: DomainController = Depends(secure)):
        return c.commit_vote(request.proposal_id, request.choice)

    @app.post("/vote/reveal")
    @guarded
    def submit_vote_reveal(request: VoteRevealRequest, c: DomainController = Depends(secure)):
        return c.reveal_vote(request.proposal_id, request.choice)

    @app.get("/vote/{proposal_id}")
    @guarded
    def retrieve_voting_session(proposal_id: int, c: DomainController = Depends(secure)):
        return {**voting.get_voting_session(c.client, proposal_id),
                "can_finalize": voting.can_finalize(c.client, proposal_id)[0]}

    @app.post("/vote/{proposal_id}/finalize")
    @guarded
    def finalize_vote_session(proposal_id: int, c: DomainController = Depends(secure)):
        return voting.finalize_voting(c.client, proposal_id)

    @app.get("/decision/{proposal_id}")
    @guarded
    def retrieve_decision(proposal_id: int, c: DomainController = Depends(secure)):
        return decisions.get_decision(c.client, proposal_id)

    @app.post("/execution/plan")
    @guarded
    def create_execution(request: ExecutionPlanRequest, c: DomainController = Depends(secure)):
        actions = [item.model_dump() for item in request.actions] if request.actions else None
        if actions is None:                                  # let the planner build it from proposal + decision
            prop = rp.get_response_proposal(c.client, request.proposal_id)
            decision = decisions.get_decision(c.client, request.proposal_id)
            if not decision.get("finalized") or decision["outcome_code"] > 3:
                raise ValueError("Decision is not final or does not authorise execution")
            actions = c.planner.plan_execution(PlanContext(
                domain=c.domain, incident_id_hash=prop["incident_id_hash"], classification="",
                vector=None, proposal_actions=prop["actions"], target_resource_hash=prop["target_resource_hash"],
                decided_action=decision["outcome"]))
        return execution.create_execution_plan(c.client, request.proposal_id, actions)

    @app.get("/execution/action/{action_id}")
    @guarded
    def retrieve_execution_action(action_id: int, c: DomainController = Depends(secure)):
        return execution.get_execution_action(c.client, action_id)

    @app.post("/execution/action/{action_id}/execute")
    @guarded
    def execute_action(action_id: int, c: DomainController = Depends(secure)):
        return c.execute_action_now(action_id)

    @app.post("/execution/action/{action_id}/receipt")
    @guarded
    def submit_execution_receipt(action_id: int, request: ExecutionReceiptRequest, c: DomainController = Depends(secure)):
        return execution.report_execution(c.client, action_id, request.receipt)

    @app.post("/execution/action/{action_id}/attest")
    @guarded
    def attest_execution(action_id: int, request: ExecutionAttestationRequest, c: DomainController = Depends(secure)):
        return execution.attest_action(c.client, action_id, request.valid)

    @app.get("/execution/proposal/{proposal_id}")
    @guarded
    def retrieve_execution_progress(proposal_id: int, c: DomainController = Depends(secure)):
        return execution.get_execution_progress(c.client, proposal_id)

    @app.post("/execution/proposal/{proposal_id}/escalate")
    @guarded
    def escalate_execution(proposal_id: int, c: DomainController = Depends(secure)):
        return execution.escalate_stalled_execution(c.client, proposal_id)

    @app.post("/device")
    @guarded
    def register_device(request: DeviceRequest, c: DomainController = Depends(secure)):
        return c.register_device(request.device, request.metadata)

    @app.get("/device/{device}")
    @guarded
    def retrieve_device(device: str, c: DomainController = Depends(secure)):
        return devices.get_device(c.client, device)

    @app.post("/device/{device}/quarantine")
    @guarded
    def quarantine_device(device: str, request: DeviceQuarantineRequest, c: DomainController = Depends(secure)):
        return devices.quarantine_device(c.client, device, request.reason)

    @app.post("/device/{device}/apply-decision/{proposal_id}")
    @guarded
    def apply_device_decision(device: str, proposal_id: int, c: DomainController = Depends(secure)):
        return devices.apply_decision(c.client, device, proposal_id)

    @app.post("/admin/device/{device}/revoke")
    @guarded
    def revoke_device(device: str, c: DomainController = Depends(secure)):
        return devices.revoke_device(c.client, device)

    @app.post("/recovery/start")
    @guarded
    def start_recovery(request: RecoveryStartRequest, c: DomainController = Depends(secure)):
        return c.start_recovery(request.device)

    @app.post("/recovery")
    @guarded
    def create_recovery_request(request: RecoveryRequest, c: DomainController = Depends(secure)):
        return gw_recovery.submit_recovery_request(c.client, request.device_id, request.remediation_hash,
                                                   request.ai_evaluation_hash, request.attestation_hash,
                                                   request.recovery_evidence_hash)

    @app.get("/recovery/events")
    @guarded
    def retrieve_recovery_events(from_block: int | None = None, c: DomainController = Depends(secure)):
        return gw_recovery.get_recovery_events(c.client, from_block=from_block)

    @app.get("/recovery/active/{device_id}")
    @guarded
    def retrieve_active_recovery(device_id: str, c: DomainController = Depends(secure)):
        return {"device_id": device_id, "request_id": gw_recovery.get_active_recovery_request(c.client, device_id)}

    @app.post("/recovery/{request_id}/validate")
    @guarded
    def validate_recovery_request(request_id: int, request: RecoveryValidationRequest, c: DomainController = Depends(secure)):
        return gw_recovery.validate_recovery(c.client, request_id, request.approved)

    @app.post("/recovery/{request_id}/finalize")
    @guarded
    def finalize_recovery_request(request_id: int, request: RecoveryFinalizationRequest, c: DomainController = Depends(secure)):
        return gw_recovery.finalize_recovery(c.client, request_id, request.successful, request.final_assessment_hash)

    @app.post("/recovery/{request_id}/expire")
    @guarded
    def expire_recovery(request_id: int, c: DomainController = Depends(secure)):
        return gw_recovery.expire_recovery_request(c.client, request_id)

    @app.get("/recovery/{request_id}")
    @guarded
    def retrieve_recovery_request(request_id: int, c: DomainController = Depends(secure)):
        return gw_recovery.get_recovery_request(c.client, request_id)

    @app.get("/tasks")
    @guarded
    def list_tasks(status: str | None = None, c: DomainController = Depends(secure)):
        return c.store.list_tasks(status)

    @app.post("/tasks/tick")
    @guarded
    def run_tick(c: DomainController = Depends(secure)):
        return c.tick()

    @app.get("/audit")
    @guarded
    def audit_log(incident: str | None = None, limit: int = 200, c: DomainController = Depends(secure)):
        ih = h(incident_id_hash(incident)) if incident else None
        return c.store.get_log(limit, ih)

    @app.get("/peer/blob/{hash_hex}")
    @guarded
    def peer_blob(hash_hex: str, c: DomainController = Depends(secure)):
        blob = c.serve_blob(hash_hex)
        if blob is None:
            raise LookupError("Blob not available")
        return blob

    return app


app = create_app()
