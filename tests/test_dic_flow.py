"""
Build-guide acceptance tests, run on the local chain with SEVEN DIC controllers (no FICF involved).

Phase 5 done-when : posting a synthetic incident to one DIC -> on-chain REGISTERED and the other DICs see the event.
Phase 7 done-when : a scripted scenario goes from detection to CLOSED with all domains participating, and each
                    failure path ends in a defined, documented state.
"""
import itertools

import pytest
from fastapi.testclient import TestClient

from gateway import decisions, devices, execution, incidents, recovery as gw_recovery, response_proposals as rp, voting
from gateway.utils import incident_id_hash
from dic.api import create_app
from dic.executor import ActionExecutor
from dic.models import IncidentRequest
from dic.util import h

COUNTER = itertools.count(1)


def _incident(uid, device=None, severity=7, itype="CYBER"):
    n = next(COUNTER)
    device = device or f"device-{n}-{uid}"
    return IncidentRequest(incident_id=f"INC-DIC-{n}-{uid}", incident_vector={"device_id": device, "signal": "beacon"},
                           incident_type=itype, severity=severity, detected_at=int(__import__("time").time()) - 5), device


def state(fed, req):
    return incidents.get_incident_state(fed.c["OEM"].client, req.incident_id)


def correlate(fed, req, affected=("EDGE", "CLOUD", "USER", "OEM")):
    return fed.c["CORRELATOR"].submit_correlation(req.incident_id, {"cluster": [req.incident_vector["device_id"]]},
                                                  "HIGH", list(affected), "algo-v1")


def proposal_id_of(fed, req):
    ih = h(incident_id_hash(req.incident_id))
    rows = fed.c["EDGE"].store.list_proposals_for_incident(ih)
    return rows[-1]["proposal_id"] if rows else None


# =================================================================================== PHASE 5
def test_phase5_post_incident_registers_on_chain_and_other_dics_see_it(fed, uid):
    app = create_app(controller=fed.c["EDGE"], api_key="secret", run_loop=False)
    api = TestClient(app)
    req, device = _incident(uid)

    assert api.post("/incident", json=req.model_dump()).status_code == 401                         # no key
    assert api.post("/incident?domain=OEM", json=req.model_dump(), headers={"X-API-Key": "secret"}).status_code == 400
    response = api.post("/incident", json=req.model_dump(), headers={"X-API-Key": "secret"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "REGISTERED" and body["transaction_hash"].startswith("0x") and body["evidence_hashes"]

    assert state(fed, req) == "REGISTERED"                                                          # on-chain record
    assert gw_ev_count(fed, req) == 1                                                               # evidence auto-committed
    ih = h(incident_id_hash(req.incident_id))
    others = ["OEM", "CLOUD", "USER", "SECAUTH"]
    assert fed.pump(lambda: all(fed.c[n].store.get_observed_incident(ih) for n in others))         # the other DICs saw it
    assert fed.c["OEM"].store.get_observed_incident(ih)["vector_commitment"] == body["vector_commitment"]

    stored = api.get(f"/incident/{req.incident_id}", headers={"X-API-Key": "secret"}).json()
    assert stored["status"] in ("REGISTERED",) and stored["classification"] == "CYBER"
    # re-posting the same incident is idempotent
    again = api.post("/incident", json=req.model_dump(), headers={"X-API-Key": "secret"})
    assert again.status_code == 200 and again.json()["transaction_hash"] == body["transaction_hash"]


def gw_ev_count(fed, req):
    from gateway import evidence
    return evidence.get_evidence_count(fed.c["EDGE"].client, req.incident_id)


def test_phase5_detected_at_in_the_future_is_rejected(fed, uid):
    req, _ = _incident(uid)
    req.detected_at = fed.c["EDGE"].client.chain_time() + 100000
    with pytest.raises(ValueError, match="future"):
        fed.c["EDGE"].register_incident(req)


# =================================================================================== PHASE 7 happy path
def test_phase7_detection_to_closed_then_recovery_all_domains_participate(fed, uid):
    req, device = _incident(uid)
    edge = fed.c["EDGE"]
    edge.register_device(device)                                   # the device exists in DeviceRegistry
    edge.register_incident(req)
    correlate(fed, req)

    assert fed.pump(lambda: state(fed, req) == "CLOSED"), f"stuck in {state(fed, req)}"

    pid = proposal_id_of(fed, req)
    assert decisions.get_decision(edge.client, pid)["outcome"] == "QUARANTINE"
    assert devices.get_device(edge.client, device)["state"] == "QUARANTINED"         # decision enforced on chain

    # every federation domain voted by policy, and the two assigned domains executed
    for name in ("OEM", "CLOUD", "EDGE", "USER"):
        vote = fed.c[name].store.get_vote(pid, fed.c[name].me)
        assert vote and vote["choice"] == "QUARANTINE" and vote["status"] == "REVEALED", name
    progress = execution.get_execution_progress(edge.client, pid)
    assert progress["complete"] and {a["action"] for a in progress["actions"]} == {"QUARANTINE", "BLOCK_TRAFFIC"}

    # the closure record on chain matches the stored record; the audit log tells the story
    closure = incidents.get_incident(edge.client, req.incident_id)["closure_hash"]
    assert edge.store.get_blob(closure)["kind"] == "CLOSURE"
    events = [r["event"] for r in edge.store.get_log(1000)]
    for expected in ("INCIDENT_REGISTERED", "PROPOSAL_CREATED", "VOTE_COMMITTED", "VOTE_REVEALED", "PLAN_CREATED",
                     "RECEIPT_REPORTED", "INCIDENT_CLOSED"):
        assert expected in events, expected
    assert "ACTION_ATTESTED" in [r["event"] for r in fed.c["USER"].store.get_log(1000)]

    # ---- recovery: owner starts, peers validate the signed attestation, verifier finalises ----
    request = edge.start_recovery(device)
    assert fed.pump(lambda: devices.get_device(edge.client, device)["state"] == "ACTIVE")
    assert gw_recovery.get_recovery_request(edge.client, request["request_id"])["successful"] is True
    assert any(r["event"] == "RECOVERY_FINALIZED" for r in fed.c["RECOVERY_VERIFIER"].store.get_log(100))


# =================================================================================== PHASE 7 failure paths
def test_failure_domain_never_reveals_decision_goes_on_with_the_rest(fed, uid):
    """One of four never votes (3/4 >= quorum 50%): non-participant is excluded, decision and closure still happen."""
    req, device = _incident(uid)
    fed.take_offline("USER")
    fed.c["EDGE"].register_incident(req)
    correlate(fed, req, affected=("EDGE", "CLOUD", "USER", "OEM"))
    assert fed.pump(lambda: state(fed, req) == "CLOSED")
    d = decisions.get_decision(fed.c["EDGE"].client, proposal_id_of(fed, req))
    assert d["outcome"] == "QUARANTINE" and d["valid_votes"] == 3 and d["eligible_voters"] == 4


def test_failure_quorum_lost_ends_escalated_then_secauth_reopens(fed, uid):
    """Voting starts, then three of four DICs go dark and never reveal -> 1/4 < quorum -> NO_QUORUM -> ESCALATED
    (an undecided incident is never silently closed). SECAUTH reopens it and the second round completes."""
    req, device = _incident(uid)
    fed.c["EDGE"].register_incident(req)
    correlate(fed, req)

    def voting_started():
        pid = proposal_id_of(fed, req)
        return pid is not None and voting.get_voting_session(fed.c["EDGE"].client, pid)["started"]

    assert fed.pump(voting_started)
    fed.take_offline("OEM", "CLOUD", "USER")                      # they never reveal
    assert fed.pump(lambda: state(fed, req) == "ESCALATED")
    pid = proposal_id_of(fed, req)
    decision = decisions.get_decision(fed.c["EDGE"].client, pid)
    assert decision["outcome"] == "NO_QUORUM" and decision["valid_votes"] == 1

    incidents.reopen_incident(fed.c["SECAUTH"].client, req.incident_id)                       # SECAUTH decision
    assert state(fed, req) == "CORRELATED"
    fed.offline.clear(); fed.bus.offline.clear()
    assert fed.pump(lambda: state(fed, req) == "CLOSED"), state(fed, req)                      # second round completes
    assert proposal_id_of(fed, req) > pid


def test_failure_double_commit_is_rejected_first_vote_stands(fed, uid):
    req, device = _incident(uid)
    fed.c["EDGE"].register_incident(req)
    correlate(fed, req)
    assert fed.pump(lambda: proposal_id_of(fed, req) is not None)       # proposal exists, nobody voted yet
    pid = proposal_id_of(fed, req)

    api = TestClient(create_app(controller=fed.c["EDGE"], api_key="k", run_loop=False))
    hdr = {"X-API-Key": "k"}
    first = api.post("/vote/commit", json={"proposal_id": pid, "choice": "QUARANTINE"}, headers=hdr)
    assert first.status_code == 200 and first.json()["status"] == "COMMITTED"
    second = api.post("/vote/commit", json={"proposal_id": pid, "choice": "PATCH"}, headers=hdr)
    assert second.status_code == 409 and second.json()["detail"]["error"] == "CONFLICT"
    assert fed.c["EDGE"].store.get_vote(pid, fed.c["EDGE"].me)["choice"] == "QUARANTINE"
    assert any(r["event"] == "DOUBLE_COMMIT_REJECTED" for r in fed.c["EDGE"].store.get_log(100))
    assert fed.pump(lambda: state(fed, req) == "CLOSED")                 # the vote that stands is the first one


def test_failure_receipt_never_arrives_and_proposer_offline_plan_by_peer_then_escalated(fed, uid):
    """Proposer (EDGE) goes offline right after proposing: another voter creates the plan after its grace period;
    EDGE's action never gets a receipt -> plan deadline -> ESCALATED (defined end state)."""
    req, device = _incident(uid)
    fed.c["EDGE"].register_incident(req)
    correlate(fed, req)
    assert fed.pump(lambda: proposal_id_of(fed, req) is not None)
    pid = proposal_id_of(fed, req)
    fed.take_offline("EDGE")

    assert fed.pump(lambda: state(fed, req) == "ESCALATED"), state(fed, req)
    progress = execution.get_execution_progress(fed.c["OEM"].client, pid)
    assert progress["created"] and progress["escalated"] and not progress["complete"]
    pending = [a for a in progress["actions"] if a["action"] == "QUARANTINE"]
    assert pending and pending[0]["status"] == "PENDING"                                        # EDGE never reported
    assert any(r["event"] == "PLAN_CREATED" for n in ("OEM", "CLOUD", "USER") for r in fed.c[n].store.get_log(500))


def test_failure_invalid_receipt_is_rejected_then_reexecuted_with_a_new_receipt(fed, uid):
    class TamperFirstAttempt(ActionExecutor):
        def execute(self, action, attempt):
            receipt = super().execute(action, attempt)
            if attempt == 1:
                receipt["proof"]["description"] = "tampered after hashing"
            return receipt

    fed.c["CLOUD"] = fed.factory("CLOUD", executor=TamperFirstAttempt("CLOUD"))
    fed.bus.register(fed.c["CLOUD"])
    req, device = _incident(uid)
    fed.c["EDGE"].register_incident(req)
    correlate(fed, req)

    assert fed.pump(lambda: state(fed, req) == "CLOSED"), state(fed, req)
    pid = proposal_id_of(fed, req)
    cloud_action = next(a for a in execution.get_execution_progress(fed.c["EDGE"].client, pid)["actions"]
                        if a["action"] == "BLOCK_TRAFFIC")
    record = fed.c["CLOUD"].store.get_execution_action_record(cloud_action["action_id"])
    assert record["attempt"] == 2 and cloud_action["status"] == "VERIFIED"
    assert any(r["event"] == "ACTION_ATTESTED" and not r["detail"]["valid"] for n in ("OEM", "EDGE", "USER")
               for r in fed.c[n].store.get_log(500))                                             # first receipt rejected


def test_failure_recovery_rejected_then_resubmitted_successfully(fed, uid):
    edge = fed.c["EDGE"]
    device = f"device-rec-{uid}"
    edge.register_device(device)
    devices.quarantine_device(edge.client, device, {"why": "test"})

    edge.recovery.score = 0.2                                                    # failed re-evaluation
    first = edge.start_recovery(device)
    assert fed.pump(lambda: gw_recovery.get_recovery_request(edge.client, first["request_id"])["status"] == 2)   # REJECTED
    assert devices.get_device(edge.client, device)["state"] == "QUARANTINED"
    assert gw_recovery.get_active_recovery_request(edge.client, device) == 0

    edge.recovery.score = 0.97
    second = edge.start_recovery(device)
    assert second["request_id"] != first["request_id"] and not second["from_cache"]
    assert fed.pump(lambda: devices.get_device(edge.client, device)["state"] == "ACTIVE")


def test_failure_lying_peer_cannot_make_a_domain_attest_a_wrong_payload(fed, uid):
    ctrl = fed.c["CLOUD"]
    ctrl.transport = type("Liar", (), {"fetch": lambda self, d, hh: {"kind": "RECEIPT", "payload": {"fake": True}}})()
    assert ctrl._fetch_blob("0x" + "ab" * 32, ["EDGE"]) is None                  # payload hash != requested hash
    assert ctrl.store.get_blob("0x" + "ab" * 32) is None


# =================================================================================== durability
def test_dics_survive_a_restart_in_the_middle_of_the_flow(fed, uid):
    req, device = _incident(uid)
    fed.c["EDGE"].register_incident(req)
    correlate(fed, req)
    fed.tick_all()                      # everybody has seen the events and queued tasks...
    fed.restart_all()                   # ...then ALL DICs crash and come back with the same databases
    assert fed.pump(lambda: state(fed, req) == "CLOSED"), state(fed, req)
