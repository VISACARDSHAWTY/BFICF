"""Every wrapper against the real contracts: the full incident lifecycle plus the edge cases
that used to break (re-proposal, re-attestation, device/recovery, decisions)."""
import pytest

from gateway import (incidents, evidence, correlations, response_proposals as rp, voting, execution,
                     decisions, devices, recovery, domains)
from gateway.errors import GatewayRevert
from gateway.hashing import generate_commitment
from gateway.utils import resource_id
from conftest import to_correlated, to_approved, vote_and_finalize


def _hashes(start):
    return ["0x" + f"{i:02x}" * 32 for i in range(start, start + 4)]


def test_domains_and_roles(clients):
    assert domains.is_active_domain(clients["EDGE"])
    assert domains.is_correlator(clients["CORRELATOR"])
    assert domains.is_security_authority(clients["SECAUTH"])
    assert not domains.is_correlator(clients["EDGE"])
    assert domains.get_domain(clients["EDGE"], "EDGE")["status"] == "ACTIVE"
    assert domains.get_governance_params(clients["EDGE"])["commit_window_seconds"] == 60


def test_correlation_requires_the_correlator_role(clients, uid):
    edge = clients["EDGE"]
    iid = f"INC-role-{uid}"
    incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 3, edge.chain_time())
    with pytest.raises(GatewayRevert, match="Not correlator"):
        correlations.submit_correlation(edge, iid, {"c": 1}, "HIGH", ["EDGE", "CLOUD"], "v1")


def test_correlation_attestation_flow_and_status(clients, uid):
    edge = clients["EDGE"]
    iid = f"INC-corr-{uid}"
    incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 3, edge.chain_time())
    sub = correlations.submit_correlation(clients["CORRELATOR"], iid, {"c": 1}, "HIGH",
                                          ["EDGE", "CLOUD", "USER"], "v1")
    status = correlations.get_correlation_status(edge, iid)
    assert status["pending"]["active"] and status["pending"]["required"] == 2 and not status["finalized"]

    correlations.attest_correlation(clients["EDGE"], iid, sub["result_hash"])
    assert incidents.get_incident_state(edge, iid) == "REGISTERED"
    correlations.attest_correlation(clients["CLOUD"], iid, sub["result_hash"])
    assert incidents.get_incident_state(edge, iid) == "CORRELATED"
    assert correlations.get_correlation_status(edge, iid)["finalized"]


def test_evidence_commit_and_verify(clients, uid):
    edge = clients["EDGE"]
    iid = f"INC-ev-{uid}"
    incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 3, edge.chain_time())
    assert not evidence.incident_has_evidence(edge, iid)
    r = evidence.commit_evidence(edge, iid, {"pcap": "x"})
    assert evidence.verify_evidence(edge, iid, r["evidence_hash"])
    assert evidence.verify_evidence_data(edge, iid, {"pcap": "x"})
    assert not evidence.verify_evidence_data(edge, iid, {"pcap": "tampered"})
    raw = evidence.commit_evidence(edge, iid, b"raw-bytes")
    assert evidence.verify_evidence_data(edge, iid, b"raw-bytes") and raw["evidence_hash"].startswith("0x")
    assert evidence.get_evidence_count(edge, iid) == 2


def test_proposal_id_comes_from_the_event(clients, uid):
    iid1 = to_correlated(clients, uid, "pid1")
    iid2 = to_correlated(clients, uid, "pid2")
    a = rp.create_response_proposal(clients["EDGE"], iid1, "EDGE", f"d1-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    b = rp.create_response_proposal(clients["EDGE"], iid2, "EDGE", f"d2-{uid}", ["QUARANTINE"], {"x": 2}, 600)
    assert b["proposal_id"] == a["proposal_id"] + 1
    got = rp.get_response_proposal(clients["EDGE"], a["proposal_id"])
    assert got["status"] == "PENDING" and len(got["eligible_voters"]) == 3


def test_full_lifecycle_through_the_gateway(clients, advance, uid):
    edge, cloud, user = clients["EDGE"], clients["CLOUD"], clients["USER"]
    iid, pid, device = to_approved(clients, advance, uid, "life")

    d = decisions.get_decision(edge, pid)
    assert d["finalized"] and d["outcome"] == "QUARANTINE" and d["quorum_reached"]
    assert incidents.get_incident_state(edge, iid) == "APPROVED"

    plan = execution.create_execution_plan(edge, pid, [
        {"responsible_domain": "EDGE", "action": "QUARANTINE", "details": {"step": 1}},
        {"responsible_domain": "CLOUD", "action": "BLOCK_TRAFFIC", "details": {"step": 2}}])
    a1, a2 = plan["action_ids"]
    assert plan["status"] == "EXECUTION_PLAN_CREATED" and plan["tx_status"] == "SUCCESS"

    execution.report_execution(edge, a1, {"receipt": "a"})
    execution.report_execution(cloud, a2, {"receipt": "b"})
    execution.attest_action(cloud, a1, True)
    execution.attest_action(user, a2, True)

    progress = execution.get_execution_progress(edge, pid)
    assert progress["complete"] and progress["verified_actions"] == 2
    assert incidents.get_incident_state(edge, iid) == "VERIFIED"

    closed = incidents.close_incident(user, iid, {"summary": "resolved"})
    assert closed["status"] == "CLOSED"
    info = incidents.get_incident(edge, iid)
    assert info["state"] == "CLOSED" and info["closure_hash"] == generate_commitment({"summary": "resolved"})


def test_progress_without_plan_does_not_crash(clients, uid):
    iid = to_correlated(clients, uid, "noplan")
    p = rp.create_response_proposal(clients["EDGE"], iid, "EDGE", f"dnp-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    assert execution.get_execution_progress(clients["EDGE"], p["proposal_id"]) == {
        "proposal_id": p["proposal_id"], "created": False}


def test_reattestation_after_rejection_and_new_receipt(clients, advance, uid):
    """The attestation key used to ignore the receipt, so the second attestation was a stale cache hit."""
    edge, cloud = clients["EDGE"], clients["CLOUD"]
    iid, pid, _ = to_approved(clients, advance, uid, "reatt")
    plan = execution.create_execution_plan(edge, pid, [
        {"responsible_domain": "EDGE", "action": "QUARANTINE", "details": {"s": 1}}])
    (a1,) = plan["action_ids"]

    execution.report_execution(edge, a1, {"receipt": "bad"})
    assert execution.attest_action(cloud, a1, False)["action_status"] == "FAILED"

    with pytest.raises(ValueError, match="differ"):
        execution.report_execution(edge, a1, {"receipt": "bad"})
    execution.report_execution(edge, a1, {"receipt": "good"})

    result = execution.attest_action(cloud, a1, True)
    assert result["from_cache"] is False and result["action_status"] == "VERIFIED"


def test_decision_outcomes_no_action_and_no_quorum(clients, advance, uid):
    edge = clients["EDGE"]
    iid = to_correlated(clients, uid, "noact")
    p = rp.create_response_proposal(edge, iid, "EDGE", f"dna-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    vote_and_finalize(clients, advance, p["proposal_id"], ("NO_ACTION", "NO_ACTION", "MONITOR"))
    assert decisions.get_decision(edge, p["proposal_id"])["outcome"] == "NO_ACTION"
    assert incidents.get_incident_state(edge, iid) == "CLOSED"

    iid2 = to_correlated(clients, uid, "noquorum")
    p2 = rp.create_response_proposal(edge, iid2, "EDGE", f"dnq-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    vote_and_finalize(clients, advance, p2["proposal_id"], ("QUARANTINE", None, None))
    assert decisions.get_decision(edge, p2["proposal_id"])["outcome"] == "NO_QUORUM"
    assert incidents.get_incident_state(edge, iid2) == "ESCALATED"


def test_reproposal_after_expiry_creates_a_new_proposal(clients, advance, uid):
    """Used to return the cached result of the expired proposal and send nothing."""
    edge, sec = clients["EDGE"], clients["SECAUTH"]
    iid = to_correlated(clients, uid, "repro")
    first = rp.create_response_proposal(edge, iid, "EDGE", f"drp-{uid}", ["QUARANTINE"], {"x": 1}, 300)

    advance(301)
    rp.expire_proposal(clients["OEM"], first["proposal_id"])
    assert incidents.get_incident_state(edge, iid) == "ESCALATED"
    incidents.reopen_incident(sec, iid)
    assert incidents.get_incident_state(edge, iid) == "CORRELATED"

    second = rp.create_response_proposal(edge, iid, "EDGE", f"drp-{uid}", ["QUARANTINE"], {"x": 1}, 300)
    assert second["from_cache"] is False
    assert second["proposal_id"] > first["proposal_id"]
    assert rp.get_response_proposal(edge, second["proposal_id"])["status"] == "PENDING"

    again = rp.create_response_proposal(edge, iid, "EDGE", f"drp-{uid}", ["QUARANTINE"], {"x": 1}, 300)
    assert again["proposal_id"] == second["proposal_id"] and again["from_cache"] is True


def test_stalled_execution_escalates(clients, advance, uid):
    edge = clients["EDGE"]
    iid, pid, _ = to_approved(clients, advance, uid, "stall")
    execution.create_execution_plan(edge, pid, [
        {"responsible_domain": "EDGE", "action": "QUARANTINE", "details": {"s": 1}}])
    with pytest.raises(GatewayRevert, match="Deadline not reached"):
        execution.escalate_stalled_execution(clients["OEM"], pid)
    advance(3601)
    execution.escalate_stalled_execution(clients["OEM"], pid)
    assert incidents.get_incident_state(edge, iid) == "ESCALATED"


def test_vote_store_reveal_without_salt_and_change_before_commit(clients, advance, uid):
    edge = clients["EDGE"]
    iid = to_correlated(clients, uid, "salt")
    p = rp.create_response_proposal(edge, iid, "EDGE", f"dsalt-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    pid = p["proposal_id"]
    voting.start_voting(edge, pid)

    first = voting.commit_vote(edge, pid, "PATCH")
    assert "salt" not in first                                   # secret not leaked in the result
    assert voting.get_stored_vote(edge, pid)[0] == "PATCH"

    # a vote that has NOT been committed on-chain yet may still change its choice
    user = clients["USER"]
    voting._load_or_create_vote_salt(user, pid, 3)
    voting._load_or_create_vote_salt(user, pid, 0, allow_replace=True)
    assert voting.get_stored_vote(user, pid)[0] == "QUARANTINE"

    advance(61)
    assert voting.reveal_vote(edge, pid)["status"] == "REVEALED"   # no choice/salt needed


def test_device_lifecycle_bound_to_the_decision(clients, advance, uid):
    edge, cloud, verifier = clients["EDGE"], clients["CLOUD"], clients["RECOVERY_VERIFIER"]
    device = f"device-lifecycle-{uid}"

    iid, pid, _ = to_approved(clients, advance, uid, "dev", device=device)
    devices.register_device(edge, device, {"model": "cam-1"})
    assert devices.get_device(edge, device)["state"] == "ACTIVE"
    assert devices.device_id(device) == resource_id(device)   # proposals and devices share ONE id function

    devices.apply_decision(cloud, device, pid)
    assert devices.get_device(edge, device)["state"] == "QUARANTINED"

    req = recovery.submit_recovery_request(edge, device, *_hashes(1))
    rid = req["request_id"]
    assert recovery.get_active_recovery_request(edge, device) == rid
    recovery.validate_recovery(cloud, rid, True)
    assert devices.get_device(edge, device)["state"] == "RECOVERING"
    recovery.finalize_recovery(verifier, rid, True, "0x" + "ab" * 32)
    assert devices.get_device(edge, device)["state"] == "ACTIVE"
    assert recovery.get_recovery_request(edge, rid)["successful"] is True


def test_recovery_resubmission_after_expiry_creates_a_new_request(clients, advance, uid):
    edge = clients["EDGE"]
    device = f"device-reexp-{uid}"
    devices.register_device(edge, device)
    devices.quarantine_device(edge, device, {"why": "test"})

    first = recovery.submit_recovery_request(edge, device, *_hashes(5))
    advance(3601)
    recovery.expire_recovery_request(clients["OEM"], first["request_id"])
    second = recovery.submit_recovery_request(edge, device, *_hashes(5))   # identical hashes
    assert second["from_cache"] is False and second["request_id"] != first["request_id"]


def test_security_authority_revoke(clients, uid):
    edge, sec = clients["EDGE"], clients["SECAUTH"]
    device = f"device-revoke-{uid}"
    devices.register_device(edge, device)
    devices.revoke_device(sec, device)
    assert devices.get_device(edge, device)["state"] == "REVOKED"
