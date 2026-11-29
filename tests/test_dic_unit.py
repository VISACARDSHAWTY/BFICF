"""DIC building blocks that need no chain."""
import pytest

import conftest  # noqa: F401  (environment before imports)
from dic.classifier import classify_incident, classify_values
from dic.executor import ActionExecutor, receipt_digest, validate_receipt
from dic.models import IncidentRequest
from dic.policies import RuleBasedPlanner, RuleBasedVotePolicy
from dic.ports import PlanContext, VoteContext
from dic.recovery_agent import SimulatedRecoveryEvaluator
from dic.store import Store
from dic.validator import validate_incident

HASH = "0x" + "11" * 32


def _req(**kw):
    base = {"incident_id": "INC-1", "incident_vector": {"device_id": "dev-1"}, "incident_type": "CYBER",
            "severity": 7, "detected_at": 1700000000}
    return IncidentRequest(**{**base, **kw})


def test_validator_accepts_and_normalises():
    assert validate_incident(_req(incident_id="  INC-9 "))["incident_id"] == "INC-9"


@pytest.mark.parametrize("bad", ["has space", "", "../x", "0x" + "ab" * 32, "a" * 200])
def test_validator_rejects_bad_ids(bad):
    with pytest.raises(ValueError):
        validate_incident(_req(incident_id=bad))


def test_validator_rejects_empty_and_non_canonical_vectors():
    with pytest.raises(ValueError):
        validate_incident(_req(incident_vector={}))
    with pytest.raises(ValueError):
        validate_incident(_req(incident_vector={"x": float("nan")}))


def test_classifier():
    assert classify_values("cyber", 8) == "CRITICAL_CYBER"
    assert classify_incident({"incident_type": "hardware", "severity": 3}) == "HARDWARE"
    with pytest.raises(ValueError):
        classify_values("OTHER", 1)


def test_vote_policy_rules():
    policy = RuleBasedVotePolicy()
    ctx = lambda **kw: VoteContext(domain="EDGE", incident_type="CYBER", severity=7, classification="CYBER",
                                   proposal_actions=["QUARANTINE", "BLOCK_TRAFFIC"], **kw)
    assert policy.decide(ctx())[0] == "QUARANTINE"
    assert policy.decide(ctx(signal=0.1))[0] == "MONITOR"
    low = VoteContext("EDGE", "CYBER", 1, "CYBER", ["QUARANTINE"])
    assert policy.decide(low)[0] == "MONITOR"
    soft = VoteContext("OEM", "SOFTWARE", 6, "SOFTWARE", ["PATCH", "MONITOR"])
    assert policy.decide(soft)[0] == "PATCH"
    assert policy.decide(VoteContext("OEM", "SOFTWARE", 6, "SOFTWARE", ["BLOCK_TRAFFIC"]))[0] == "MONITOR"


def test_planner_proposes_and_assigns_owners():
    planner = RuleBasedPlanner()
    plan = planner.propose(PlanContext("EDGE", HASH, "CYBER", {"device_id": "dev-1"}, [], ""))
    assert plan.target_resource == "dev-1" and plan.actions == ["QUARANTINE", "BLOCK_TRAFFIC"]
    assert planner.propose(PlanContext("EDGE", HASH, "CYBER", {"x": 1}, [], "")) is None   # no resource -> manual

    steps = planner.plan_execution(PlanContext("EDGE", HASH, "CYBER", None, ["QUARANTINE", "BLOCK_TRAFFIC"], HASH,
                                               decided_action="QUARANTINE"))
    assert [(s["responsible_domain"], s["action"]) for s in steps] == [("EDGE", "QUARANTINE"), ("CLOUD", "BLOCK_TRAFFIC")]
    steps = planner.plan_execution(PlanContext("EDGE", HASH, "CYBER", None, ["QUARANTINE"], HASH, decided_action="PATCH"))
    assert [(s["responsible_domain"], s["action"]) for s in steps] == [("OEM", "PATCH")]


def test_receipt_validation_catches_tampering():
    action = {"action_id": 3, "action": "REVOKE", "responsible_domain": "0xabc", "target_resource_hash": HASH}
    resolve = lambda d: "0xabc"
    receipt = ActionExecutor("CLOUD").execute(action, 1)
    assert validate_receipt(receipt, action, resolve) == (True, "ok")
    for mutate, reason in [(lambda r: r["proof"].update(description="x"), "digest"),
                           (lambda r: r.update(action="PATCH"), "action mismatch"),
                           (lambda r: r.update(resource_id="0x" + "22" * 32), "resource"),
                           (lambda r: r.update(status="FAILED"), "status"),
                           (lambda r: r.update(timestamp=10 ** 12), "timestamp")]:
        bad = ActionExecutor("CLOUD").execute(action, 1)
        mutate(bad)
        ok, why = validate_receipt(bad, action, resolve)
        assert not ok and reason in why


def test_store_tasks_are_idempotent_and_ordered(tmp_path):
    s = Store(tmp_path / "s.sqlite3")
    assert s.enqueue("a", "k", 10, {"x": 1}) and not s.enqueue("a", "k", 10, {"x": 1})
    s.enqueue("b", "k", 5, {})
    assert [t["task_key"] for t in s.due_tasks(100)] == ["b", "a"]
    assert s.due_tasks(4) == [] and s.next_task_time() == 5
    s.finish_task("b", "DONE")
    assert s.next_task_time() == 10


def test_store_blobs_and_persistence(tmp_path):
    path = tmp_path / "s.sqlite3"
    Store(path).put_blob("0xAB", "RECEIPT", {"a": 1})
    assert Store(path).get_blob("0xab") == {"kind": "RECEIPT", "payload": {"a": 1}}   # survives a restart


def test_recovery_evaluator_detects_bad_evidence(tmp_path):
    ev = SimulatedRecoveryEvaluator(Store(tmp_path / "s.sqlite3"))
    ctx = {"device_hash": HASH}
    art = ev.produce("dev", HASH, {})
    meta = {"attestation_address": ev.attestation_address(HASH)}
    assert ev.validate(art, meta, ctx)[0]
    assert not ev.validate(art, {"attestation_address": "0x" + "00" * 20}, ctx)[0]      # wrong device key
    assert not ev.validate(art, None, ctx)[0]                                            # no device metadata
    art["attestation"]["signature"] = "0x" + "00" * 65
    assert not ev.validate(art, meta, ctx)[0]                                            # forged signature
