"""TransactionManager behaviour on the local chain."""
import pytest

from gateway import voting, incidents
from gateway.errors import GatewayRevert
from gateway.transactions import TransactionManager
from conftest import to_correlated
from gateway import response_proposals as rp


def test_result_has_tx_status_and_prefixed_hashes(clients, uid):
    r = incidents.register_incident(clients["EDGE"], f"INC-fmt-{uid}", {"a": 1}, "CYBER", 3,
                                    clients["EDGE"].chain_time())
    assert r["tx_status"] == "SUCCESS" and r["from_cache"] is False
    assert r["transaction_hash"].startswith("0x")
    assert r["vector_commitment"].startswith("0x") and r["incident_id_hash"].startswith("0x")


def test_replay_returns_cached_result_without_sending(clients, uid):
    edge = clients["EDGE"]
    iid = f"INC-replay-{uid}"
    detected_at = edge.chain_time()          # a retry must pass the SAME arguments (timestamp included)
    first = incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 3, detected_at)
    nonce_before = edge.w3.eth.get_transaction_count(edge.address)
    again = incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 3, detected_at)
    assert again["transaction_hash"] == first["transaction_hash"] and again["from_cache"] is True
    assert edge.w3.eth.get_transaction_count(edge.address) == nonce_before


def test_same_key_different_payload_is_rejected(clients, uid):
    edge = clients["EDGE"]
    iid = f"INC-conflict-{uid}"
    incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 3, edge.chain_time())
    with pytest.raises(ValueError, match="different transaction"):
        incidents.register_incident(edge, iid, {"a": 2}, "CYBER", 3, edge.chain_time())


def test_status_field_is_not_overwritten(clients, advance, uid):
    iid = to_correlated(clients, uid, "status")
    p = rp.create_response_proposal(clients["EDGE"], iid, "EDGE", f"dev-status-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    r = voting.start_voting(clients["EDGE"], p["proposal_id"])
    assert r["status"] == "STARTED" and r["tx_status"] == "SUCCESS"


def test_reverting_call_burns_neither_nonce_nor_key(clients, advance, uid):
    """finalize too early used to burn the idempotency key forever."""
    iid = to_correlated(clients, uid, "early")
    oem = clients["OEM"]
    p = rp.create_response_proposal(clients["EDGE"], iid, "EDGE", f"dev-early-{uid}", ["QUARANTINE"], {"x": 1}, 600)
    pid = p["proposal_id"]
    voting.start_voting(clients["EDGE"], pid)

    nonce = oem.w3.eth.get_transaction_count(oem.address, "pending")
    with pytest.raises(GatewayRevert) as exc:
        voting.finalize_voting(oem, pid)
    assert "Reveal phase not ended" in exc.value.reason
    assert oem.w3.eth.get_transaction_count(oem.address, "pending") == nonce   # nothing was sent

    ready, remaining = voting.can_finalize(oem, pid)
    assert ready is False and remaining > 0

    advance(130)
    assert voting.can_finalize(oem, pid) == (True, 0)
    result = voting.finalize_voting(oem, pid)      # same idempotency key, now succeeds
    assert result["status"] == "FINALIZED"


def test_transaction_stats_are_recorded(clients):
    from gateway import metrics
    stats = {row["function"]: row for row in metrics.transaction_stats()}
    assert "registerIncident" in stats and stats["registerIncident"]["calls"] >= 1
    assert stats["registerIncident"]["avg_gas"] > 0


def test_resume_pending_is_safe_when_nothing_is_pending(clients):
    assert TransactionManager(clients["EDGE"]).resume_pending() == []
