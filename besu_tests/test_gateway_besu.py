"""Gateway behaviour on real Besu (2 s QBFT blocks): latency, idempotency, reverts, concurrency, event feed."""
import threading
import time

import pytest

from gateway import incidents
from gateway.errors import GatewayRevert
from gateway.event_listener import BlockchainEventListener
from gateway.transactions import TransactionManager
from gateway.utils import get_event_logs


@pytest.fixture
def edge(net):
    return net.c("EDGE").client


def test_transaction_is_mined_in_a_real_block_and_replay_is_free(edge):
    iid, detected = f"INC-BESU-{int(time.time() * 1000)}", edge.chain_time()
    t0 = time.time()
    first = incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 4, detected)
    elapsed = time.time() - t0
    print(f"   registerIncident mined in {elapsed:.1f}s (block {first['block_number']}, gas {first['gas_used']})")
    assert first["tx_status"] == "SUCCESS" and first["block_number"] > 0 and elapsed < 30

    nonce = edge.w3.eth.get_transaction_count(edge.address)
    again = incidents.register_incident(edge, iid, {"a": 1}, "CYBER", 4, detected)
    assert again["from_cache"] and again["transaction_hash"] == first["transaction_hash"]
    assert edge.w3.eth.get_transaction_count(edge.address) == nonce


def test_revert_reason_is_read_and_nothing_is_sent(edge):
    nonce = edge.w3.eth.get_transaction_count(edge.address, "pending")
    with pytest.raises(GatewayRevert) as exc:
        incidents.close_incident(edge, f"INC-NOPE-{int(time.time())}", {"x": 1})
    assert "not found" in exc.value.reason.lower()
    assert edge.w3.eth.get_transaction_count(edge.address, "pending") == nonce


def test_parallel_transactions_from_one_account_all_succeed(edge):
    """Three threads send at once: the nonce lock must order them even though blocks take 2 s."""
    results, errors = [], []

    def send(i):
        try:
            results.append(incidents.register_incident(edge, f"INC-PAR-{int(time.time() * 1000)}-{i}", {"i": i},
                                                       "SOFTWARE", 2, edge.chain_time()))
        except Exception as exc:                       # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=send, args=(i,)) for i in range(3)]
    [t.start() for t in threads]
    [t.join(120) for t in threads]
    assert not errors and len(results) == 3
    assert len({r["block_number"] for r in results}) >= 1 and all(r["tx_status"] == "SUCCESS" for r in results)


def test_chain_clock_follows_wall_clock(edge):
    assert abs(edge.chain_time() - time.time()) < 30


def test_event_listener_catches_up_from_the_deployment_block(edge, tmp_path):
    incidents.register_incident(edge, f"INC-EVT-{int(time.time() * 1000)}", {"e": 1}, "CYBER", 3, edge.chain_time())
    seen = []
    listener = BlockchainEventListener(edge, db_path=tmp_path / "ev.sqlite3", start_block="deployment", max_block_range=50)
    listener.subscribe("IncidentRegistry", "IncidentRegistered", seen.append, handler_id="t")
    listener.poll_once()
    assert len(seen) >= 1                                                      # history incl. the one just sent
    stored = listener.get_status()["stored_events"]
    assert stored >= len(seen) and listener.get_status()["last_scanned_block"] >= edge.deployment_block


def test_get_logs_over_the_whole_history(edge):
    logs = get_event_logs(edge, "IncidentRegistry", "IncidentRegistered", chunk=40)
    assert len(logs) >= 1


def test_resume_pending_is_a_noop_when_all_is_confirmed(edge):
    assert TransactionManager(edge).resume_pending() == []
