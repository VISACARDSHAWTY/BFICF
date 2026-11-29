"""Event listener + bridge."""
from gateway import incidents, metrics
from gateway.dic_bridge import DICEventBridge
from gateway.event_listener import BlockchainEventListener
from conftest import to_approved, _TMP


def _db(name):
    return _TMP / "listeners" / f"{name}.sqlite3"


def test_each_domain_gets_every_event(clients, uid):
    """Used to share one DB and one 'dispatched' flag, so only the first listener saw events."""
    edge, cloud = clients["EDGE"], clients["CLOUD"]
    got_e, got_c = [], []

    le = BlockchainEventListener(edge, db_path=_db("iso-edge"))
    lc = BlockchainEventListener(cloud, db_path=_db("iso-cloud"))
    le.subscribe("IncidentRegistry", "IncidentRegistered", got_e.append, handler_id="e")
    lc.subscribe("IncidentRegistry", "IncidentRegistered", got_c.append, handler_id="c")

    incidents.register_incident(edge, f"INC-iso-{uid}", {"a": 1}, "CYBER", 3, edge.chain_time())
    le.poll_once()
    lc.poll_once()

    assert len(got_e) >= 1 and len(got_c) == len(got_e)
    assert any(p["args"]["registeredBy"] == edge.address for p in got_c)


def test_bridge_calls_each_handler_exactly_once(clients, uid):
    """n handlers on one event used to be called n*n times."""
    edge = clients["EDGE"]
    calls = []
    listener = BlockchainEventListener(edge, db_path=_db("bridge"), start_block="latest")
    bridge = DICEventBridge(listener)
    for name in ("h1", "h2", "h3"):
        bridge.register_handler("IncidentRegistry", "IncidentRegistered",
                                lambda p, n=name: calls.append(n), handler_id=name)

    incidents.register_incident(edge, f"INC-bridge-{uid}", {"a": 1}, "CYBER", 3, edge.chain_time())
    bridge.poll_once()
    assert sorted(calls) == ["h1", "h2", "h3"]

    bridge.poll_once()                      # nothing new -> nothing delivered again
    assert len(calls) == 3
    assert bridge.get_status()["registered_callbacks"] == 3


def test_late_listener_replays_history_from_the_deployment_block(clients, uid):
    edge = clients["EDGE"]
    incidents.register_incident(edge, f"INC-hist-{uid}", {"a": 1}, "CYBER", 3, edge.chain_time())

    late = BlockchainEventListener(edge, db_path=_db("late"))       # starts AFTER the event happened
    seen = []
    late.subscribe("IncidentRegistry", "IncidentRegistered", seen.append, handler_id="late")
    late.poll_once()
    assert len(seen) >= 1


def test_latest_start_block_skips_history(clients, uid):
    edge = clients["EDGE"]
    incidents.register_incident(edge, f"INC-skip-{uid}", {"a": 1}, "CYBER", 3, edge.chain_time())
    fresh = BlockchainEventListener(edge, db_path=_db("latest"), start_block="latest")
    seen = []
    fresh.subscribe("IncidentRegistry", "IncidentRegistered", seen.append, handler_id="x")
    fresh.poll_once()
    assert seen == []


def test_small_block_range_still_delivers_everything(clients, uid):
    edge = clients["EDGE"]
    incidents.register_incident(edge, f"INC-chunk-{uid}", {"a": 1}, "CYBER", 3, edge.chain_time())
    big = BlockchainEventListener(edge, db_path=_db("chunk-big"))
    small = BlockchainEventListener(edge, db_path=_db("chunk-small"), max_block_range=3)
    big.poll_once()
    small.poll_once()
    assert small.get_status()["stored_events"] == big.get_status()["stored_events"] > 0


def test_events_are_stored_in_chain_order(clients):
    listener = BlockchainEventListener(clients["EDGE"], db_path=_db("order"))
    listener.poll_once()
    events = listener.fetch_events()
    keys = [(e["block_number"], e["log_index"]) for e in events]
    assert keys == sorted(keys) and all(e["block_timestamp"] for e in events)


def test_failing_handler_is_retried_in_order_then_dead_lettered(clients, uid):
    edge = clients["EDGE"]
    listener = BlockchainEventListener(edge, db_path=_db("dead"), start_block="latest", max_attempts=3)
    delivered, state = [], {}

    def flaky(payload):
        if payload["args"]["incidentId"] == state["poison"]:
            raise RuntimeError("boom")
        delivered.append(payload["args"]["incidentId"])

    listener.subscribe("IncidentRegistry", "IncidentRegistered", flaky, handler_id="flaky")

    a = incidents.register_incident(edge, f"INC-dl-a-{uid}", {"a": 1}, "CYBER", 3, edge.chain_time())
    b = incidents.register_incident(edge, f"INC-dl-b-{uid}", {"a": 2}, "CYBER", 3, edge.chain_time())
    c = incidents.register_incident(edge, f"INC-dl-c-{uid}", {"a": 3}, "CYBER", 3, edge.chain_time())
    state["poison"] = b["incident_id_hash"]

    listener.poll_once()
    assert delivered == [a["incident_id_hash"]]          # head-of-line: c waits behind the failing event
    assert listener.get_status()["dead_letters"] == 0
    listener.poll_once()
    listener.poll_once()                                  # 3rd failure -> dead letter, handler moves on
    assert listener.get_status()["dead_letters"] == 1
    assert delivered == [a["incident_id_hash"], c["incident_id_hash"]]


def test_incident_timeline_and_phase_latencies(clients, advance, uid):
    from gateway import execution
    edge = clients["EDGE"]
    iid, pid, _ = to_approved(clients, advance, uid, "metrics")
    plan = execution.create_execution_plan(edge, pid, [
        {"responsible_domain": "EDGE", "action": "QUARANTINE", "details": {"s": 1}}])
    execution.report_execution(edge, plan["action_ids"][0], {"r": 1})
    execution.attest_action(clients["CLOUD"], plan["action_ids"][0], True)
    incidents.close_incident(clients["USER"], iid, {"done": True})

    listener = BlockchainEventListener(edge, db_path=_db("metrics"))
    listener.poll_once()
    timeline = metrics.incident_timeline(listener, iid)
    phases = [t["phase"] for t in timeline]
    assert phases == ["registered", "correlated", "proposed", "voting_started", "decided",
                      "plan_created", "verified", "closed"]
    assert metrics.phase_latencies(timeline)["voting_started->decided"] >= 120   # 60s commit + 60s reveal
