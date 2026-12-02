"""
The build-guide acceptance scenarios on REAL Besu, with all seven DICs running as independent threads
(own key, own database, own RPC client) - real QBFT blocks, real time, no time travel.
"""
import time

import pytest

from dic.util import h
from gateway import decisions, devices, execution, incidents, recovery as gw_recovery, voting
from gateway.utils import incident_id_hash
from helpers import decision, holders, proposal_ids, state, wait_state
from simulator import scenarios
from simulator.inspector import Inspector


def _latest(net):
    return max(net.incidents.values(), key=lambda i: i["created_at"])["incident_id"]


# ======================================================================================== Phase 5
def test_phase5_register_on_chain_and_every_other_dic_sees_it(net):
    info = net.inject_incident("EDGE", severity=6, auto_correlate=False)
    iid, ih = info["incident_id"], h(incident_id_hash(info["incident_id"]))
    assert state(net, iid) == "REGISTERED"
    others = ["OEM", "CLOUD", "USER", "SECAUTH", "CORRELATOR", "RECOVERY_VERIFIER"]
    assert net.wait_until(lambda: all(net.c(n).store.get_observed_incident(ih) for n in others), 60), \
        {n: bool(net.c(n).store.get_observed_incident(ih)) for n in others}
    commitment = incidents.get_incident(net.c("EDGE").client, iid)["vector_commitment"]
    assert net.c("OEM").store.get_observed_incident(ih)["vector_commitment"] == commitment


# ======================================================================================== Phase 7 happy path + views
def test_phase7_detection_to_closed_recovery_and_what_is_saved_where(net):
    info = net.inject_incident("EDGE", severity=7)
    iid, device = info["incident_id"], info["device"]
    ok, seen = wait_state(net, iid, "CLOSED", 300)
    assert ok, seen
    assert seen[:3] == ["REGISTERED", "CORRELATED", "RESPONSE_PROPOSED"] or "CORRELATED" in seen

    d = decision(net, iid)
    assert d["outcome"] == "QUARANTINE" and d["valid_votes"] == 4
    assert devices.get_device(net.c("EDGE").client, device)["state"] == "QUARANTINED"
    pid = proposal_ids(net, iid)[-1]
    for name in ("OEM", "CLOUD", "EDGE", "USER"):
        vote = net.c(name).store.get_vote(pid, net.c(name).me)
        assert vote and vote["status"] == "REVEALED", name
    assert execution.get_execution_progress(net.c("EDGE").client, pid)["complete"]

    # ---- what is saved where (the inspector's artifact map) ----
    view = Inspector(net)
    rows = {r["name"]: r for r in view.artifacts(iid)}
    assert [x["domain"] for x in rows["Incident vector"]["holders"]] == ["EDGE"]                 # private to EDGE
    assert any(r["holders"] and len(r["holders"]) >= 2 for n, r in rows.items() if n.startswith("Receipt"))  # peers fetched it
    assert [x["domain"] for x in rows["Closure record"]["holders"]] == ["EDGE"]
    assert any(n.startswith("Vote commitment") for n in rows)

    # ---- who did what ----
    timeline = view.timeline(iid)
    actors = {i["actor"] for i in timeline if i["kind"] == "tx"}
    assert {"EDGE", "CORRELATOR", "OEM", "CLOUD", "USER"} <= actors, actors
    titles = {i["title"] for i in timeline if i["kind"] == "tx"}
    for fn in ("IncidentRegistry.registerIncident", "CorrelationDecision.submitCorrelation", "ResponseProposal.createProposal",
               "FederatedVoting.commitVote", "FederatedVoting.revealVote", "FederatedVoting.finalizeVoting",
               "ResponseExecution.createExecutionPlan", "ResponseExecution.reportExecution",
               "ExecutionVerification.attestAction", "IncidentRegistry.closeIncident"):
        assert fn in titles, fn
    assert any(i["kind"] == "fetch" and i["detail"]["kind"] == "RECEIPT" for i in timeline)       # blob fetched between DICs
    assert view.blocks(6) and any(t["call"] for b in view.blocks(10) for t in b["txs"])
    assert any(f["file"].startswith("dic_EDGE") for f in view.files())

    # ---- recovery ----
    request = net.start_recovery("EDGE", device)
    assert net.wait_until(lambda: devices.get_device(net.c("EDGE").client, device)["state"] == "ACTIVE", 150)
    assert gw_recovery.get_recovery_request(net.c("EDGE").client, request["request_id"])["successful"] is True
    assert net.nodes["RECOVERY_VERIFIER"].controller.store.get_log(50)


# ======================================================================================== failure paths
def test_domain_offline_quorum_still_holds(net):
    net.set_online("USER", False)
    info = net.inject_incident("EDGE", severity=7)
    ok, seen = wait_state(net, info["incident_id"], "CLOSED", 300)
    assert ok, seen
    d = decision(net, info["incident_id"])
    assert d["valid_votes"] == 3 and d["eligible_voters"] == 4 and d["outcome"] == "QUARANTINE"


def test_commit_without_reveal_is_excluded(net):
    net.set_faults("CLOUD", paused_kinds=["reveal"])
    info = net.inject_incident("EDGE", severity=7)
    ok, seen = wait_state(net, info["incident_id"], "CLOSED", 300)
    assert ok, seen
    assert decision(net, info["incident_id"])["valid_votes"] == 3


def test_quorum_lost_escalates_then_secauth_reopens_and_it_completes(net):
    info = net.inject_incident("EDGE", severity=7)
    iid = info["incident_id"]
    assert net.wait_until(lambda: proposal_ids(net, iid) and
                          voting.get_voting_session(net.c("EDGE").client, proposal_ids(net, iid)[-1])["started"], 120)
    for name in ("OEM", "CLOUD", "USER"):
        net.set_online(name, False)
    ok, seen = wait_state(net, iid, "ESCALATED", 200)
    assert ok, seen
    assert decision(net, iid)["outcome"] == "NO_QUORUM"

    incidents.reopen_incident(net.c("SECAUTH").client, iid)
    assert state(net, iid) == "CORRELATED"
    for name in ("OEM", "CLOUD", "USER"):
        net.set_online(name, True)
    ok, seen = wait_state(net, iid, "CLOSED", 300)
    assert ok, seen
    assert len(proposal_ids(net, iid)) == 2


def test_tampered_receipt_is_rejected_and_reexecuted(net):
    net.set_faults("CLOUD", tamper_attempts=[1])
    info = net.inject_incident("EDGE", severity=7)
    iid = info["incident_id"]
    ok, seen = wait_state(net, iid, "CLOSED", 300)
    assert ok, seen
    pid = proposal_ids(net, iid)[-1]
    cloud_action = next(a for a in execution.get_execution_progress(net.c("EDGE").client, pid)["actions"] if a["action"] == "BLOCK_TRAFFIC")
    assert net.c("CLOUD").store.get_execution_action_record(cloud_action["action_id"])["attempt"] == 2
    rejections = [r for n in ("OEM", "EDGE", "USER") for r in net.c(n).store.get_log(300)
                  if r["event"] == "ACTION_ATTESTED" and not r["detail"]["valid"]]
    assert rejections


def test_double_commit_is_refused_first_vote_stands(net):
    scenarios._double(net, "EDGE")
    iid = _latest(net)
    assert any("REFUSED" in l["message"] for l in net.log), [l["message"] for l in net.log][-5:]
    pid = proposal_ids(net, iid)[-1]
    assert net.c("EDGE").store.get_vote(pid, net.c("EDGE").me)["choice"] == "QUARANTINE"
    ok, seen = wait_state(net, iid, "CLOSED", 300)
    assert ok, seen


def test_proposer_offline_plan_by_a_peer_then_escalation_at_the_deadline(net):
    info = net.inject_incident("EDGE", severity=7)
    iid = info["incident_id"]
    assert net.wait_until(lambda: bool(proposal_ids(net, iid)), 120)
    net.set_online("EDGE", False)
    ok, seen = wait_state(net, iid, "ESCALATED", 300)
    assert ok, seen
    pid = proposal_ids(net, iid)[-1]
    progress = execution.get_execution_progress(net.c("OEM").client, pid)
    assert progress["created"] and progress["escalated"] and not progress["complete"]
    assert any(a["action"] == "QUARANTINE" and a["status"] == "PENDING" for a in progress["actions"])


def test_bad_recovery_evidence_is_rejected_then_a_good_one_succeeds(net):
    net.set_faults("EDGE", recovery_score=0.2)
    info = net.inject_incident("EDGE", severity=7)
    iid, device = info["incident_id"], info["device"]
    ok, seen = wait_state(net, iid, "CLOSED", 300)
    assert ok, seen
    first = net.start_recovery("EDGE", device)
    client = net.c("EDGE").client
    assert net.wait_until(lambda: gw_recovery.get_recovery_request(client, first["request_id"])["status"] == 2, 120)   # REJECTED
    assert devices.get_device(client, device)["state"] == "QUARANTINED"

    net.set_faults("EDGE", recovery_score=0.97)
    second = net.start_recovery("EDGE", device)
    assert second["request_id"] != first["request_id"]
    assert net.wait_until(lambda: devices.get_device(client, device)["state"] == "ACTIVE", 150)


def test_all_dics_restart_in_the_middle_and_resume(timing, tmp_path):
    from simulator.network import SimNetwork
    run = tmp_path / "run"
    first = SimNetwork(run, start_block="latest")
    first.start()
    first.reset_faults()
    info = first.inject_incident("EDGE", severity=7)
    iid = info["incident_id"]
    assert first.wait_until(lambda: bool(proposal_ids(first, iid)), 120)
    first.stop()                                                          # every DIC "crashes" ...

    second = SimNetwork(run, start_block="latest")                       # ... and comes back with the same databases
    second.start()
    try:
        ok, seen = wait_state(second, iid, "CLOSED", 300)
        assert ok, seen
    finally:
        second.reset_faults()
        second.stop()


# ======================================================================================== the simulator's own API
def test_simulator_api_serves_every_view_on_besu(net):
    from fastapi.testclient import TestClient
    from simulator.app import create_app
    api = TestClient(create_app(net))
    info = net.inject_incident("EDGE", severity=5, auto_correlate=False)
    iid = info["incident_id"]

    overview = api.get("/api/overview").json()
    assert overview["chain"]["chain_id"] and len(overview["nodes"]) == 7 and overview["governance"]["commit_window_seconds"]
    assert any(i["id"] == iid for i in api.get("/api/incidents").json())
    snap = api.get(f"/api/incident/{iid}").json()
    assert snap["state"] == "REGISTERED" and snap["registry"]["registered_by"] == "EDGE" and snap["evidence"]
    assert api.get(f"/api/timeline?incident={iid}").status_code == 200
    assert api.get(f"/api/artifacts/{iid}").json()[0]["name"] == "Incident vector"
    assert api.get("/api/store/EDGE?table=blobs").json()["counts"]["blobs"] >= 1
    assert api.get("/api/files").json() and api.get("/api/blocks?n=4").json()
    assert len(api.get("/api/scenarios").json()) >= 8

    assert api.post("/api/node/USER/online", json={"online": False}).status_code == 200
    assert not net.nodes["USER"].online
    assert api.post("/api/node/CLOUD/faults", json={"vote_override": "PATCH", "paused_kinds": ["close"]}).json()["vote_override"] == "PATCH"
    assert api.post("/api/reset", json={}).status_code == 200 and net.nodes["USER"].online
    assert api.get("/api/incident/INC-DOES-NOT-EXIST").status_code in (404, 409)
    assert api.post("/api/incident", json={"incident_type": "NOPE", "domain": "EDGE"}).status_code in (400, 409, 422)


# ======================================================================================== slow
@pytest.mark.slow
def test_proposal_nobody_votes_on_expires_and_escalates(net):
    """The contract's minimum voting period is 5 minutes, so this one is slow (run with --besu-slow)."""
    for name in ("OEM", "CLOUD", "EDGE", "USER"):
        net.set_faults(name, paused_kinds=["vote"])
    info = net.inject_incident("EDGE", severity=7)
    ok, seen = wait_state(net, info["incident_id"], "ESCALATED", 420)
    assert ok, seen
    assert not decisions.get_decision(net.c("EDGE").client, proposal_ids(net, info["incident_id"])[-1])["finalized"]
