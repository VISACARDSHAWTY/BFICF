"""
Scenario presets: each one configures faults, injects an incident and (where needed) breaks something at the right
moment. They run in a background thread and write what they do to the simulator log, so the UI shows the script
while the DICs react on their own. Every end state is the documented one (see DIC_CHANGES.md, section 5).
"""
import threading
import time

from dic.util import h
from gateway import voting
from gateway.utils import incident_id_hash
from simulator.network import FEDERATION

SCENARIOS = {
    "happy_path": ("Happy path", "CYBER severity 7 at EDGE. Everybody votes QUARANTINE; EDGE isolates, CLOUD blocks traffic; peers attest; EDGE closes it."),
    "low_severity_monitor": ("Low severity -> MONITOR", "Severity 1: the vote policy picks MONITOR, USER notifies the administrator, no quarantine."),
    "software_patch": ("Software incident -> PATCH", "SOFTWARE severity 6: voters choose PATCH, OEM prepares a firmware patch."),
    "domain_offline": ("One domain offline", "USER is down from the start: it never votes. 3 of 4 still reach the 50% quorum, the rest decide."),
    "paused_reveal": ("CLOUD commits but never reveals", "CLOUD's reveal task is held back: its vote does not count; quorum still holds."),
    "quorum_lost": ("Quorum lost -> ESCALATED", "After voting starts, OEM, CLOUD and USER go dark. 1 of 4 reveals -> NO_QUORUM -> ESCALATED. Bring them back, then use 'Reopen' (SECAUTH)."),
    "tampered_receipt": ("Tampered receipt", "CLOUD's first receipt is altered after hashing. Peers reject it, the action FAILS, CLOUD re-executes (attempt 2), then it verifies."),
    "double_commit": ("Double vote attempt", "EDGE commits QUARANTINE, then tries to commit PATCH: refused, the first vote stands."),
    "proposer_offline": ("Proposer goes offline", "EDGE goes dark right after proposing. Another voter builds the plan after its grace period; EDGE's action never gets a receipt -> ESCALATED at the plan deadline (shorten it with Governance)."),
    "bad_recovery": ("Recovery with bad evidence", "EDGE's AI re-evaluation score is 0.2. After CLOSED, start recovery: validators reject it, the device stays QUARANTINED."),
}


def _proposal(net, incident_id):
    rows = net.c("EDGE").store.list_proposals_for_incident(h(incident_id_hash(incident_id)))
    if rows:
        return rows[-1]["proposal_id"]
    for name in FEDERATION:                         # the proposer may not be EDGE
        rows = net.c(name).store.list_proposals_for_incident(h(incident_id_hash(incident_id)))
        if rows:
            return rows[-1]["proposal_id"]
    return None


def _wait_proposal(net, incident_id, timeout=120):
    return net.wait_until(lambda: _proposal(net, incident_id) is not None, timeout)


def run(net, name, domain="EDGE"):
    if name not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {name}")

    def script():
        net.sim_log(f"SCENARIO '{SCENARIOS[name][0]}' started")
        try:
            net.reset_faults()
            _SCRIPTS[name](net, domain)
            net.sim_log(f"SCENARIO '{SCENARIOS[name][0]}': script finished (the DICs continue on their own)")
        except Exception as exc:                    # shown in the log, never crashes the server
            net.sim_log(f"SCENARIO '{name}' FAILED: {exc}")

    threading.Thread(target=script, name=f"scenario-{name}", daemon=True).start()
    return {"started": name}


def _happy(net, d):
    net.inject_incident(d, severity=7)


def _low(net, d):
    net.inject_incident(d, severity=1)


def _software(net, d):
    net.inject_incident(d, incident_type="SOFTWARE", severity=6)


def _offline(net, d):
    net.set_online("USER", False)
    net.inject_incident(d, severity=7)


def _paused(net, d):
    net.set_faults("CLOUD", paused_kinds=["reveal"])
    net.inject_incident(d, severity=7)


def _quorum(net, d):
    info = net.inject_incident(d, severity=7)
    iid = info["incident_id"]
    if not net.wait_until(lambda: _proposal(net, iid) and
                          voting.get_voting_session(net.c(d).client, _proposal(net, iid))["started"], 180):
        raise RuntimeError("voting did not start")
    for n in ("OEM", "CLOUD", "USER"):
        net.set_online(n, False)
    net.sim_log("OEM, CLOUD and USER went dark after voting started", incident=iid)


def _tamper(net, d):
    net.set_faults("CLOUD", tamper_attempts=[1])
    net.inject_incident(d, severity=7)


def _double(net, d):
    net.set_faults(d, paused_kinds=["vote"])                 # hold the automatic vote of the detecting domain
    info = net.inject_incident(d, severity=7)
    iid = info["incident_id"]
    if not _wait_proposal(net, iid):
        raise RuntimeError("no proposal appeared")
    pid = _proposal(net, iid)
    ctrl = net.c(d)
    ctrl.commit_vote(pid, "QUARANTINE")
    net.sim_log(f"{d} committed QUARANTINE on proposal #{pid}", incident=iid)
    try:
        ctrl.commit_vote(pid, "PATCH")
        net.sim_log(f"{d}: second, different commit was ACCEPTED (unexpected)", incident=iid)
    except Exception as exc:
        net.sim_log(f"{d}: second commit (PATCH) REFUSED -> {type(exc).__name__}: {exc}", incident=iid)
    net.set_faults(d, paused_kinds=[])


def _proposer_offline(net, d):
    info = net.inject_incident(d, severity=7)
    if not _wait_proposal(net, info["incident_id"]):
        raise RuntimeError("no proposal appeared")
    net.set_online(d, False)
    net.sim_log(f"{d} (the proposer) went dark right after proposing", incident=info["incident_id"])


def _bad_recovery(net, d):
    net.set_faults(d, recovery_score=0.2)
    net.inject_incident(d, severity=7)


_SCRIPTS = {"happy_path": _happy, "low_severity_monitor": _low, "software_patch": _software, "domain_offline": _offline,
            "paused_reveal": _paused, "quorum_lost": _quorum, "tampered_receipt": _tamper, "double_commit": _double,
            "proposer_offline": _proposer_offline, "bad_recovery": _bad_recovery}
