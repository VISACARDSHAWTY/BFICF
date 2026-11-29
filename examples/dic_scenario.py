"""
Manual end-to-end scenario against RUNNING DICs (build guide Phase 7 acceptance, by hand).

Start the seven DICs first (see DIC_CHANGES.md), then:

    python examples/dic_scenario.py            # reads DIC_API_KEY / DIC_PEER_HOST like the DICs do

It only talks to the REST APIs: POST an incident to EDGE, let the CORRELATOR submit a result, then WATCH the
DICs take it from REGISTERED to CLOSED on their own (vote, finalize, execute, attest, close) and finally run the
device recovery. Nothing is driven from here after the correlation result.
"""
import os
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dic.config import DOMAINS, PEER_HOST  # noqa: E402

KEY = os.getenv("DIC_API_KEY")
TIMEOUT = int(os.getenv("SCENARIO_TIMEOUT", "900"))


def api(domain):
    headers = {"X-API-Key": KEY} if KEY else {}
    return httpx.Client(base_url=f"http://{PEER_HOST}:{DOMAINS[domain]['port']}", headers=headers, timeout=120)


def ok(response):
    if response.status_code >= 400:
        sys.exit(f"FAILED {response.request.method} {response.request.url}: {response.status_code} {response.text}")
    return response.json()


def wait_for(label, probe, done, timeout=TIMEOUT, every=2):
    start, last = time.time(), None
    while time.time() - start < timeout:
        value = probe()
        if value != last:
            print(f"   {label}: {value}")
            last = value
        if done(value):
            return value
        time.sleep(every)
    sys.exit(f"TIMEOUT waiting for {label} (last: {last}). Check /tasks and /audit of each DIC.")


edge, cloud, oem, user, secauth, correlator, verifier = (api(d) for d in
                                                         ("EDGE", "CLOUD", "OEM", "USER", "SECAUTH", "CORRELATOR", "RECOVERY_VERIFIER"))
uid = int(time.time())
incident_id, device = f"INC-SCENARIO-{uid}", f"device-scenario-{uid}"

print("== 0. all seven DICs are up")
for name, client in (("EDGE", edge), ("CLOUD", cloud), ("OEM", oem), ("USER", user), ("SECAUTH", secauth),
                     ("CORRELATOR", correlator), ("RECOVERY_VERIFIER", verifier)):
    status = ok(client.get("/status"))
    print(f"   {name:<18} block {status['block']:<6} seconds_since_last_block={status['seconds_since_last_block']}")

print("\n== 1. EDGE registers the device on-chain, then receives the incident (POST /incident)")
print("  ", ok(edge.post("/device", json={"device": device}))["transaction_hash"])
body = ok(edge.post("/incident", json={
    "incident_id": incident_id, "incident_vector": {"device_id": device, "signal": "beaconing"},
    "incident_type": "CYBER", "severity": 7, "detected_at": int(time.time()) - 5}))
print("  ", body["status"], body["classification"], body["transaction_hash"])

print("\n== 2. the other DICs see the on-chain event (Phase 5 done-when)")
for name, client in (("OEM", oem), ("CLOUD", cloud), ("USER", user), ("SECAUTH", secauth)):
    wait_for(f"{name} observed incidents", lambda c=client: len(ok(c.get("/observed/incidents"))), lambda n: n >= 1, 60)

print("\n== 3. CORRELATOR submits the federated correlation result; affected domains verify and attest")
print("  ", ok(correlator.post("/correlation/submit", json={
    "incident_id": incident_id, "result": {"cluster": [device]}, "confidence": "HIGH",
    "affected_domains": ["EDGE", "CLOUD", "USER", "OEM"], "algorithm_version": "scenario-v1"}))["round"])

print("\n== 4. from here the DICs act alone: propose -> vote -> reveal -> finalize -> plan -> execute -> attest -> close")
final = wait_for("incident state", lambda: ok(edge.get(f"/incident/{incident_id}/state"))["state"],
                 lambda s: s in ("CLOSED", "ESCALATED"))
if final != "CLOSED":
    sys.exit(f"Incident ended in {final}: read GET /audit?incident={incident_id} on each DIC")
print("   device:", ok(edge.get(f"/device/{device}"))["state"])

print("\n== 5. recovery: EDGE re-evaluates and attests, peers validate, the verifier finalises")
print("  ", ok(edge.post("/recovery/start", json={"device": device}))["request_id"])
wait_for("device state", lambda: ok(edge.get(f"/device/{device}"))["state"], lambda s: s == "ACTIVE")

print("\n== 6. health of the work queues (no task may be DEAD)")
dead_total = 0
for name, client in (("OEM", oem), ("CLOUD", cloud), ("EDGE", edge), ("USER", user), ("SECAUTH", secauth)):
    dead = ok(client.get("/tasks?status=DEAD"))
    dead_total += len(dead)
    print(f"   {name:<8} dead tasks: {len(dead)}")
print("\nSCENARIO PASSED" if dead_total == 0 else "\nSCENARIO FINISHED WITH DEAD TASKS - inspect them")
