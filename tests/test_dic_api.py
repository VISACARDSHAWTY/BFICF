"""REST layer of one DIC: authentication, identity binding, error mapping, manual endpoints, peer endpoint."""
import itertools
import time

import pytest
from fastapi.testclient import TestClient

from gateway import incidents
from dic.api import create_app

N = itertools.count(1)
KEY = {"X-API-Key": "k"}


def _body(uid, **kw):
    n = next(N)
    return {"incident_id": f"INC-API-{n}-{uid}", "incident_vector": {"device_id": f"dev-api-{n}-{uid}"},
            "incident_type": "CYBER", "severity": 5, "detected_at": int(time.time()) - 5, **kw}


@pytest.fixture
def api(fed):
    return TestClient(create_app(controller=fed.c["EDGE"], api_key="k", run_loop=False))


def test_health_is_open_but_status_needs_the_key(api):
    assert api.get("/health").json() == {"status": "healthy", "domain": "EDGE", "auth": True}
    assert api.get("/status").status_code == 401
    status = api.get("/status", headers=KEY).json()
    assert status["domain"] == "EDGE" and status["auto"] is True


def test_a_dic_cannot_act_as_another_domain(api):
    assert api.get("/status?domain=EDGE", headers=KEY).status_code == 200
    r = api.get("/status?domain=OEM", headers=KEY)
    assert r.status_code == 400 and "cannot act as OEM" in r.json()["detail"]


def test_validation_errors(api, uid):
    assert api.post("/incident", json={"incident_id": "x"}, headers=KEY).status_code == 422          # pydantic
    bad = api.post("/incident", json=_body(uid, incident_id="bad id!"), headers=KEY)
    assert bad.status_code == 400 and "Incident ID" in bad.json()["detail"]
    assert api.get("/incident/does-not-exist", headers=KEY).status_code == 404


def test_chain_reverts_become_409_with_the_reason(api, uid):
    body = _body(uid)
    assert api.post("/incident", json=body, headers=KEY).status_code == 200
    r = api.post(f"/incident/{body['incident_id']}/close", json={}, headers=KEY)   # not VERIFIED yet
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "CHAIN_REVERT" and "state" in r.json()["detail"]["reason"].lower()


def test_correlation_submit_requires_the_correlator_role(fed, api, uid):
    body = _body(uid)
    api.post("/incident", json=body, headers=KEY)
    payload = {"incident_id": body["incident_id"], "result": {"c": 1}, "confidence": "HIGH",
               "affected_domains": ["EDGE", "CLOUD"], "algorithm_version": "v1"}
    denied = api.post("/correlation/submit", json=payload, headers=KEY)             # EDGE is not the correlator
    assert denied.status_code == 409 and "Not correlator" in denied.json()["detail"]["reason"]

    correlator = TestClient(create_app(controller=fed.c["CORRELATOR"], api_key="k", run_loop=False))
    ok = correlator.post("/correlation/submit", json=payload, headers=KEY)
    assert ok.status_code == 200 and ok.json()["round"] == 1
    status = api.get(f"/correlation/{body['incident_id']}", headers=KEY).json()
    assert status["pending"]["active"] and status["pending"]["required"] == 1


def test_manual_proposal_uses_planner_defaults_and_vote_uses_policy(fed, api, uid):
    body = _body(uid)
    api.post("/incident", json=body, headers=KEY)
    fed.c["CORRELATOR"].submit_correlation(body["incident_id"], {"c": 1}, "HIGH", ["EDGE", "CLOUD", "USER", "OEM"], "v1")
    fed.c["EDGE"].auto = False                                       # prove the manual path on its own
    for n in ("CLOUD", "USER", "OEM"):
        fed.c[n].auto = False
    from gateway import correlations
    for n in ("EDGE", "CLOUD"):
        correlations.attest_correlation(fed.c[n].client, body["incident_id"],
                                        correlations.get_correlation_status(fed.c[n].client, body["incident_id"])["pending"]["result_hash"])
    assert incidents.get_incident_state(fed.c["EDGE"].client, body["incident_id"]) == "CORRELATED"

    proposal = api.post("/proposal", json={"incident_id": body["incident_id"]}, headers=KEY)
    assert proposal.status_code == 200, proposal.text
    pid = proposal.json()["proposal_id"]
    assert proposal.json()["actions"] == ["QUARANTINE", "BLOCK_TRAFFIC"]                # from the planner
    assert api.get(f"/proposal/{pid}", headers=KEY).json()["status"] == "PENDING"

    vote = api.post("/vote/commit", json={"proposal_id": pid}, headers=KEY)             # no choice -> vote policy
    assert vote.status_code == 200 and vote.json()["choice"] == "QUARANTINE"
    assert api.get(f"/vote/{pid}", headers=KEY).json()["started"] is True


def test_peer_blob_endpoint_serves_only_shareable_content_by_hash(fed, api):
    c = fed.c["EDGE"]
    c.store.put_blob("0x" + "aa" * 32, "RECEIPT", {"r": 1})
    c.store.put_blob("0x" + "bb" * 32, "EVIDENCE", {"secret": 1})
    assert api.get("/peer/blob/0x" + "aa" * 32, headers=KEY).json() == {"kind": "RECEIPT", "payload": {"r": 1}}
    assert api.get("/peer/blob/0x" + "bb" * 32, headers=KEY).status_code == 404            # private kind
    assert api.get("/peer/blob/0x" + "aa" * 32).status_code == 401                          # needs the key


def test_device_tasks_and_audit_endpoints(api, uid):
    device = f"dev-endpoint-{uid}"
    registered = api.post("/device", json={"device": device}, headers=KEY)
    assert registered.status_code == 200 and "attestation_address" in registered.json()["metadata"]
    assert api.get(f"/device/{device}", headers=KEY).json()["state"] == "ACTIVE"
    assert isinstance(api.get("/tasks", headers=KEY).json(), list)
    assert api.post("/tasks/tick", headers=KEY).status_code == 200
    assert api.get("/audit", headers=KEY).status_code == 200
