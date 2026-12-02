import os
import threading
import time
from pathlib import Path

from eth_utils import function_abi_to_4byte_selector
from web3 import Web3

from gateway import decisions, devices, execution, incidents as gw_incidents, recovery as gw_recovery
from gateway import response_proposals as rp, voting
from gateway.db import connect
from gateway.utils import incident_id_hash, is_hash_ref
from gateway import transactions as gw_transactions
from dic.util import h, to_jsonable
from simulator.network import DESCRIPTIONS, FEDERATION, IDENTITIES

STATES = gw_incidents.INCIDENT_STATES
CONFIDENCE = ["LOW", "MEDIUM", "HIGH", "VERY_HIGH"]
ACTIONS = ["QUARANTINE", "PATCH", "REVOKE", "BLOCK_TRAFFIC", "MONITOR", "NO_ACTION"]
PROPOSAL_STATUS = ["PENDING", "APPROVED", "REJECTED", "EXPIRED"]
RECOVERY_STATUS = ["VALIDATING", "APPROVED", "REJECTED", "COMPLETED"]
ACTION_STATUS = ["PENDING", "SUBMITTED", "VERIFIED", "FAILED"]
TYPES = ["SOFTWARE", "HARDWARE", "CYBER"]


class Inspector:
    def __init__(self, net):
        self.net = net
        self.client = net.observer_client
        self.addr = {n.controller.me.lower(): name for name, n in net.nodes.items()}
        self.contract_by_address = {c.address.lower(): name for name, c in self.client.contracts.items()}
        self.selectors = {}
        for cname, contract in self.client.contracts.items():
            for item in contract.abi:
                if item.get("type") == "function":
                    self.selectors["0x" + function_abi_to_4byte_selector(item).hex()] = f"{cname}.{item['name']}"
        self._events, self._last_id = [], 0
        self._ev_lock = threading.Lock()
        self._gov, self._gov_at = None, 0

    # ------------------------------------------------------------------ plumbing
    def c(self, name):
        return self.client.get_contract(name)

    def events(self):
        with self._ev_lock:
            batch = self.net.observer.fetch_events(since_id=self._last_id, limit=5000)
            while batch:
                self._events.extend(batch)
                self._last_id = batch[-1]["id"]
                batch = self.net.observer.fetch_events(since_id=self._last_id, limit=5000)
            return list(self._events)

    def name_of(self, address):
        return self.addr.get(str(address).lower(), (str(address)[:8] + "…") if address else None)

    def ref_hash(self, ref):
        return h(incident_id_hash(ref))

    def human_id(self, id_hash):
        for iid in self.net.incidents:
            if self.ref_hash(iid) == id_hash:
                return iid
        for node in self.net.nodes.values():
            row = node.controller.store.get_incident_by_hash(id_hash)
            if row:
                return row["incident_id"]
        return None

    # ------------------------------------------------------------------ overview
    def overview(self):
        now = time.time()
        if self._gov is None or now - self._gov_at > 8:
            self._gov, self._gov_at = self.net.governance(), now
        nodes = []
        for name in IDENTITIES:
            node = self.net.nodes[name]
            ctrl = node.controller
            counts = {}
            for t in ctrl.store.list_tasks(limit=100000):
                counts[t["status"]] = counts.get(t["status"], 0) + 1
            db = ctrl.store.db_path
            nodes.append({
                "name": name, "role": DESCRIPTIONS[name], "address": ctrl.me, "online": node.online,
                "faults": node.faults, "federation": name in FEDERATION, "tasks": counts,
                "last_error": ctrl.last_error, "db_file": str(db), "db_bytes": db.stat().st_size if db.exists() else 0,
                "rpc": os.getenv(f"{name}_RPC") or os.getenv("SECAUTH_RPC"),
                "audit_rows": ctrl.store.table_counts()["audit_log"],
            })
        return {"chain": self.net.chain_info(), "governance": self._gov, "nodes": nodes, "run_dir": str(self.net.run_dir),
                "sim_log": list(self.net.log)[-40:], "deployment": self.client.contract_addresses,
                "now": now}

    # ------------------------------------------------------------------ incidents
    def incidents(self, limit=40):
        seen = {}
        for e in self.events():
            if e["contract"] == "IncidentRegistry" and e["event"] == "IncidentRegistered":
                seen[e["args"]["incidentId"].lower()] = e
        rows = []
        for id_hash, e in list(seen.items())[-limit:]:
            a = e["args"]
            try:
                state = STATES[self.c("IncidentRegistry").functions.stateOf(bytes.fromhex(id_hash[2:])).call()]
            except Exception:
                state = "?"
            rows.append({"id": self.human_id(id_hash) or id_hash, "id_hash": id_hash,
                         "registered_by": self.name_of(a["registeredBy"]), "type": TYPES[a["incidentType"]],
                         "severity": a["severity"], "state": state, "block": e["block_number"],
                         "time": e["block_timestamp"], "known_to_simulator": id_hash in
                         {self.ref_hash(i) for i in self.net.incidents}})
        return list(reversed(rows))

    # ------------------------------------------------------------------ one incident, on chain
    def incident(self, ref):
        ih = h(incident_id_hash(ref))
        hb = bytes.fromhex(ih[2:])
        reg = self.c("IncidentRegistry").functions.incidents(hb).call()
        if reg[4] == 0:
            raise LookupError("Incident not found on chain")
        events = [e for e in self.events() if e["args"].get("incidentId", "").lower() == ih] if True else []
        out = {
            "id": self.human_id(ih) or ref, "id_hash": ih,
            "registry": {"vector_commitment": h(reg[0]), "type": TYPES[reg[1]], "severity": reg[2], "detected_at": reg[3],
                         "registered_at": reg[4], "state": STATES[reg[5]], "registered_by": self.name_of(reg[6]),
                         "closure_hash": h(reg[7])},
            "state": STATES[reg[5]],
            "history": [{"from": STATES[e["args"]["oldState"]], "to": STATES[e["args"]["newState"]],
                         "block": e["block_number"], "time": e["block_timestamp"]}
                        for e in events if e["event"] == "IncidentStateUpdated"],
        }

        cd = self.c("CorrelationDecision").functions
        pend, rec = cd.pending(hb).call(), cd.correlations(hb).call()
        out["correlation"] = {
            "pending": {"result_hash": h(pend[0]), "confidence": CONFIDENCE[pend[2]], "submitted_by": self.name_of(pend[3]),
                        "round": pend[5], "attestations": pend[6], "required": pend[7], "active": pend[8],
                        "affected": [self.name_of(a) for a in cd.getPendingAffectedDomains(hb).call()]},
            "recorded": {"result_hash": h(rec[0]), "confidence": CONFIDENCE[rec[2]], "exists": rec[5],
                         "affected": [self.name_of(a) for a in cd.getAffectedDomains(hb).call()]} if rec[5] else None,
            "attested_by": [self.name_of(e["args"]["domain"]) for e in events if e["event"] == "CorrelationAttested"],
        }
        evidence_contract = self.c("EvidenceCommitment")
        event = evidence_contract.events.EvidenceCommitted

        latest = self.client.w3.eth.block_number
        evidence_logs = []

        chunk_size = 500
        for start in range(0, latest + 1, chunk_size):
            end = min(start + chunk_size - 1, latest)
            evidence_logs.extend(
                event.get_logs(from_block=start, to_block=end)
            )

        out["evidence"] = [
            {
                "hash": h(log["args"]["evidenceHash"]),
                "committed_by": self.name_of(log["args"]["committedBy"]),
                "block": log["blockNumber"],
            }
            for log in evidence_logs
            if h(log["args"]["incidentId"]) == ih
        ]
        out["proposals"] = [self._proposal(e["args"]["proposalId"]) for e in self.events()
                            if e["event"] == "ProposalCreated" and e["args"]["incidentId"].lower() == ih]
        target = out["proposals"][-1]["target_resource_hash"] if out["proposals"] else None
        out["device"] = self._device(target) if target else None
        out["recovery"] = self._recovery(target) if target else []
        return to_jsonable(out)

    def _proposal(self, pid):
        pc = self.c("ResponseProposal").functions
        p = pc.proposals(pid).call()
        voters = pc.getEligibleVoters(pid).call()
        s = voting.get_voting_session(self.client, pid)
        vc = self.c("FederatedVoting").functions
        decision = decisions.get_decision(self.client, pid)
        now = self.client.chain_time()
        votes = []
        for v in voters:
            vote = {"domain": self.name_of(v), "committed": vc.hasCommitted(pid, v).call(), "revealed": vc.hasRevealed(pid, v).call()}
            if vote["committed"]:
                vote["commitment"] = h(vc.voteCommitments(pid, v).call())
            local = self.net.c(vote["domain"]).store.get_vote(pid, v) if vote["domain"] in self.net.nodes else None
            if local:
                vote["local_choice"], vote["local_rationale"], vote["local_status"] = local["choice"], local["rationale"], local["status"]
            votes.append(vote)
        out = {
            "proposal_id": pid, "status": PROPOSAL_STATUS[p[7]], "proposer": self.name_of(p[1]),
            "target_domain": self.name_of(p[2]), "target_resource_hash": h(p[3]), "details_hash": h(p[4]),
            "created_at": p[5], "voting_deadline": p[6], "actions": [ACTIONS[a] for a in pc.getActions(pid).call()],
            "eligible_voters": [self.name_of(v) for v in voters], "votes": votes,
            "voting": {**s, "now": now, "commit_remaining": max(0, s["commit_end"] - now) if s["started"] else None,
                       "reveal_remaining": max(0, s["reveal_end"] - now) if s["started"] else None},
            "decision": decision,
        }
        plan = self.c("ResponseExecution").functions.executionPlans(pid).call()
        if plan[4]:
            prog = execution.get_execution_progress(self.client, pid)
            actions = []
            for a in prog["actions"]:
                key = Web3.solidity_keccak(["uint256", "bytes32"], [a["action_id"], bytes.fromhex(a["receipt_hash"][2:])])
                ev = self.c("ExecutionVerification").functions
                actions.append({**a, "responsible": self.name_of(a["responsible_domain"]),
                                "approvals": ev.approvals(key).call(), "rejections": ev.rejections(key).call()})
            out["execution"] = {"deadline": plan[3], "now": now, "escalated": plan[5], "total": prog["total_actions"],
                                "verified": prog["verified_actions"], "complete": prog["complete"],
                                "required_attestations": prog["required_attestations"], "actions": actions}
        return out

    def _device(self, resource_hash):
        if not self.c("DeviceRegistry").functions.deviceExists(bytes.fromhex(resource_hash[2:])).call():
            return None
        d = devices.get_device(self.client, resource_hash)
        d["owning_domain"] = self.name_of(d["owning_domain"])
        return d

    def _recovery(self, device_hash):
        out = []
        for e in self.events():
            if e["event"] == "RecoveryRequested" and e["args"]["deviceId"].lower() == device_hash.lower():
                r = gw_recovery.get_recovery_request(self.client, e["args"]["requestId"])
                out.append({"request_id": r["requestId"], "status": RECOVERY_STATUS[r["status"]],
                            "requesting_domain": self.name_of(r["requestingDomain"]), "approvals": r["approvalCount"],
                            "rejections": r["rejectionCount"], "expires_at": r["expiresAt"], "successful": r["successful"],
                            "hashes": {"remediation": h(r["remediationHash"]), "ai_evaluation": h(r["aiEvaluationHash"]),
                                       "attestation": h(r["attestationHash"]), "evidence": h(r["recoveryEvidenceHash"]),
                                       "final_assessment": h(r["finalAssessmentHash"])}})
        return out

    # ------------------------------------------------------------------ what is saved where
    def _holders(self, hash_hex):
        holders = []
        for name in IDENTITIES:
            blob = self.net.c(name).store.get_blob(hash_hex)
            if blob:
                holders.append({"domain": name, "kind": blob["kind"]})
        return holders

    def artifacts(self, ref):
        snap = self.incident(ref)
        rows = []

        def add(stage, name, onchain, hash_value, private, note=""):
            if not hash_value or int(hash_value, 16) == 0:
                return
            rows.append({"stage": stage, "name": name, "onchain": onchain, "hash": hash_value,
                         "visibility": "private to the holder" if private else "shared by hash on request",
                         "holders": self._holders(hash_value), "note": note})

        reg = snap["registry"]
        add("1 Register", "Incident vector", "IncidentRegistry.incidents[id].vectorCommitment", reg["vector_commitment"], True,
            "Raw vector never leaves the registering domain; only its keccak256 is on-chain.")
        for i, e in enumerate(snap["evidence"], 1):
            add("1 Register", f"Evidence #{i}", "EvidenceCommitment.commitments[id][hash]", e["hash"], True,
                f"committed by {e['committed_by']}")
        rec = snap["correlation"]["recorded"] or snap["correlation"]["pending"]
        add("2 Correlate", "Correlation result", "CorrelationDecision.correlations[id].resultHash", rec["result_hash"], False,
            "Affected domains fetched it from the CORRELATOR and checked it against this hash before attesting.")
        for p in snap["proposals"]:
            pid = p["proposal_id"]
            add("3 Propose", f"Proposal #{pid} details", "ResponseProposal.proposals[pid].detailsHash", p["details_hash"], False)
            for v in p["votes"]:
                if v.get("commitment"):
                    rows.append({"stage": "4 Vote", "name": f"Vote commitment #{pid} - {v['domain']}",
                                 "onchain": "FederatedVoting.voteCommitments[pid][voter]", "hash": v["commitment"],
                                 "visibility": "choice + salt stay in the voter's gateway DB until reveal",
                                 "holders": [{"domain": v["domain"], "kind": "VOTE_SECRET (data/vote_salts.sqlite3)"}],
                                 "note": f"revealed: {v['revealed']}"})
            for a in (p.get("execution") or {}).get("actions", []):
                add("5 Execute", f"Action #{a['action_id']} details ({a['action']})", "ResponseExecution.actions[id].detailsHash",
                    a["details_hash"], True, "instruction held by the plan creator")
                add("5 Execute", f"Receipt #{a['action_id']} ({a['responsible']})", "ResponseExecution.actions[id].receiptHash",
                    a["receipt_hash"], False, f"status {a['status']} - attesters fetch it from {a['responsible']} and verify the hash")
        add("6 Close", "Closure record", "IncidentRegistry.incidents[id].closureHash", reg["closure_hash"], False)
        if snap["device"]:
            add("Device", f"Device metadata ({snap['device']['owning_domain']})", "DeviceRegistry.devices[id].metadataHash",
                snap["device"]["metadata_hash"], False, "includes the device's attestation address")
        for r in snap["recovery"]:
            for key, label in (("remediation", "Remediation report"), ("ai_evaluation", "AI re-evaluation"),
                               ("attestation", "Attestation (signed by the device key)"), ("evidence", "Recovery evidence"),
                               ("final_assessment", "Final assessment")):
                add("7 Recover", f"Recovery #{r['request_id']} - {label}", f"DeviceRecovery.recoveryRequests[{r['request_id']}]",
                    r["hashes"][key], False)
        return rows

    # ------------------------------------------------------------------ who did what
    def _associations(self):
        """tx / event -> incident hash, resolved through proposal, action and device links."""
        proposal_incident, action_proposal, device_incident = {}, {}, {}
        for e in self.events():
            a = e["args"]
            if e["event"] == "ProposalCreated":
                proposal_incident[a["proposalId"]] = a["incidentId"].lower()
                device_incident[a["targetResourceId"].lower()] = a["incidentId"].lower()
            elif e["event"] == "ActionAssigned":
                action_proposal[a["actionId"]] = a["proposalId"]
        return proposal_incident, action_proposal, device_incident

    def _incident_of(self, e, maps):
        proposal_incident, action_proposal, device_incident = maps
        a = e["args"]
        if "incidentId" in a:
            return a["incidentId"].lower()
        if "proposalId" in a:
            return proposal_incident.get(a["proposalId"])
        if "actionId" in a:
            return proposal_incident.get(action_proposal.get(a["actionId"]))
        if "deviceId" in a:
            return device_incident.get(a["deviceId"].lower())
        return None

    def timeline(self, ref=None, limit=400):
        want = h(incident_id_hash(ref)) if ref else None
        maps = self._associations()
        by_tx = {}
        for e in self.events():
            by_tx.setdefault(e["transaction_hash"].lower(), []).append(e)

        items = []
        with connect(gw_transactions.DB_PATH) as db:
            rows = [dict(r) for r in db.execute(
                "SELECT account, function, contract, transaction_hash, status, block_number, gas_used, submitted_at, "
                "confirmed_at, block_timestamp, idempotency_key FROM transactions ORDER BY created_at").fetchall()]
        for r in rows:
            events = by_tx.get(r["transaction_hash"].lower(), [])
            incident = next(
                (i for i in (self._incident_of(e, maps) for e in events) if i),
                None,
            )

            if incident is None and r["function"] == "closeIncident":
                prefix = "incident-close:"
                key = r["idempotency_key"] or ""
                if key.startswith(prefix):
                    incident = h(incident_id_hash(key[len(prefix):]))

            if want and incident != want:
                continue
            items.append({"t": r["confirmed_at"] or r["submitted_at"] or 0, "kind": "tx", "actor": self.name_of(r["account"]),
                          "title": f"{self.contract_by_address.get(r['contract'], '')}.{r['function']}",
                          "status": r["status"], "block": r["block_number"], "gas": r["gas_used"], "tx": r["transaction_hash"],
                          "latency": round(r["confirmed_at"] - r["submitted_at"], 1) if r["confirmed_at"] and r["submitted_at"] else None,
                          "events": [{"name": e["event"], "contract": e["contract"], "args": e["args"]} for e in events],
                          "incident": incident})

        hashes = {a["hash"].lower() for a in self.artifacts(ref)} if want else set()
        for name in IDENTITIES:
            for row in self.net.c(name).store.get_log(limit=500):
                if row["event"] == "INCIDENT_STATE":
                    continue
                d = row["detail"]
                inc = row["incident_id_hash"]
                if inc is None and "proposal_id" in d:
                    inc = maps[0].get(d["proposal_id"])
                if inc is None and "action_id" in d:
                    inc = maps[0].get(maps[1].get(d["action_id"]))
                if inc is None and str(d.get("hash", "")).lower() in hashes:
                    inc = want
                if want and inc != want:
                    continue
                items.append({"t": row["ts"], "kind": "fetch" if row["event"] == "PEER_FETCH" else "local", "actor": name,
                              "title": row["event"], "level": row["level"], "detail": d, "incident": inc})
        items.sort(key=lambda x: (x["t"], 0 if x["kind"] == "tx" else 1))
        return to_jsonable(items[-limit:])

    # ------------------------------------------------------------------ stores / files / blocks
    def store(self, domain, table, limit=60):
        ctrl = self.net.c(domain)
        return {"domain": domain, "file": str(ctrl.store.db_path), "counts": ctrl.store.table_counts(),
                "table": table, "rows": to_jsonable(ctrl.store.table_rows(table, limit) if table else [])}

    def files(self):
        out = []
        for path in sorted(Path(self.net.run_dir).rglob("*")):
            if path.is_file():
                out.append({"file": str(path.relative_to(self.net.run_dir)), "bytes": path.stat().st_size,
                            "what": self._file_purpose(path.name)})
        return out

    @staticmethod
    def _file_purpose(name):
        if name.startswith("dic_"):
            return "private DIC database of one domain (incidents, evidence, blobs, votes, tasks, audit log)"
        if name.startswith("events_"):
            return "that domain's copy of every chain event it has read + its handler cursors"
        if name.startswith("observer_"):
            return "the simulator's own event feed (used for this visualisation)"
        if name.startswith("transactions"):
            return "gateway: every signed transaction (idempotency, nonce, hash, gas, latency) of all accounts"
        if name.startswith("vote_salts"):
            return "gateway: each voter's secret choice + salt until it reveals"
        return ""

    def blocks(self, n=12):
        w3 = self.client.w3
        head = w3.eth.block_number
        out = []
        for number in range(head, max(-1, head - n), -1):
            b = w3.eth.get_block(number, full_transactions=True)
            txs = []
            for t in b["transactions"]:
                sel = Web3.to_hex(t["input"])[:10]
                txs.append({"hash": Web3.to_hex(t["hash"]), "from": self.name_of(t["from"]),
                            "call": self.selectors.get(sel, sel), "to": self.contract_by_address.get((t["to"] or "").lower())})
            out.append({"number": number, "time": b["timestamp"], "tx_count": len(txs), "txs": txs,
                        "gas_used": b["gasUsed"], "proposer": self.name_of(b["miner"])})
        return out
