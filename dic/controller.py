import threading
import time

from web3 import Web3

from gateway import (incidents, evidence as gw_evidence, correlations, response_proposals as rp, voting,
                     execution, decisions, devices, recovery as gw_recovery)
from gateway.client import BlockchainClient
from gateway.dic_bridge import DICEventBridge
from gateway.errors import GatewayRevert
from gateway.event_listener import BlockchainEventListener
from gateway.hashing import commitment_bytes
from gateway.utils import incident_id_hash, resource_id

from dic import config
from dic.classifier import classify_incident, classify_values
from dic.executor import execute_action, receipt_commitment, validate_receipt
from dic.policies import RuleBasedPlanner, RuleBasedVotePolicy
from dic.ports import NullCorrelationEngine, PlanContext, VoteContext
from dic.recovery_agent import SimulatedRecoveryEvaluator
from dic.store import Store, default_store
from dic.transport import NullTransport
from dic.util import h, norm
from dic.validator import validate_incident

INCIDENT_TYPES = ["SOFTWARE", "HARDWARE", "CYBER"]
DECISION_ACTIONS = {0: "QUARANTINE", 1: "PATCH", 2: "REVOKE", 3: "MONITOR"}

SHAREABLE = {"RECEIPT", "CORRELATION", "RECOVERY_REMEDIATION", "RECOVERY_AI", "RECOVERY_ATTESTATION",
             "RECOVERY_EVIDENCE", "RECOVERY_ASSESSMENT", "DEVICE_METADATA", "PROPOSAL_DETAILS", "CLOSURE"}


class Reschedule(Exception):

    def __init__(self, delay, reason="", count=False):
        super().__init__(reason)
        self.delay, self.reason, self.count = delay, reason, count


class Conflict(Exception):
    """-.-"""


class DomainController:
    def __init__(self, domain, *, store=None, client=None, transport=None, vote_policy=None, planner=None,
                 recovery_evaluator=None, correlation_engine=None, signal_provider=None, executor=None,
                 correlation_verifier=None, auto=None, start_block="deployment", listener_db=None,
                 tick_interval=None):
        self.domain = domain.upper()
        self.client = client or BlockchainClient(self.domain)
        self.me = self.client.address
        self.store = store or default_store(self.domain)
        self.transport = transport or NullTransport()

        self.vote_policy = vote_policy or RuleBasedVotePolicy()
        self.planner = planner or RuleBasedPlanner()
        self.recovery = recovery_evaluator or SimulatedRecoveryEvaluator(self.store)
        self.correlation_engine = correlation_engine or NullCorrelationEngine()
        self.signal_provider = signal_provider
        self.executor = executor                     
        self.correlation_verifier = correlation_verifier
        self.auto = config.AUTO if auto is None else auto
        self.tick_interval = tick_interval or config.TICK_INTERVAL

        self.is_federation = self.domain in config.FEDERATION_DOMAINS
        names = list(config.DOMAINS)
        self.rank = config.FEDERATION_DOMAINS.index(self.domain) if self.is_federation else len(config.FEDERATION_DOMAINS) + names.index(self.domain)

        self.listener = BlockchainEventListener(
            self.client, start_block=start_block,
            db_path=listener_db or config.DIC_DATA_DIR / f"events_{self.domain.lower()}.sqlite3")
        self.bridge = DICEventBridge(self.listener)
        self._register_handlers()

        self._tick_lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self.last_error = None
        self.paused_kinds = set()           

   
    def _c(self, name):
        return self.client.get_contract(name)

    def _now(self):
        return self.client.chain_time()

    def domain_name_for_address(self, address):
        accounts = self.client.deployment.get("accounts", {})
        for name in config.DOMAINS:
            for key, value in accounts.items():
                if norm(key) == norm(name) and value.lower() == address.lower():
                    return name
        return None

    def _peers(self):
        return [n for n in config.DOMAINS if n != self.domain]

    def _state(self, id_hash):
        return incidents.INCIDENT_STATES[self._c("IncidentRegistry").functions.stateOf(bytes.fromhex(h(id_hash)[2:])).call()]

    def _fetch_blob(self, hash_hex, candidates=None):
        local = self.store.get_blob(hash_hex)
        if local:
            return local
        domains = list(dict.fromkeys([
            *(candidates or []),
            *self._peers(),
        ]))

        for domain in domains:
            if not domain or domain == self.domain:
                continue
            self.store.log(
                "BLOB_FETCH_DEBUG",
                requested_domain=domain,
                own_domain=self.domain,
                requested_hash=h(hash_hex),
            )
            blob = self.transport.fetch(domain, h(hash_hex))
            self.store.log(
                "BLOB_FETCH_RESULT",
                requested_domain=domain,
                found=bool(blob),
                kind=blob.get("kind") if blob else None,
            )
            if blob and h(commitment_bytes(blob["payload"])) == h(hash_hex):
                self.store.put_blob(hash_hex, blob["kind"], blob["payload"])
                self.store.log("PEER_FETCH", from_domain=domain, kind=blob["kind"], hash=h(hash_hex))
                return blob
        return None

    def serve_blob(self, hash_hex):
        blob = self.store.get_blob(hash_hex)
        return blob if blob and blob["kind"] in SHAREABLE else None

    def _incident_info(self, id_hash):
        observed = self.store.get_observed_incident(id_hash)
        if observed:
            return INCIDENT_TYPES[observed["incident_type"]], int(observed["severity"])
        inc = self._c("IncidentRegistry").functions.incidents(bytes.fromhex(h(id_hash)[2:])).call()
        return INCIDENT_TYPES[inc[1]], int(inc[2])

    def _register_handlers(self):
        pairs = [
            ("IncidentRegistry", "IncidentRegistered", self._h_incident_registered),
            ("IncidentRegistry", "IncidentStateUpdated", self._h_state_updated),
            ("CorrelationDecision", "CorrelationSubmitted", self._h_correlation_submitted),
            ("ResponseProposal", "ProposalCreated", self._h_proposal_created),
            ("FederatedVoting", "VotingStarted", self._h_voting_started),
            ("ResponseDecision", "DecisionFinalized", self._h_decision),
            ("ResponseExecution", "ExecutionPlanCreated", self._h_plan_created),
            ("ResponseExecution", "ActionAssigned", self._h_action_assigned),
            ("ResponseExecution", "ExecutionReported", self._h_execution_reported),
            ("ResponseExecution", "ActionVerificationUpdated", self._h_verification_updated),
            ("DeviceRecovery", "RecoveryRequested", self._h_recovery_requested),
            ("DeviceRecovery", "RecoveryApproved", self._h_recovery_approved),
        ]
        for contract, event, handler in pairs:
            self.bridge.register_handler(contract, event, handler, handler_id=f"dic:{self.domain}:{handler.__name__}")

    def _enqueue(self, key, kind, run_at=0, **payload):
        return self.store.enqueue(key, kind, run_at, payload)

    def _h_incident_registered(self, p):
        a = p["args"]
        self.store.observe_incident(a["incidentId"], a["registeredBy"], a["incidentType"], a["severity"],
                                    a["detectedAt"], a["vectorCommitment"], p["block_number"])
        self.store.log("INCIDENT_OBSERVED", incident_id_hash_value=a["incidentId"],
                       registered_by=a["registeredBy"], block=p["block_number"])

    def _h_state_updated(self, p):
        a = p["args"]
        old, new = incidents.INCIDENT_STATES[a["oldState"]], incidents.INCIDENT_STATES[a["newState"]]
        ih = a["incidentId"]
        self.store.set_observed_state(ih, new)
        mine = self.store.get_incident_by_hash(ih)
        if mine:
            self.store.set_incident_state(ih, new)
        self.store.log("INCIDENT_STATE", incident_id_hash_value=ih, old=old, new=new)

        if not (self.auto and self.is_federation and mine):
            return
        if new == "CORRELATED":
            self._enqueue(f"propose:{h(ih)}:{p['block_number']}", "auto_propose", incident=h(ih))
        elif new == "VERIFIED":
            self._enqueue(f"close:{h(ih)}", "close", incident=h(ih))

    def _h_correlation_submitted(self, p):
        a = p["args"]

        self.store.log(
            "CORR_HANDLER_ENTERED",
            incident_id_hash_value=h(a["incidentId"]),
            auto=self.auto,
            federation=self.is_federation,
        )

        if not (self.auto and self.is_federation):
            self.store.log("CORR_HANDLER_SKIPPED", reason="auto/federation false")
            return

        ih = h(a["incidentId"])
        affected = self._c("CorrelationDecision").functions.getPendingAffectedDomains(
            bytes.fromhex(ih[2:])
        ).call()

        self.store.log(
            "CORR_HANDLER_AFFECTED",
            incident_id_hash_value=ih,
            me=self.me,
            affected=list(affected),
        )

        if any(str(addr).lower() == self.me.lower() for addr in affected):
            self._enqueue(
                f"attest_corr:{ih}:{a['round']}",
                "attest_correlation",
                incident=ih,
                round=a["round"],
                result_hash=h(a["resultHash"]),
                submitted_by=a["submittedBy"],
            )
            self.store.log("CORR_HANDLER_ENQUEUED", incident_id_hash_value=ih)
        else:
            self.store.log("CORR_HANDLER_NOT_AFFECTED", incident_id_hash_value=ih)

    def _eligible(self, pid):
        return self._c("ResponseProposal").functions.isEligibleVoter(pid, self.me).call()

    def _h_proposal_created(self, p):
        a = p["args"]
        pid = a["proposalId"]
        self.store.save_proposal(pid, incident_id_hash=h(a["incidentId"]), proposer=a["proposer"],
                                 target_resource_hash=h(a["targetResourceId"]),
                                 voting_deadline=a["votingDeadline"], status="PENDING")
        self.store.log("PROPOSAL_OBSERVED", incident_id_hash_value=a["incidentId"], proposal_id=pid)
        if not self.auto:
            return
        if self.is_federation and self._eligible(pid):
            self._enqueue(f"vote:{pid}", "vote", proposal_id=pid)
        self._enqueue(f"expire:{pid}", "expire_proposal", a["votingDeadline"] + 1, proposal_id=pid)

    def _h_voting_started(self, p):
        a = p["args"]
        pid = a["proposalId"]
        if not self.auto:
            return
        if self.is_federation and self._eligible(pid):
            self._enqueue(f"reveal:{pid}", "reveal", a["commitEnd"], proposal_id=pid)
        delay = self.rank if self.is_federation else 3 + self.rank      # anyone may finalize; stagger the attempts
        self._enqueue(f"finalize:{pid}", "finalize", a["revealEnd"] + delay, proposal_id=pid)

    def _h_decision(self, p):
        a = p["args"]
        pid, outcome = a["proposalId"], a["outcome"]
        name = decisions.DECISION_OUTCOMES[outcome]
        self.store.save_proposal(pid, decision=name, status="APPROVED" if outcome <= 3 else "REJECTED")
        self.store.log("DECISION", incident_id_hash_value=a["incidentId"], proposal_id=pid, outcome=name,
                       valid_votes=a["validVotes"], eligible=a["eligibleVoters"])
        if not self.auto or outcome > 3:
            return

        prop = self._c("ResponseProposal")
        now = self._now()
        proposer = prop.functions.proposals(pid).call()[1]
        voters = prop.functions.getEligibleVoters(pid).call()
        if self.is_federation and (self.me == proposer or self.me in voters):
            delay = 0 if self.me == proposer else config.PLAN_GRACE_SECONDS * (1 + voters.index(self.me))
            self._enqueue(f"plan:{pid}", "create_plan", now + delay, proposal_id=pid)
        if self.is_federation and outcome in (0, 2):
            self._enqueue(f"device:{pid}", "apply_device", proposal_id=pid)
        if self.client.get_contract("DomainRegistry").functions.isSecurityAuthority(self.me).call():
            self._enqueue(f"watchdog:{pid}", "approved_watchdog", now + config.PLAN_GRACE_SECONDS * 5, proposal_id=pid)

    def _h_plan_created(self, p):
        a = p["args"]
        if self.auto:
            self._enqueue(f"stalled:{a['proposalId']}", "escalate_stalled", a["deadline"] + 1, proposal_id=a["proposalId"])

    def _h_action_assigned(self, p):
        a = p["args"]
        if self.auto and a["responsibleDomain"].lower() == self.me.lower():
            self._enqueue(f"execute:{a['actionId']}:{p['block_number']}", "execute", action_id=a["actionId"])

    def _h_execution_reported(self, p):
        a = p["args"]
        if self.auto and self.is_federation and a["responsibleDomain"].lower() != self.me.lower():
            self._enqueue(f"attest:{a['actionId']}:{h(a['receiptHash'])}", "attest_action",
                          action_id=a["actionId"], receipt_hash=h(a["receiptHash"]))

    def _h_verification_updated(self, p):
        a = p["args"]
        if not (self.auto and a["status"] == 3):          # 3 = FAILED -> responsible domain re-executes
            return
        action = execution.get_execution_action(self.client, a["actionId"])
        if action["responsible_domain"].lower() == self.me.lower():
            self._enqueue(f"execute:{a['actionId']}:{p['block_number']}", "execute", action_id=a["actionId"])

    def _h_recovery_requested(self, p):
        a = p["args"]
        rid = a["requestId"]
        if not self.auto:
            return
        request = gw_recovery.get_recovery_request(self.client, rid)
        self._enqueue(f"rexpire:{rid}", "recovery_expire", request["expiresAt"] + 1, request_id=rid)
        if self.is_federation and a["requestingDomain"].lower() != self.me.lower():
            self._enqueue(f"rvalidate:{rid}", "recovery_validate", request_id=rid)

    def _h_recovery_approved(self, p):
        rid = p["args"]["requestId"]
        if self.auto and self._c("DeviceRecovery").functions.verifier().call().lower() == self.me.lower():
            self._enqueue(f"rfinalize:{rid}", "recovery_finalize", request_id=rid)

  
    def tick(self):
        with self._tick_lock:
            events = self.listener.poll_once()
            tasks = self.run_due_tasks()
        return {"events": events, "tasks": tasks}

    def run_due_tasks(self, limit=50):
        now, ran = self._now(), 0
        for task in self.store.due_tasks(now, limit):
            self.store.log(
                "TASK_DISPATCH_DEBUG",
                task_key=task["task_key"],
                kind=task["kind"],
                run_at=task.get("run_at"),
                payload=task.get("payload"),
            )
            key = task["task_key"]
            if task["kind"] in self.paused_kinds:
                continue                                 
            try:
                self.store.log("TASK_CALL_DEBUG", task_key=key, kind=task["kind"])
                getattr(self, f"_t_{task['kind']}")(task["payload"], now)
                self.store.finish_task(key, "DONE")
            except Reschedule as wait:
                self.store.reschedule_task(key, now + max(1, wait.delay), wait.reason, count_attempt=wait.count)
            except Exception as exc:
                attempts = task["attempts"] + 1
                self.last_error = f"{task['kind']} {key}: {exc}"
                if attempts >= config.TASK_MAX_ATTEMPTS:
                    self.store.finish_task(key, "DEAD", str(exc))
                    self.store.log("TASK_DEAD", "ERROR", task=key, error=str(exc))
                else:
                    self.store.reschedule_task(key, now + min(2 ** attempts * 2, 60), str(exc))
            ran += 1
        return ran

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop():
            while not self._stop.is_set():
                try:
                    self.tick()
                except Exception as exc:
                    self.last_error = str(exc)
                self._stop.wait(self.tick_interval)

        self._thread = threading.Thread(target=loop, name=f"dic-{self.domain}", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self.tick_interval + 5)

    def _t_auto_propose(self, p, now):
        ih = p["incident"]
        row = self.store.get_incident_by_hash(ih)
        if not row or self._state(ih) != "CORRELATED":
            return
        if not self._c("CorrelationDecision").functions.isAffectedDomain(bytes.fromhex(ih[2:]), self.me).call():
            self.store.log("AUTO_PROPOSE_SKIPPED", incident_id_hash_value=ih, reason="this domain is not affected")
            return
        ctx = PlanContext(domain=self.domain, incident_id_hash=ih, classification=row["classification"] or classify_incident(row),
                          vector=row["incident_vector"], proposal_actions=[], target_resource_hash="")
        plan = self.planner.propose(ctx)
        if plan is None:
            self.store.log("AUTO_PROPOSE_SKIPPED", incident_id_hash_value=ih,
                           reason="no target resource in the incident vector - propose manually")
            return
        self._create_proposal(row["incident_id"], plan.target_domain, plan.target_resource, plan.actions,
                              plan.details, plan.voting_duration)

    def _decide_vote(self, pid):
        prop = rp.get_response_proposal(self.client, pid)
        ih = prop["incident_id_hash"]
        incident_type, severity = self._incident_info(ih)
        signal = self.signal_provider.signal(ih) if self.signal_provider else None
        ctx = VoteContext(domain=self.domain, incident_type=incident_type, severity=severity,
                          classification=classify_values(incident_type, severity),
                          proposal_actions=prop["actions"], has_local_evidence=bool(self.store.list_evidence(ih)),
                          signal=signal)
        return self.vote_policy.decide(ctx), prop

    def _t_vote(self, p, now):
        pid = p["proposal_id"]
        voting_c = self._c("FederatedVoting")
        prop = rp.get_response_proposal(self.client, pid)
        if prop["status"] != "PENDING" or not self._eligible(pid):
            return
        if voting_c.functions.hasCommitted(pid, self.me).call():
            self._schedule_voting(pid)
            return
        (choice, why), _ = self._decide_vote(pid)
        voting.commit_vote(self.client, pid, choice)
        self.store.save_vote(pid, self.me, choice, why, "COMMITTED")
        self.store.log("VOTE_COMMITTED", incident_id_hash_value=prop["incident_id_hash"], proposal_id=pid,
                       choice=choice, rationale=why)
        self._schedule_voting(pid)

    def _schedule_voting(self, pid):
        s = voting.get_voting_session(self.client, pid)
        if s["started"]:
            self._enqueue(f"reveal:{pid}", "reveal", s["commit_end"], proposal_id=pid)
            self._enqueue(f"finalize:{pid}", "finalize", s["reveal_end"] + self.rank, proposal_id=pid)

    def _t_reveal(self, p, now):
        pid = p["proposal_id"]
        s = voting.get_voting_session(self.client, pid)
        voting_c = self._c("FederatedVoting")
        if s["finalized"] or voting_c.functions.hasRevealed(pid, self.me).call():
            return
        if not voting_c.functions.hasCommitted(pid, self.me).call():
            self.store.log("NO_COMMITMENT_TO_REVEAL", "WARN", proposal_id=pid)
            return
        if now < s["commit_end"]:
            raise Reschedule(s["commit_end"] - now)
        if now >= s["reveal_end"]:
            self.store.save_vote(pid, self.me, (voting.get_stored_vote(self.client, pid) or ("?",))[0], "", "MISSED")
            self.store.log("REVEAL_WINDOW_MISSED", "WARN", proposal_id=pid)
            return
        voting.reveal_vote(self.client, pid)
        vote = voting.get_stored_vote(self.client, pid)
        self.store.save_vote(pid, self.me, vote[0], "", "REVEALED")
        self.store.log("VOTE_REVEALED", proposal_id=pid, choice=vote[0])

    def _t_finalize(self, p, now):
        pid = p["proposal_id"]
        s = voting.get_voting_session(self.client, pid)
        if s["finalized"] or not s["started"]:
            return
        if now < s["reveal_end"]:
            raise Reschedule(s["reveal_end"] - now)
        try:
            voting.finalize_voting(self.client, pid)
        except ValueError:
            return                                      
        except GatewayRevert as exc:
            if "finalized" in exc.reason.lower():
                return
            raise

    def _t_expire_proposal(self, p, now):
        pid = p["proposal_id"]
        prop = rp.get_response_proposal(self.client, pid)
        if prop["status"] != "PENDING" or prop["voting_started"]:
            return
        if now < prop["voting_deadline"]:
            raise Reschedule(prop["voting_deadline"] - now + 1)
        try:
            rp.expire_proposal(self.client, pid)
            self.store.log("PROPOSAL_EXPIRED", "WARN", proposal_id=pid)
        except GatewayRevert as exc:
            if "not pending" in exc.reason.lower():
                return
            raise

    def _t_create_plan(self, p, now):
        pid = p["proposal_id"]
        prop = rp.get_response_proposal(self.client, pid)
        if prop["status"] != "APPROVED" or execution.get_execution_progress(self.client, pid)["created"]:
            return
        if self.me != prop["proposer"] and self.me not in prop["eligible_voters"]:
            return
        decision = decisions.get_decision(self.client, pid)
        if decision["outcome_code"] not in DECISION_ACTIONS:
            return
        incident_type, severity = self._incident_info(prop["incident_id_hash"])
        ctx = PlanContext(domain=self.domain, incident_id_hash=prop["incident_id_hash"],
                          classification=classify_values(incident_type, severity), vector=None,
                          proposal_actions=prop["actions"], target_resource_hash=prop["target_resource_hash"],
                          decided_action=DECISION_ACTIONS[decision["outcome_code"]])
        assignments = self.planner.plan_execution(ctx)
        for item in assignments:                            # the off-chain details behind each on-chain detailsHash
            self.store.put_blob(h(commitment_bytes(item["details"])), "ACTION_DETAILS", item["details"])
        try:
            result = execution.create_execution_plan(self.client, pid, assignments)
        except GatewayRevert as exc:
            if "already exists" in exc.reason.lower():
                return
            raise
        self.store.log("PLAN_CREATED", incident_id_hash_value=prop["incident_id_hash"], proposal_id=pid,
                       action_ids=result["action_ids"])

    def _t_apply_device(self, p, now):
        pid = p["proposal_id"]
        decision = decisions.get_decision(self.client, pid)
        prop = rp.get_response_proposal(self.client, pid)
        target = prop["target_resource_hash"]
        if decision.get("outcome") not in ("QUARANTINE", "REVOKE"):
            return
        if not self._c("DeviceRegistry").functions.deviceExists(bytes.fromhex(target[2:])).call():
            return
        device = devices.get_device(self.client, target)
        if device["owning_domain"].lower() != self.me.lower():
            return
        if (decision["outcome"] == "QUARANTINE" and device["state"] != "ACTIVE") or device["state"] == "REVOKED":
            return
        devices.apply_decision(self.client, target, pid)
        self.store.log("DEVICE_DECISION_APPLIED", proposal_id=pid, outcome=decision["outcome"], device=target)

    def _t_execute(self, p, now):
        action_id = p["action_id"]
        action = execution.get_execution_action(self.client, action_id)
        if action["responsible_domain"].lower() != self.me.lower() or action["status"] not in ("PENDING", "FAILED"):
            return
        self.execute_action_now(action_id)

    def execute_action_now(self, action_id):
        """Execute the local action, keep the receipt (served to peers by hash) and report its commitment."""
        receipt = execute_action(self.client, self.store, action_id, self.executor)
        receipt_hash = receipt_commitment(receipt)
        self.store.put_blob(receipt_hash, "RECEIPT", receipt)
        report = execution.report_execution(self.client, action_id, receipt)
        self.store.log("RECEIPT_REPORTED", action_id=action_id, action=receipt["action"],
                       attempt=receipt.get("attempt"), receipt_hash=receipt_hash)
        return {"receipt": receipt, **report}

    def _t_attest_action(self, p, now):
        action_id, receipt_hash = p["action_id"], h(p["receipt_hash"])
        action = execution.get_execution_action(self.client, action_id)
        if action["status"] != "SUBMITTED" or h(action["receipt_hash"]) != receipt_hash:
            return
        if action["responsible_domain"].lower() == self.me.lower():
            return
        if execution.get_execution_progress(self.client, action["proposal_id"]).get("escalated"):
            return
        key = Web3.solidity_keccak(["uint256", "bytes32"], [action_id, bytes.fromhex(receipt_hash[2:])])
        if self._c("ExecutionVerification").functions.hasAttested(key, self.me).call():
            return
        responsible = self.domain_name_for_address(action["responsible_domain"])
        blob = self._fetch_blob(receipt_hash, [responsible] if responsible else None)
        if blob is None:
            raise Reschedule(config.PAYLOAD_RETRY_SECONDS, f"receipt {receipt_hash[:10]} not available yet")
        ok, reason = validate_receipt(blob["payload"], action, self.client.resolve_domain_address)
        execution.attest_action(self.client, action_id, ok)
        self.store.log("ACTION_ATTESTED", "INFO" if ok else "WARN", incident_id_hash_value=action["incident_id"],
                       action_id=action_id, valid=ok, reason=reason)

    def _t_attest_correlation(self, p, now):
        ih = p["incident"]
        pending = self._c("CorrelationDecision").functions.pending(
            bytes.fromhex(ih[2:])
        ).call()

        if not pending[8]:
            self.store.log("CORR_DEBUG", incident_id_hash_value=ih,
                        reason="pending inactive")
            return

        if pending[5] != p["round"]:
            self.store.log("CORR_DEBUG", incident_id_hash_value=ih,
                        reason="round mismatch",
                        pending_round=pending[5], task_round=p["round"])
            return

        if h(pending[0]) != h(p["result_hash"]):
            self.store.log("CORR_DEBUG", incident_id_hash_value=ih,
                        reason="result hash mismatch",
                        pending_hash=h(pending[0]),
                        task_hash=h(p["result_hash"]))
            return

        affected = self._c("CorrelationDecision").functions.getPendingAffectedDomains(
            bytes.fromhex(ih[2:])
        ).call()

        if not any(str(addr).lower() == self.me.lower() for addr in affected):
            self.store.log("CORR_DEBUG", incident_id_hash_value=ih,
                        reason="domain not affected",
                        me=self.me, affected=list(affected))
            return

        submitter = self.domain_name_for_address(p["submitted_by"])
        blob = self._fetch_blob(p["result_hash"], [submitter] if submitter else None)

        if blob is None:
            raise Reschedule(
                config.PAYLOAD_RETRY_SECONDS,
                "correlation result not available yet"
            )

        if self.correlation_verifier:
            ok, reason = self.correlation_verifier(
                ih, blob["payload"], pending[2]
            )
        else:
            ok = self.store.get_observed_incident(ih) is not None
            reason = "incident known on chain; payload matches its commitment"

        if not ok:
            self.store.log("CORRELATION_REJECTED", "WARN",
                        incident_id_hash_value=ih, reason=reason)
            return

        correlations.attest_correlation(self.client, ih, p["result_hash"])
        self.store.log("CORRELATION_ATTESTED",
                    incident_id_hash_value=ih, round=p["round"])
    
    def _t_close(self, p, now):
        ih = p["incident"]
        row = self.store.get_incident_by_hash(ih)
        if not row or self._state(ih) != "VERIFIED":
            return
        proposals = [x for x in self.store.list_proposals_for_incident(ih) if x["status"] == "APPROVED"]
        pid = proposals[-1]["proposal_id"] if proposals else None
        progress = execution.get_execution_progress(self.client, pid) if pid else {}
        record = {"incident_id": row["incident_id"], "incident_id_hash": ih, "closed_by": self.domain,
                  "closed_at": int(time.time()), "classification": row["classification"],
                  "proposal_id": pid, "decision": proposals[-1]["decision"] if proposals else None,
                  "actions": [{"action_id": a["action_id"], "action": a["action"], "status": a["status"],
                               "receipt_hash": a["receipt_hash"]} for a in progress.get("actions", [])]}
        closure_hash = commitment_bytes(record).hex()
        self.store.put_blob(closure_hash, "CLOSURE", record)

        result = incidents.close_incident(self.client, row["incident_id"], record)

        if result["closure_hash"].lower().removeprefix("0x") != closure_hash.lower():
            raise RuntimeError("Closure record hash mismatch")

        self.store.log("INCIDENT_CLOSED", incident_id_hash_value=ih,
                       closure_hash=result["closure_hash"])

    def _t_escalate_stalled(self, p, now):
        pid = p["proposal_id"]
        progress = execution.get_execution_progress(self.client, pid)
        if not progress["created"] or progress["complete"] or progress["escalated"]:
            return
        if now <= progress["deadline"]:
            raise Reschedule(progress["deadline"] - now + 1)
        try:
            execution.escalate_stalled_execution(self.client, pid)
            self.store.log("EXECUTION_ESCALATED", "WARN", proposal_id=pid)
        except GatewayRevert as exc:
            if "already" in exc.reason.lower() or "complete" in exc.reason.lower():
                return
            raise

    def _t_approved_watchdog(self, p, now):
        pid = p["proposal_id"]
        prop = rp.get_response_proposal(self.client, pid)
        if self._state(prop["incident_id_hash"]) != "APPROVED" or execution.get_execution_progress(self.client, pid)["created"]:
            return
        incidents.force_escalate_approved(self.client, prop["incident_id_hash"])
        self.store.log("APPROVED_BUT_NOT_EXECUTED", "WARN", incident_id_hash_value=prop["incident_id_hash"], proposal_id=pid)

    def _recovery_inputs(self, request):
        owner = self.domain_name_for_address(request["requestingDomain"])
        wanted = {"remediation": request["remediationHash"], "ai_evaluation": request["aiEvaluationHash"],
                  "attestation": request["attestationHash"], "evidence": request["recoveryEvidenceHash"]}
        artifacts = {}
        for name, hash_value in wanted.items():
            blob = self._fetch_blob(h(hash_value), [owner] if owner else None)
            if blob is None:
                return None, None
            artifacts[name] = blob["payload"]
        device = devices.get_device(self.client, h(request["deviceId"]))
        meta = self._fetch_blob(device["metadata_hash"], [owner] if owner else None)
        return artifacts, (meta["payload"] if meta else None)

    def _t_recovery_validate(self, p, now):
        rid = p["request_id"]
        request = gw_recovery.get_recovery_request(self.client, rid)
        if request["status"] != 0 or request["requestingDomain"].lower() == self.me.lower():
            return
        if self._c("DeviceRecovery").functions.hasValidated(rid, self.me).call() or now >= request["expiresAt"]:
            return
        artifacts, metadata = self._recovery_inputs(request)
        if artifacts is None:
            raise Reschedule(config.PAYLOAD_RETRY_SECONDS, "recovery artifacts not available yet")
        ok, reason = self.recovery.validate(artifacts, metadata, {"device_hash": h(request["deviceId"])})
        gw_recovery.validate_recovery(self.client, rid, bool(ok))
        self.store.log("RECOVERY_VALIDATED", "INFO" if ok else "WARN", request_id=rid, approved=ok, reason=reason)

    def _t_recovery_finalize(self, p, now):
        rid = p["request_id"]
        request = gw_recovery.get_recovery_request(self.client, rid)
        if request["status"] != 1:
            return
        artifacts, metadata = self._recovery_inputs(request)
        if artifacts is None:
            raise Reschedule(config.PAYLOAD_RETRY_SECONDS, "recovery artifacts not available yet")
        ok, document = self.recovery.final_assessment(artifacts, metadata, {"device_hash": h(request["deviceId"])})
        assessment_hash = h(commitment_bytes(document))
        self.store.put_blob(assessment_hash, "RECOVERY_ASSESSMENT", document)
        gw_recovery.finalize_recovery(self.client, rid, bool(ok), assessment_hash)
        self.store.log("RECOVERY_FINALIZED", request_id=rid, successful=ok)

    def _t_recovery_expire(self, p, now):
        rid = p["request_id"]
        request = gw_recovery.get_recovery_request(self.client, rid)
        if request["status"] != 0:
            return
        if now < request["expiresAt"]:
            raise Reschedule(request["expiresAt"] - now + 1)
        gw_recovery.expire_recovery_request(self.client, rid)
        self.store.log("RECOVERY_EXPIRED", "WARN", request_id=rid)

    def register_incident(self, request):
        data = validate_incident(request) if not isinstance(request, dict) else request
        classification = classify_incident(data)

        if data["detected_at"] > self._now() + config.CLOCK_SKEW_SECONDS:
            raise ValueError(f"detected_at is more than {config.CLOCK_SKEW_SECONDS}s in the future (chain time)")

        base = {"incident_id": data["incident_id"], "domain": self.domain, "incident_type": data["incident_type"],
                "severity": data["severity"], "detected_at": data["detected_at"], "classification": classification,
                "incident_vector": data["incident_vector"]}
        self.store.save_incident({**base, "status": "PENDING"})          # outbox: survives a crash mid-registration

        result = incidents.register_incident(
            client=self.client, incident_id=data["incident_id"], incident_vector=data["incident_vector"],
            incident_type=data["incident_type"], severity=data["severity"], detected_at=data["detected_at"])

        self.store.save_incident({**base, "status": "REGISTERED", "vector_commitment": result["vector_commitment"],
                                  "transaction_hash": result["transaction_hash"], "block_number": result["block_number"]})
        self.store.put_blob(result["vector_commitment"], "INCIDENT_VECTOR", data["incident_vector"])

        items = data.get("evidence") or [data["incident_vector"]]         # nothing supplied: the vector is the evidence
        evidence_hashes = [self.commit_evidence(data["incident_id"], item,
                                                "EVIDENCE" if data.get("evidence") else "INCIDENT_VECTOR")["evidence_hash"]
                           for item in items]
        self.store.log("INCIDENT_REGISTERED", incident_id_hash_value=h(incident_id_hash(data["incident_id"])),
                       transaction_hash=result["transaction_hash"])

        return {"incident_id": data["incident_id"], "domain": self.domain, "incident_type": data["incident_type"],
                "classification": classification, "severity": data["severity"], "detected_at": data["detected_at"],
                "incident_vector": data["incident_vector"], "vector_commitment": result["vector_commitment"],
                "transaction_hash": result["transaction_hash"], "block_number": result["block_number"],
                "evidence_hashes": evidence_hashes, "status": "REGISTERED"}

    def commit_evidence(self, incident_id, evidence_item, kind="EVIDENCE"):
        result = gw_evidence.commit_evidence(self.client, incident_id, evidence_item)
        ih = h(incident_id_hash(incident_id))
        self.store.save_evidence(ih, result["evidence_hash"], kind, result["transaction_hash"])
        if isinstance(evidence_item, (dict, list)):
            self.store.put_blob(result["evidence_hash"], "EVIDENCE", evidence_item)
        elif isinstance(evidence_item, str):                 # hash = keccak(raw text); kept as {"raw_text": ...}
            self.store.put_blob(result["evidence_hash"], "EVIDENCE", {"raw_text": evidence_item})
        elif isinstance(evidence_item, (bytes, bytearray)):
            self.store.put_blob(result["evidence_hash"], "EVIDENCE", {"raw_hex": bytes(evidence_item).hex()})
        return result

    def submit_correlation(self, incident_id, result, confidence, affected_domains, algorithm_version="manual-v1"):
        res = correlations.submit_correlation(self.client, incident_id, result, confidence, affected_domains,
                                              algorithm_version)
        self.store.put_blob(res["result_hash"], "CORRELATION", result)
        self.store.log("CORRELATION_SUBMITTED", incident_id_hash_value=h(incident_id_hash(incident_id)),
                       result_hash=res["result_hash"], round=res["round"])
        return res

    def _create_proposal(self, incident_id, target_domain, target_resource, actions, details, voting_duration):
        res = rp.create_response_proposal(self.client, incident_id, target_domain, target_resource, actions,
                                          details, voting_duration)
        self.store.save_proposal(res["proposal_id"], incident_id_hash=h(incident_id_hash(incident_id)),
                                 proposer=self.me, target_resource_hash=res["target_resource_hash"],
                                 actions=res["actions"], status="PENDING")
        self.store.put_blob(res["details_hash"], "PROPOSAL_DETAILS", details)
        self.store.log("PROPOSAL_CREATED", incident_id_hash_value=h(incident_id_hash(incident_id)),
                       proposal_id=res["proposal_id"], actions=res["actions"])
        return res

    def propose(self, incident_id, target_domain=None, target_resource=None, actions=None, details=None,
                voting_duration=None):
        row = self.store.get_incident(incident_id)
        ih = h(incident_id_hash(incident_id))
        plan = None
        if row:
            plan = self.planner.propose(PlanContext(
                domain=self.domain, incident_id_hash=ih, classification=row["classification"] or classify_incident(row),
                vector=row["incident_vector"], proposal_actions=[], target_resource_hash=""))
        target_resource = target_resource or (plan.target_resource if plan else None)
        actions = actions or (plan.actions if plan else None)
        if not target_resource or not actions:
            raise ValueError("target_resource and actions are required (the incident vector names no resource)")
        return self._create_proposal(
            incident_id, target_domain or self.domain, target_resource, actions,
            details if details is not None else (plan.details if plan else {"incident_id_hash": ih}),
            voting_duration or (plan.voting_duration if plan else config.PROPOSAL_VOTING_SECONDS))

    def commit_vote(self, proposal_id, choice=None):
        why = "chosen by the caller"
        if choice is None:
            (choice, why), _ = self._decide_vote(proposal_id)
        try:
            result = voting.commit_vote(self.client, proposal_id, choice)
        except ValueError as exc:
            if "different choice" in str(exc) or "does not match" in str(exc):
                self.store.log("DOUBLE_COMMIT_REJECTED", "WARN", proposal_id=proposal_id, attempted=choice)
                raise Conflict("This domain already committed a different vote; the first vote stands.") from exc
            raise
        self.store.save_vote(proposal_id, self.me, choice, why, "COMMITTED")
        self._schedule_voting(proposal_id)
        return result

    def reveal_vote(self, proposal_id, choice=None):
        result = voting.reveal_vote(self.client, proposal_id, choice)
        self.store.save_vote(proposal_id, self.me, result["choice"], "", "REVEALED")
        return result

    def register_device(self, device, metadata=None):
        dev_hash = h(devices.device_id(device))
        meta = dict(metadata or {})
        meta.setdefault("device", device)
        meta.setdefault("domain", self.domain)
        address = getattr(self.recovery, "attestation_address", None)
        if address:
            meta.setdefault("attestation_address", address(dev_hash))
        result = devices.register_device(self.client, device, meta)
        self.store.save_resource(dev_hash, device, "DEVICE", onchain=True)
        self.store.put_blob(result["metadata_hash"], "DEVICE_METADATA", meta)
        return {**result, "metadata": meta}

    def start_recovery(self, device):
        dev = devices.get_device(self.client, device)
        if dev["owning_domain"].lower() != self.me.lower():
            raise ValueError("Only the owning domain can start recovery")
        if dev["state"] != "QUARANTINED":
            raise ValueError(f"Device is {dev['state']}, recovery requires QUARANTINED")
        artifacts = self.recovery.produce(device, dev["device_id"], {})
        kinds = {"remediation": "RECOVERY_REMEDIATION", "ai_evaluation": "RECOVERY_AI",
                 "attestation": "RECOVERY_ATTESTATION", "evidence": "RECOVERY_EVIDENCE"}
        hashes = {}
        for name, kind in kinds.items():
            hashes[name] = h(commitment_bytes(artifacts[name]))
            self.store.put_blob(hashes[name], kind, artifacts[name])
        result = gw_recovery.submit_recovery_request(
            self.client, dev["device_id"], hashes["remediation"], hashes["ai_evaluation"],
            hashes["attestation"], hashes["evidence"])
        self.store.log("RECOVERY_STARTED", device=dev["device_id"], request_id=result["request_id"])
        return result
 
    def status(self):
        counts = {}
        for t in self.store.list_tasks(limit=100000):
            counts[t["status"]] = counts.get(t["status"], 0) + 1
        latest = self.client.w3.eth.get_block("latest")
        return {"domain": self.domain, "address": self.me, "auto": self.auto, "block": latest["number"],
                "chain_time": latest["timestamp"],
                "seconds_since_last_block": int(time.time()) - latest["timestamp"],
                "listener": self.listener.get_status(), "tasks": counts, "last_error": self.last_error}
