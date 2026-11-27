from web3 import Web3

from gateway import (incidents, evidence as gw_evidence, correlations, response_proposals as rp,
                     voting, execution, decisions)
from gateway.client import BlockchainClient
from gateway.dic_bridge import DICEventBridge
from gateway.errors import GatewayRevert
from gateway.event_listener import BlockchainEventListener
from gateway.hashing import commitment_bytes
from gateway.utils import incident_id_hash

from dic import config
from dic.classifier import classify_incident, classify_values
from dic.policies import RuleBasedPlanner, RuleBasedVotePolicy
from dic.executor import execute_action, receipt_commitment
from dic.ports import NullCorrelationEngine, PlanContext, VoteContext
from dic.recovery_agent import SimulatedRecoveryEvaluator
from dic.store import default_store
from dic.transport import NullTransport
from dic.util import h, norm
from dic.validator import validate_incident

INCIDENT_TYPES = ["SOFTWARE", "HARDWARE", "CYBER"]
DECISION_ACTIONS = {0: "QUARANTINE", 1: "PATCH", 2: "REVOKE", 3: "MONITOR"}
SHAREABLE = {"CORRELATION", "PROPOSAL_DETAILS"}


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
        self.rank = (config.FEDERATION_DOMAINS.index(self.domain) if self.is_federation
                     else len(config.FEDERATION_DOMAINS) + names.index(self.domain))

        self.listener = BlockchainEventListener(
            self.client,
            start_block=start_block,
            db_path=listener_db or config.DIC_DATA_DIR / f"events_{self.domain.lower()}.sqlite3",
        )
        self.bridge = DICEventBridge(self.listener)
        self._register_handlers()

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
        return [name for name in config.DOMAINS if name != self.domain]

    def _state(self, incident_hash):
        raw_hash = bytes.fromhex(h(incident_hash)[2:])
        value = self._c("IncidentRegistry").functions.stateOf(raw_hash).call()
        return incidents.INCIDENT_STATES[value]

    def _fetch_blob(self, hash_hex, candidates=None):
        blob = self.store.get_blob(hash_hex)
        if blob:
            return blob
        for domain in (candidates if candidates else self._peers()):
            if not domain or domain == self.domain:
                continue
            blob = self.transport.fetch(domain, h(hash_hex))
            if blob and h(commitment_bytes(blob["payload"])) == h(hash_hex):
                self.store.put_blob(hash_hex, blob["kind"], blob["payload"])
                return blob
        return None

    def serve_blob(self, hash_hex):
        blob = self.store.get_blob(hash_hex)
        return blob if blob and blob["kind"] in SHAREABLE else None

    def _incident_info(self, incident_hash):
        observed = self.store.get_observed_incident(incident_hash)
        if observed:
            return INCIDENT_TYPES[observed["incident_type"]], int(observed["severity"])
        incident = self._c("IncidentRegistry").functions.incidents(
            bytes.fromhex(h(incident_hash)[2:])
        ).call()
        return INCIDENT_TYPES[incident[1]], int(incident[2])

    def _register_handlers(self):
        handlers = [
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
        ]
        for contract, event, handler in handlers:
            self.bridge.register_handler(
                contract, event, handler,
                handler_id=f"dic:{self.domain}:{handler.__name__}",
            )

    def _h_incident_registered(self, event):
        args = event["args"]
        self.store.observe_incident(
            args["incidentId"], args["registeredBy"], args["incidentType"],
            args["severity"], args["detectedAt"], args["vectorCommitment"],
            event["block_number"],
        )
        self.store.log(
            "INCIDENT_OBSERVED",
            incident_id_hash_value=args["incidentId"],
            registered_by=args["registeredBy"],
            block=event["block_number"],
        )

    def _h_state_updated(self, event):
        args = event["args"]
        old_state = incidents.INCIDENT_STATES[args["oldState"]]
        new_state = incidents.INCIDENT_STATES[args["newState"]]
        incident_hash = args["incidentId"]
        self.store.set_observed_state(incident_hash, new_state)
        if self.store.get_incident_by_hash(incident_hash):
            self.store.set_incident_state(incident_hash, new_state)
        self.store.log(
            "INCIDENT_STATE", incident_id_hash_value=incident_hash,
            old=old_state, new=new_state,
        )

    def _h_correlation_submitted(self, event):
        args = event["args"]
        self.store.log(
            "CORRELATION_SUBMITTED",
            incident_id_hash_value=args["incidentId"],
            result_hash=h(args["resultHash"]),
            round=args["round"],
            submitted_by=args["submittedBy"],
        )

    def register_incident(self, request):
        data = validate_incident(request) if not isinstance(request, dict) else request
        classification = classify_incident(data)
        if data["detected_at"] > self._now() + config.CLOCK_SKEW_SECONDS:
            raise ValueError(
                f"detected_at is more than {config.CLOCK_SKEW_SECONDS}s in the future (chain time)"
            )

        base = {
            "incident_id": data["incident_id"],
            "domain": self.domain,
            "incident_type": data["incident_type"],
            "severity": data["severity"],
            "detected_at": data["detected_at"],
            "classification": classification,
            "incident_vector": data["incident_vector"],
        }
   
        self.store.save_incident({**base, "status": "PENDING"})

        result = incidents.register_incident(
            client=self.client,
            incident_id=data["incident_id"],
            incident_vector=data["incident_vector"],
            incident_type=data["incident_type"],
            severity=data["severity"],
            detected_at=data["detected_at"],
        )
        self.store.save_incident({
            **base,
            "status": "REGISTERED",
            "vector_commitment": result["vector_commitment"],
            "transaction_hash": result["transaction_hash"],
            "block_number": result["block_number"],
        })
        self.store.put_blob(
            result["vector_commitment"], "INCIDENT_VECTOR", data["incident_vector"]
        )

        evidence_items = data.get("evidence") or [data["incident_vector"]]
        evidence_hashes = [
            self.commit_evidence(
                data["incident_id"], item,
                "EVIDENCE" if data.get("evidence") else "INCIDENT_VECTOR",
            )["evidence_hash"]
            for item in evidence_items
        ]
        self.store.log(
            "INCIDENT_REGISTERED",
            incident_id_hash_value=h(incident_id_hash(data["incident_id"])),
            transaction_hash=result["transaction_hash"],
        )
        return {
            "incident_id": data["incident_id"],
            "domain": self.domain,
            "incident_type": data["incident_type"],
            "classification": classification,
            "severity": data["severity"],
            "detected_at": data["detected_at"],
            "incident_vector": data["incident_vector"],
            "vector_commitment": result["vector_commitment"],
            "transaction_hash": result["transaction_hash"],
            "block_number": result["block_number"],
            "evidence_hashes": evidence_hashes,
            "status": "REGISTERED",
        }

    def commit_evidence(self, incident_id, evidence_item, kind="EVIDENCE"):
        result = gw_evidence.commit_evidence(self.client, incident_id, evidence_item)
        incident_hash = h(incident_id_hash(incident_id))
        self.store.save_evidence(
            incident_hash, result["evidence_hash"], kind, result["transaction_hash"]
        )
        if isinstance(evidence_item, (dict, list)):
            self.store.put_blob(result["evidence_hash"], "EVIDENCE", evidence_item)
        return result

    def submit_correlation(self, incident_id, result, confidence, affected_domains,
                            algorithm_version="manual-v1"):
        submitted = correlations.submit_correlation(
            self.client, incident_id, result, confidence,
            affected_domains, algorithm_version,
        )
        self.store.put_blob(submitted["result_hash"], "CORRELATION", result)
        self.store.log(
            "CORRELATION_SUBMITTED",
            incident_id_hash_value=h(incident_id_hash(incident_id)),
            result_hash=submitted["result_hash"],
            round=submitted["round"],
        )
        return submitted

    def _create_proposal(self, incident_id, target_domain, target_resource, actions,
                         details, voting_duration):
        result = rp.create_response_proposal(
            self.client, incident_id, target_domain, target_resource,
            actions, details, voting_duration,
        )
        self.store.save_proposal(
            result["proposal_id"],
            incident_id_hash=h(incident_id_hash(incident_id)),
            proposer=self.me,
            target_resource_hash=result["target_resource_hash"],
            actions=result["actions"],
            status="PENDING",
        )
        self.store.put_blob(result["details_hash"], "PROPOSAL_DETAILS", details)
        self.store.log(
            "PROPOSAL_CREATED",
            incident_id_hash_value=h(incident_id_hash(incident_id)),
            proposal_id=result["proposal_id"],
            actions=result["actions"],
        )
        return result

    def propose(self, incident_id, target_domain=None, target_resource=None,
                actions=None, details=None, voting_duration=None):
        row = self.store.get_incident(incident_id)
        incident_hash = h(incident_id_hash(incident_id))
        plan = None
        if row:
            plan = self.planner.propose(PlanContext(
                domain=self.domain,
                incident_id_hash=incident_hash,
                classification=row["classification"] or classify_incident(row),
                vector=row["incident_vector"],
                proposal_actions=[],
                target_resource_hash="",
            ))
        target_resource = target_resource or (plan.target_resource if plan else None)
        actions = actions or (plan.actions if plan else None)
        if not target_resource or not actions:
            raise ValueError(
                "target_resource and actions are required (the incident vector names no resource)"
            )
        return self._create_proposal(
            incident_id,
            target_domain or self.domain,
            target_resource,
            actions,
            details if details is not None else (plan.details if plan else {
                "incident_id_hash": incident_hash
            }),
            voting_duration or (plan.voting_duration if plan else config.PROPOSAL_VOTING_SECONDS),
        )


    def _eligible(self, proposal_id):
        return self._c("ResponseProposal").functions.isEligibleVoter(proposal_id, self.me).call()

    def _h_proposal_created(self, event):
        args = event["args"]
        proposal_id = args["proposalId"]
        self.store.save_proposal(proposal_id, incident_id_hash=h(args["incidentId"]),
                                 proposer=args["proposer"], target_resource_hash=h(args["targetResourceId"]),
                                 voting_deadline=args["votingDeadline"], status="PENDING")
        self.store.log("PROPOSAL_OBSERVED", incident_id_hash_value=args["incidentId"], proposal_id=proposal_id)

    def _h_voting_started(self, event):
        args = event["args"]
        self.store.log("VOTING_STARTED", proposal_id=args["proposalId"],
                       commit_end=args["commitEnd"], reveal_end=args["revealEnd"])

    def _h_decision(self, event):
        args = event["args"]
        outcome = decisions.DECISION_OUTCOMES[args["outcome"]]
        self.store.save_proposal(args["proposalId"], decision=outcome,
                                 status="APPROVED" if args["outcome"] <= 3 else "REJECTED")
        self.store.log("DECISION", incident_id_hash_value=args["incidentId"], proposal_id=args["proposalId"],
                       outcome=outcome, valid_votes=args["validVotes"], eligible=args["eligibleVoters"])

    def _h_plan_created(self, event):
        args = event["args"]
        self.store.log("PLAN_CREATED", proposal_id=args["proposalId"], action_ids=args.get("actionIds", []))

    def _h_action_assigned(self, event):
        args = event["args"]
        self.store.log("ACTION_ASSIGNED", action_id=args["actionId"],
                       responsible_domain=args["responsibleDomain"])

    def _h_execution_reported(self, event):
        args = event["args"]
        self.store.log("EXECUTION_REPORTED", action_id=args["actionId"], receipt_hash=h(args["receiptHash"]))

    def _h_verification_updated(self, event):
        args = event["args"]
        self.store.log("ACTION_VERIFICATION_UPDATED", action_id=args["actionId"], status=args["status"])

    def _decide_vote(self, proposal_id):
        proposal = rp.get_response_proposal(self.client, proposal_id)
        incident_type, severity = self._incident_info(proposal["incident_id_hash"])
        signal = self.signal_provider.signal(proposal["incident_id_hash"]) if self.signal_provider else None
        context = VoteContext(domain=self.domain, incident_type=incident_type, severity=severity,
                              classification=classify_values(incident_type, severity),
                              proposal_actions=proposal["actions"],
                              has_local_evidence=bool(self.store.list_evidence(proposal["incident_id_hash"])),
                              signal=signal)
        return self.vote_policy.decide(context), proposal

    def commit_vote(self, proposal_id, choice=None):
        reason = "chosen by the caller"
        if choice is None:
            (choice, reason), _ = self._decide_vote(proposal_id)
        try:
            result = voting.commit_vote(self.client, proposal_id, choice)
        except ValueError as exc:
            if "different choice" in str(exc) or "does not match" in str(exc):
                self.store.log("DOUBLE_COMMIT_REJECTED", "WARN", proposal_id=proposal_id, attempted=choice)
                raise ValueError("A different vote was already committed; the first vote stands.") from exc
            raise
        self.store.save_vote(proposal_id, self.me, choice, reason, "COMMITTED")
        self.store.log("VOTE_COMMITTED", proposal_id=proposal_id, choice=choice, rationale=reason)
        return result

    def reveal_vote(self, proposal_id, choice=None):
        result = voting.reveal_vote(self.client, proposal_id, choice)
        self.store.save_vote(proposal_id, self.me, result["choice"], "", "REVEALED")
        self.store.log("VOTE_REVEALED", proposal_id=proposal_id, choice=result["choice"])
        return result

    def finalize_voting(self, proposal_id):
        return voting.finalize_voting(self.client, proposal_id)

    def create_execution_plan(self, proposal_id):
        proposal = rp.get_response_proposal(self.client, proposal_id)
        if proposal["status"] != "APPROVED":
            raise ValueError("Only approved proposals can receive an execution plan")
        if execution.get_execution_progress(self.client, proposal_id)["created"]:
            raise ValueError("An execution plan already exists")
        decision = decisions.get_decision(self.client, proposal_id)
        if decision["outcome_code"] not in DECISION_ACTIONS:
            raise ValueError("The decision does not authorize an execution plan")
        incident_type, severity = self._incident_info(proposal["incident_id_hash"])
        context = PlanContext(domain=self.domain, incident_id_hash=proposal["incident_id_hash"],
                              classification=classify_values(incident_type, severity), vector=None,
                              proposal_actions=proposal["actions"],
                              target_resource_hash=proposal["target_resource_hash"],
                              decided_action=DECISION_ACTIONS[decision["outcome_code"]])
        assignments = self.planner.plan_execution(context)
        result = execution.create_execution_plan(self.client, proposal_id, assignments)
        self.store.log("PLAN_CREATED", incident_id_hash_value=proposal["incident_id_hash"],
                       proposal_id=proposal_id, action_ids=result["action_ids"])
        return result

    def execute_action_now(self, action_id):
        receipt = execute_action(self.client, self.store, action_id, self.executor)
        receipt_hash = receipt_commitment(receipt)
        self.store.put_blob(receipt_hash, "RECEIPT", receipt)
        report = execution.report_execution(self.client, action_id, receipt)
        self.store.log("RECEIPT_REPORTED", action_id=action_id, action=receipt["action"],
                       attempt=receipt.get("attempt"), receipt_hash=receipt_hash)
        return {"receipt": receipt, **report}
