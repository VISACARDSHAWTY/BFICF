"""
SimNetwork = the whole BFICF federation, simulated in ONE process on a REAL Besu network.

* seven DomainControllers (OEM, CLOUD, EDGE, USER, SECAUTH, CORRELATOR, RECOVERY_VERIFIER), each with its OWN
  signing key, its OWN RPC endpoint (from .env), its OWN sqlite database and its OWN background thread;
* they talk to each other only through the chain and through hash-verified blob fetches (InProcessTransport),
  exactly like separate DIC processes would over HTTP;
* nothing here is a mock of the chain: every transaction goes to Besu and waits for a QBFT block.

What can be changed live: domains online/offline, faults (forced votes, tampered receipts, held-back task kinds,
bad recovery evidence), incidents (any type / severity / vector / evidence), governance timing.
"""
import json
import threading
import time
from collections import deque
from pathlib import Path

from gateway import domains as gw_domains
from gateway.client import BlockchainClient
from gateway.event_listener import BlockchainEventListener
from gateway.transactions import TransactionManager
from gateway.incidents import incident_id_hash
from dic import config
from dic.controller import DomainController
from dic.executor import ActionExecutor
from dic.models import IncidentRequest
from dic.policies import RuleBasedVotePolicy
from dic.store import Store
from dic.transport import InProcessTransport

IDENTITIES = ["OEM", "CLOUD", "EDGE", "USER", "SECAUTH", "CORRELATOR", "RECOVERY_VERIFIER"]
FEDERATION = config.FEDERATION_DOMAINS

DESCRIPTIONS = {
    "OEM": "Federation domain - votes, prepares firmware patches (PATCH), attests others' receipts",
    "CLOUD": "Federation domain - votes, revokes tokens / blocks traffic, attests others' receipts",
    "EDGE": "Federation domain - votes, isolates devices (QUARANTINE), owns devices",
    "USER": "Federation domain - votes, notifies the administrator (MONITOR), attests others' receipts",
    "SECAUTH": "Security Authority - administrative root: fallback finalizer, reopen, escalation watchdog",
    "CORRELATOR": "Service identity (CORRELATOR_ROLE) - submits federated correlation results",
    "RECOVERY_VERIFIER": "Service identity (DeviceRecovery.verifier) - final recovery assessment",
}


class SimExecutor(ActionExecutor):
    """Simulated executor with a fault switch: the listed attempts produce a receipt that is tampered AFTER hashing."""

    def __init__(self, domain):
        super().__init__(domain)
        self.tamper_attempts = set()

    def execute(self, action, attempt):
        receipt = super().execute(action, attempt)
        if attempt in self.tamper_attempts:
            receipt["proof"]["description"] = "tampered after hashing"
        return receipt


class SimVotePolicy:
    def __init__(self, base=None):
        self.base = base or RuleBasedVotePolicy()
        self.override = None

    def decide(self, ctx):
        if self.override:
            return self.override, f"forced by the simulator ({self.override})"
        return self.base.decide(ctx)


class SimNode:
    def __init__(self, name, controller):
        self.name = name
        self.controller = controller
        self.online = False
        self.faults = {"vote_override": None, "tamper_attempts": [], "recovery_score": 0.97,
                       "paused_kinds": [], "auto": True}


class SimNetwork:
    def __init__(self, run_dir, start_block="latest", tick_interval=1.0):
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.bus = InProcessTransport()
        self.nodes = {}
        self.incidents = {}                       # incident_id -> info (what the simulator injected)
        self.log = deque(maxlen=500)
        self._lock = threading.Lock()

        for name in IDENTITIES:
            controller = DomainController(
                name, store=Store(self.run_dir / f"dic_{name}.sqlite3"), transport=self.bus,
                start_block=start_block, listener_db=self.run_dir / f"events_{name}.sqlite3",
                vote_policy=SimVotePolicy(), executor=SimExecutor(name), tick_interval=tick_interval)
            self.nodes[name] = SimNode(name, controller)
            self.bus.register(controller)

        self.observer_client = BlockchainClient("SECAUTH")
        self.observer = BlockchainEventListener(self.observer_client, db_path=self.run_dir / "observer_events.sqlite3",
                                                start_block=start_block, poll_interval=1)
        self.sim_log("network created", run_dir=str(self.run_dir))

    # ---------------------------------------------------------------- lifecycle
    def sim_log(self, message, **detail):
        self.log.append({"t": time.time(), "message": message, **detail})

    def start(self):
        for name in IDENTITIES:
            self.set_online(name, True)
        self.observer.start()
        self.sim_log("all nodes online")

    def stop(self):
        for node in self.nodes.values():
            node.controller.stop()
        self.observer.stop()

    def c(self, name):
        return self.nodes[name].controller

    # ---------------------------------------------------------------- live controls
    def set_online(self, name, online):
        node = self.nodes[name]
        if online and not node.online:
            self.bus.offline.discard(name)
            node.controller.start()
        elif not online and node.online:
            self.bus.offline.add(name)
            node.controller.stop()
        node.online = online
        self.sim_log(f"{name} is now {'ONLINE' if online else 'OFFLINE'}")

    def set_faults(self, name, **faults):
        node = self.nodes[name]
        node.faults.update({k: v for k, v in faults.items() if k in node.faults})
        controller = node.controller
        controller.vote_policy.override = node.faults["vote_override"] or None
        controller.executor.tamper_attempts = set(node.faults["tamper_attempts"])
        controller.recovery.score = float(node.faults["recovery_score"])
        controller.paused_kinds = set(node.faults["paused_kinds"])
        controller.auto = bool(node.faults["auto"])
        self.sim_log(f"{name} faults -> {node.faults}")
        return node.faults

    def reset_faults(self):
        for name in IDENTITIES:
            self.set_faults(name, vote_override=None, tamper_attempts=[], recovery_score=0.97, paused_kinds=[], auto=True)
            if not self.nodes[name].online:
                self.set_online(name, True)
        self.sim_log("all faults cleared, all nodes online")

    # ---------------------------------------------------------------- incidents
    def inject_incident(self, domain="EDGE", incident_id=None, incident_type="CYBER", severity=7, device=None,
                        vector=None, evidence=None, detected_ago=5, register_device=True, auto_correlate=True,
                        affected=None, confidence="HIGH"):
        if domain not in FEDERATION:
            raise ValueError("Incidents are detected by a federation domain (OEM, CLOUD, EDGE, USER)")
        incident_id = incident_id or f"INC-{int(time.time() * 1000) % 10**9}"
        device = device or f"device-{incident_id[4:]}"
        ctrl = self.c(domain)

        if register_device:
            ctrl.register_device(device, {"model": "simulated-camera", "site": domain})
        body = {"device_id": device, "source": "simulator", "severity_hint": severity}
        body.update(vector or {})
        request = IncidentRequest(incident_id=incident_id, incident_vector=body, incident_type=incident_type,
                                  severity=severity, detected_at=ctrl.client.chain_time() - int(detected_ago),
                                  evidence=evidence or [])
        result = ctrl.register_incident(request)
        info = {"incident_id": incident_id, "domain": domain, "device": device, "type": incident_type,
                "severity": severity, "created_at": time.time(), "tx": result["transaction_hash"]}
        self.incidents[incident_id] = info
        self.sim_log(f"{domain} registered {incident_id} ({incident_type}, severity {severity})", incident=incident_id)

        if auto_correlate:
            self.correlate(incident_id, affected, confidence)
        return {**info, "registered": result}

    def correlate(self, incident_id, affected=None, confidence="HIGH",
              result=None, algorithm="sim-v1"):
        info = self.incidents.get(incident_id, {})
        affected = affected or list(FEDERATION)

        payload = result or {
            "cluster": [info.get("device", "unknown")],
            "affected": affected,
            "source": "simulator",
        }

        correlator = self.c("CORRELATOR")
        res = correlator.submit_correlation(
            incident_id, payload, confidence, affected, algorithm
        )

        contract = correlator.client.get_contract("CorrelationDecision")
        ih = bytes(incident_id_hash(incident_id))

        pending = contract.functions.pending(ih).call()
        print("CORRELATION CHECK:", incident_id, "pending:", pending)

        chain_affected = contract.functions.getPendingAffectedDomains(ih).call()
        print("AFFECTED ON CHAIN:", chain_affected)

        for name in FEDERATION:
            ctrl = self.c(name)
            matches = any(
                str(address).lower() == ctrl.me.lower()
                for address in chain_affected
            )
            print("DOMAIN ADDRESS:", name, ctrl.me, "matches:", matches)

        self.sim_log(
            "CORRELATION_SUBMITTED",
            incident_id=incident_id,
            result_hash=res["result_hash"],
            round=res["round"],
        )

        return res

    def start_recovery(self, domain, device):
        res = self.c(domain).start_recovery(device)
        self.sim_log(f"{domain} started recovery for {device}", device=device)
        return res

    # ---------------------------------------------------------------- governance / timing
    def governance(self):
        client = self.c("SECAUTH").client
        params = gw_domains.get_governance_params(client)
        params["execution_window_seconds"] = client.get_contract("ResponseExecution").functions.executionWindow().call()
        params["recovery_validation_window_seconds"] = client.get_contract("DeviceRecovery").functions.validationWindow().call()
        params["required_attestations"] = client.get_contract("ExecutionVerification").functions.requiredAttestations().call()
        params["required_recovery_approvals"] = client.get_contract("DeviceRecovery").functions.requiredApprovals().call()
        return params

    def set_governance(self, commit=None, reveal=None, execution_window=None, recovery_window=None,
                       quorum_bps=None):
        """SECAUTH transactions (the only account allowed to change these)."""
        client = self.c("SECAUTH").client
        tm, stamp, current = TransactionManager(client), int(time.time() * 1000), self.governance()
        gp = client.get_contract("GovernanceParams")
        if commit is not None or reveal is not None:
            tm.send(gp.functions.updateWindows(int(commit or current["commit_window_seconds"]),
                                               int(reveal or current["reveal_window_seconds"])),
                    idempotency_key=f"sim-windows:{stamp}")
        if quorum_bps is not None:
            tm.send(gp.functions.updateThresholds(current["quarantine_threshold_bps"], current["revoke_threshold_bps"],
                                                  current["patch_threshold_bps"], int(quorum_bps)),
                    idempotency_key=f"sim-quorum:{stamp}")
        if execution_window is not None:
            tm.send(client.get_contract("ResponseExecution").functions.setExecutionWindow(int(execution_window)),
                    idempotency_key=f"sim-exec-window:{stamp}")
        if recovery_window is not None:
            tm.send(client.get_contract("DeviceRecovery").functions.setValidationWindow(int(recovery_window)),
                    idempotency_key=f"sim-recovery-window:{stamp}")
        self.sim_log("governance updated", **{k: v for k, v in dict(
            commit=commit, reveal=reveal, execution_window=execution_window, recovery_window=recovery_window,
            quorum_bps=quorum_bps).items() if v is not None})
        return self.governance()

    # ---------------------------------------------------------------- waiting helpers (tests, scenarios)
    def wait_until(self, predicate, timeout=300, every=1.0):
        start = time.time()
        while time.time() - start < timeout:
            try:
                if predicate():
                    return True
            except Exception:                         # chain reads can briefly fail while nodes restart
                pass
            time.sleep(every)
        return False

    # ---------------------------------------------------------------- chain info
    def chain_info(self):
        w3, now = self.observer_client.w3, time.time()
        latest = w3.eth.get_block("latest")
        window = [w3.eth.get_block(max(0, latest["number"] - i)) for i in (0, 5)]
        spans = max(1, window[0]["number"] - window[1]["number"])
        info = {"chain_id": w3.eth.chain_id, "block": latest["number"], "block_time": latest["timestamp"],
                "seconds_since_last_block": int(now) - latest["timestamp"],
                "avg_block_seconds": round((window[0]["timestamp"] - window[1]["timestamp"]) / spans, 2),
                "tx_in_latest": len(latest["transactions"]), "gas_price": 0}
        for key, method in (("peers", "net_peerCount"), ):
            try:
                info[key] = int(w3.provider.make_request(method, [])["result"], 16)
            except Exception:
                info[key] = None
        try:
            validators = w3.provider.make_request("qbft_getValidatorsByBlockNumber", ["latest"])["result"]
            info["validators"] = validators
        except Exception:
            info["validators"] = None
        return info
