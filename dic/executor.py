"""
Local action executors (build guide Phase 5.6): Edge isolates a device, Cloud revokes a token / blocks traffic,
OEM prepares firmware, User notifies the administrator. They are SIMULATED (execution_mode = SIMULATED) and
return a structured receipt ER whose commitment goes on-chain; the receipt itself is served to peers by hash.

One generic implementation replaces the four copy-pasted executors. Changes vs. the old version:
  * a domain no longer needs to "know" the target resource: ResponseExecution takes ONE target resource from
    the proposal for every action of the plan, so the old per-domain resource checks could never match
    (OEM-FIRMWARE-001 / USER-ADMIN-001 / the single EDGE hash);
  * after a FAILED attestation the executor produces a NEW receipt (attempt + 1) - before, the stored receipt
    was returned again and the contract rejects an identical re-report;
  * receipts can be validated by the attesting domains (validate_receipt).
"""
import hashlib
import json
import time

from gateway.execution import get_execution_action
from gateway.hashing import commitment_bytes
from dic.config import CLOCK_SKEW_SECONDS
from dic.util import h

SUPPORTED = {
    "EDGE": {"QUARANTINE", "MONITOR"},
    "CLOUD": {"REVOKE", "BLOCK_TRAFFIC"},
    "OEM": {"PATCH"},
    "USER": {"MONITOR"},
}

DESCRIPTIONS = {
    ("EDGE", "QUARANTINE"): "Simulated resource quarantine",
    ("EDGE", "MONITOR"): "Simulated resource monitoring",
    ("CLOUD", "REVOKE"): "Simulated cloud token revocation",
    ("CLOUD", "BLOCK_TRAFFIC"): "Simulated traffic block at the cloud gateway",
    ("OEM", "PATCH"): "Simulated firmware patch preparation",
    ("USER", "MONITOR"): "Simulated notification to the system administrator",
}


def receipt_digest(receipt: dict) -> str:
    """sha256 over the receipt WITHOUT proof.sha256 (same procedure the receipt was created with)."""
    body = json.loads(json.dumps(receipt))
    body.get("proof", {}).pop("sha256", None)
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()


def receipt_commitment(receipt: dict) -> str:
    """The value that goes on-chain (identical to what gateway.execution.report_execution computes)."""
    return h(commitment_bytes(receipt))


class ActionExecutor:
    """Simulated executor. Subclass / replace to perform real actions or to inject faults in tests."""

    def __init__(self, domain):
        self.domain = domain.upper()

    def execute(self, action: dict, attempt: int) -> dict:
        key = (self.domain, action["action"])
        receipt = {
            "action_id": action["action_id"],
            "domain": self.domain,
            "resource_id": action["target_resource_hash"].lower(),
            "action": action["action"],
            "status": "EXECUTED",
            "execution_mode": "SIMULATED",
            "attempt": attempt,
            "timestamp": int(time.time()),
            "proof": {"description": DESCRIPTIONS[key]},
        }
        receipt["proof"]["sha256"] = receipt_digest(receipt)
        return receipt


def validate_receipt(receipt, action: dict, resolve_domain, now=None):
    """Checks a peer's receipt against the on-chain action. Returns (ok, reason)."""
    now = now or int(time.time())
    if not isinstance(receipt, dict):
        return False, "receipt is not an object"
    for key in ("action_id", "domain", "resource_id", "action", "status", "execution_mode", "timestamp", "proof"):
        if key not in receipt:
            return False, f"missing field {key}"
    if receipt["action_id"] != action["action_id"]:
        return False, "action_id mismatch"
    if str(receipt["action"]).upper() != action["action"]:
        return False, "action mismatch"
    try:
        if resolve_domain(receipt["domain"]).lower() != action["responsible_domain"].lower():
            return False, "receipt domain is not the responsible domain"
    except ValueError:
        return False, "receipt domain unknown"
    if str(receipt["resource_id"]).lower() != action["target_resource_hash"].lower():
        return False, "target resource mismatch"
    if receipt["status"] != "EXECUTED":
        return False, f"status is {receipt['status']}"
    if not isinstance(receipt["timestamp"], int) or receipt["timestamp"] <= 0 \
            or receipt["timestamp"] > now + CLOCK_SKEW_SECONDS:
        return False, "invalid timestamp"
    if not isinstance(receipt["proof"], dict) or receipt["proof"].get("sha256") != receipt_digest(receipt):
        return False, "proof digest does not match the receipt content"
    return True, "ok"


def execute_action(client, store, action_id, executor=None):
    """Run the local action for an on-chain assigned action and return the receipt (not yet reported)."""
    action = get_execution_action(client, action_id)

    if action["responsible_domain"].lower() != client.address.lower():
        raise ValueError("Current account is not the responsible domain")
    if action["status"] not in ("PENDING", "FAILED"):
        raise ValueError("Action is not awaiting execution")
    if action["action"] not in SUPPORTED.get(client.domain, set()):
        raise ValueError(f"Unsupported {client.domain} action: {action['action']}")

    record = store.get_execution_action_record(action_id)
    chain_failed = action["status"] == "FAILED"

    if record and record["status"] == "EXECUTED" and record["receipt"] and not chain_failed:
        return record["receipt"]                       # crashed between executing and reporting: same receipt

    attempt = (record["attempt"] + 1) if record else 1  # FAILED on chain -> a NEW receipt
    receipt = (executor or ActionExecutor(client.domain)).execute(action, attempt)

    store.save_execution_action(
        action_id=action_id, domain=client.domain, resource_id=action["target_resource_hash"],
        action=action["action"], status="EXECUTED", receipt=receipt,
        proposal_id=action["proposal_id"], attempt=attempt, receipt_hash=receipt_commitment(receipt))
    return receipt


# ---- backwards compatible entry points (old signature + optional client/store) ----------------------
def _legacy(domain, action_id, client=None, store=None):
    from gateway.client import BlockchainClient
    from dic.store import default_store
    return execute_action(client or BlockchainClient(domain), store or default_store(domain), action_id)


def execute_edge_action(action_id: int, client=None, store=None) -> dict:
    return _legacy("EDGE", action_id, client, store)


def execute_cloud_action(action_id: int, client=None, store=None) -> dict:
    return _legacy("CLOUD", action_id, client, store)


def execute_oem_action(action_id: int, client=None, store=None) -> dict:
    return _legacy("OEM", action_id, client, store)


def execute_user_action(action_id: int, client=None, store=None) -> dict:
    return _legacy("USER", action_id, client, store)
