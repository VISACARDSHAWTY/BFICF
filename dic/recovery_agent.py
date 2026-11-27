
import time

from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

from gateway.hashing import commitment_bytes
from dic.config import RECOVERY_MIN_SCORE
from dic.util import h


def _commit(payload):
    return h(commitment_bytes(payload))


class SimulatedRecoveryEvaluator:
    def __init__(self, store, min_score=RECOVERY_MIN_SCORE, score=0.97, verdict="CLEAN"):
        self.store = store
        self.min_score = min_score
        self.score = score
        self.verdict = verdict

    def device_account(self, device_hash):
        row = self.store.get_device_key(device_hash)
        if row:
            return Account.from_key(row["private_key"])
        account = Account.create()
        self.store.save_device_key(device_hash, account.address, account.key.hex())
        return account

    def attestation_address(self, device_hash):
        return self.device_account(device_hash).address

    def produce(self, device, device_hash, context):
        account = self.device_account(device_hash)
        now = int(time.time())

        remediation = {"device": device, "device_hash": device_hash, "completed_at": now,
                       "steps": ["firmware re-flash", "credential rotation", "network policy reset"]}
        ai_evaluation = {"device_hash": device_hash, "model": "simulated-reeval-v1",
                         "score": self.score, "verdict": self.verdict, "evaluated_at": now}
        report = {"device_hash": device_hash, "firmware": "verified",
                  "measurement": h(Web3.keccak(text=f"{device_hash}:firmware")), "issued_at": now}
        signature = account.sign_message(encode_defunct(hexstr=_commit(report))).signature.hex()
        attestation = {"device_hash": device_hash, "address": account.address, "report": report,
                       "signature": signature if signature.startswith("0x") else "0x" + signature}
        evidence = {"device_hash": device_hash, "remediation_hash": _commit(remediation),
                    "ai_evaluation_hash": _commit(ai_evaluation), "attestation_hash": _commit(attestation)}

        return {"remediation": remediation, "ai_evaluation": ai_evaluation,
                "attestation": attestation, "evidence": evidence}

    def _checks(self, artifacts, metadata, context):
        device_hash = context["device_hash"].lower()
        problems = []
        for name in ("remediation", "ai_evaluation", "attestation", "evidence"):
            if name not in artifacts:
                return [f"artifact {name} missing"]
            if str(artifacts[name].get("device_hash", "")).lower() != device_hash:
                problems.append(f"{name} refers to another device")

        ev = artifacts["evidence"]
        for key, name in (("remediation_hash", "remediation"), ("ai_evaluation_hash", "ai_evaluation"),
                          ("attestation_hash", "attestation")):
            if ev.get(key) != _commit(artifacts[name]):
                problems.append(f"evidence.{key} does not match the {name} artifact")

        ai = artifacts["ai_evaluation"]
        if ai.get("verdict") != "CLEAN" or float(ai.get("score", 0)) < self.min_score:
            problems.append(f"re-evaluation not clean (verdict {ai.get('verdict')}, score {ai.get('score')})")

        att = artifacts["attestation"]
        try:
            recovered = Account.recover_message(encode_defunct(hexstr=_commit(att["report"])),
                                                signature=att["signature"])
        except Exception:
            recovered = None
        if recovered is None or recovered.lower() != str(att.get("address", "")).lower():
            problems.append("attestation signature is invalid")
        if not metadata or str(metadata.get("attestation_address", "")).lower() != str(att.get("address", "")).lower():
            problems.append("attestation key does not match the device's registered attestation address")
        return problems

    def validate(self, artifacts, metadata, context):
        problems = self._checks(artifacts, metadata, context)
        return (not problems, "ok" if not problems else "; ".join(problems))

    def final_assessment(self, artifacts, metadata, context):
        problems = self._checks(artifacts, metadata, context)
        document = {"device_hash": context["device_hash"], "assessed_at": int(time.time()),
                    "result": "RECOVERED" if not problems else "NOT_RECOVERED", "problems": problems,
                    "evidence_hash": _commit(artifacts["evidence"]) if "evidence" in artifacts else None}
        return (not problems, document)
