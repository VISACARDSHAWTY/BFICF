"""DIC settings. One DIC process serves ONE identity (ACTIVE_DOMAIN)."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Ports from the build guide: DIC 8001-8005. The two service identities get 8006/8007.
DOMAINS = {
    "OEM": {"port": 8001},
    "CLOUD": {"port": 8002},
    "EDGE": {"port": 8003},
    "USER": {"port": 8004},
    "SECAUTH": {"port": 8005},
    "CORRELATOR": {"port": 8006},          # holds CORRELATOR_ROLE (submits correlation results)
    "RECOVERY_VERIFIER": {"port": 8007},   # DeviceRecovery.verifier (final recovery assessment)
}

# Domains that vote / execute / validate. SECAUTH and the service identities never vote.
FEDERATION_DOMAINS = ["OEM", "CLOUD", "EDGE", "USER"]


def get_domain_config(domain: str) -> dict:
    domain = domain.upper()
    if domain not in DOMAINS:
        raise ValueError(f"Unknown domain: {domain}")
    return DOMAINS[domain]


def _int(name, default):
    return int(os.getenv(name, default))


ACTIVE_DOMAIN = os.getenv("ACTIVE_DOMAIN", "OEM").upper()

DIC_DATA_DIR = Path(os.getenv("DIC_DATA_DIR") or ROOT / "data")
API_KEY = os.getenv("DIC_API_KEY")                       # unset = API open (health reports it)
PEER_HOST = os.getenv("DIC_PEER_HOST", "127.0.0.1")      # where peer DICs listen (DIC-to-DIC blob fetch)
TICK_INTERVAL = float(os.getenv("DIC_TICK_INTERVAL", "2"))

# --- timing / behaviour (all in seconds of CHAIN time unless noted) -------------------------
PROPOSAL_VOTING_SECONDS = _int("DIC_PROPOSAL_VOTING_SECONDS", 3600)
PLAN_GRACE_SECONDS = _int("DIC_PLAN_GRACE_SECONDS", 20)       # proposer creates the plan first, others after n*grace
PAYLOAD_RETRY_SECONDS = _int("DIC_PAYLOAD_RETRY_SECONDS", 5)  # waiting for a peer's receipt / evidence blob
TASK_MAX_ATTEMPTS = _int("DIC_TASK_MAX_ATTEMPTS", 6)
CLOCK_SKEW_SECONDS = _int("DIC_CLOCK_SKEW_SECONDS", 300)      # matches IncidentRegistry.MAX_CLOCK_SKEW
MAX_VECTOR_BYTES = _int("DIC_MAX_VECTOR_BYTES", 262144)
RECOVERY_MIN_SCORE = float(os.getenv("DIC_RECOVERY_MIN_SCORE", "0.8"))

# Which keys of an incident vector name the affected device / resource (first match wins).
VECTOR_RESOURCE_KEYS = ("device_id", "device", "resource_id", "resource")

# Who performs which action (build guide: Edge isolates, Cloud revokes/blocks, OEM patches, User notifies).
ACTION_OWNERS = {
    "QUARANTINE": "EDGE",
    "BLOCK_TRAFFIC": "CLOUD",
    "REVOKE": "CLOUD",
    "PATCH": "OEM",
    "MONITOR": "USER",
}

# Automation switches. Setting DIC_AUTO=false leaves only the manual REST endpoints.
AUTO = os.getenv("DIC_AUTO", "true").lower() != "false"
