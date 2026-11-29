"""
Test harness: starts a local zero-fee chain (hardhat node), compiles + deploys the contracts into
contracts/deployments/gwtest.json (your besu.json is never touched), and gives each test real
BlockchainClient objects.

Requirements: Node.js, and `npm install` done once inside ./contracts.
Override the deploy step with  GATEWAY_TEST_DEPLOY_CMD="node scripts/deploy.cjs"  if yours differs.
"""
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CONTRACTS = Path(os.getenv("GATEWAY_TEST_CONTRACTS_DIR") or ROOT / "contracts")
PORT = int(os.getenv("GATEWAY_TEST_PORT", "8546"))
RPC = f"http://127.0.0.1:{PORT}"

# hardhat's well-known development accounts (NEVER use them on a real network)
DEV_KEYS = {
    "SECAUTH": "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "OEM": "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "CLOUD": "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "EDGE": "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "USER": "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "CORRELATOR": "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
    "RECOVERY_VERIFIER": "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
}

# --- environment must be set BEFORE gateway.config is imported ---------------
_TMP = Path(tempfile.mkdtemp(prefix="gateway-tests-"))
os.environ["CHAIN_ID"] = "31337"
os.environ["NETWORK"] = "gwtest"
os.environ["GAS_PRICE"] = "0"
os.environ["GATEWAY_DATA_DIR"] = str(_TMP / "data")
os.environ["DIC_DATA_DIR"] = str(_TMP / "dic")
os.environ["DIC_PROPOSAL_VOTING_SECONDS"] = "900"
os.environ["DIC_PLAN_GRACE_SECONDS"] = "20"
os.environ["DIC_PAYLOAD_RETRY_SECONDS"] = "5"
for _name, _key in DEV_KEYS.items():
    _file = _TMP / "keys" / _name.lower()
    _file.parent.mkdir(parents=True, exist_ok=True)
    _file.write_text(_key)
    os.environ[f"{_name}_KEY_FILE"] = str(_file)
    os.environ[f"{_name}_RPC"] = RPC


def _port_open():
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def _run(cmd, env=None, cwd=CONTRACTS):
    result = subprocess.run(cmd if os.name == "nt" else shlex.split(cmd), cwd=cwd,
                            env={**os.environ, **(env or {})}, capture_output=True,
                            text=True, shell=(os.name == "nt"))
    if result.returncode != 0:
        pytest.fail(f"Command failed: {cmd}\n{result.stdout}\n{result.stderr}", pytrace=False)
    return result.stdout


@pytest.fixture(scope="session")
def chain():
    if not shutil.which("node"):
        pytest.skip("Node.js is required to run the local chain")
    if not (CONTRACTS / "node_modules").exists():
        pytest.skip(f"Run `npm install` inside {CONTRACTS} first")
    if _port_open():
        pytest.fail(f"Port {PORT} is already in use; set GATEWAY_TEST_PORT")

    config = CONTRACTS / "hardhat.gateway-test.config.cjs"
    shutil.copy(Path(__file__).parent / "hardhat.gateway-test.config.cjs", config)

    hardhat = CONTRACTS / "node_modules" / ".bin" / ("hardhat.cmd" if os.name == "nt" else "hardhat")
    log = open(_TMP / "node.log", "w")
    node = subprocess.Popen(
        [str(hardhat), "--config", config.name, "node", "--network", "hardhat", "--port", str(PORT)],
        cwd=CONTRACTS,
        stdout=log,
        stderr=subprocess.STDOUT,
        shell=(os.name == "nt")
    )
    try:
        for _ in range(60):
            if _port_open():
                break
            time.sleep(0.5)
        else:
            pytest.fail(f"Local chain did not start; see {_TMP / 'node.log'}", pytrace=False)

        deploy_env = {
            "NETWORK": "gwtest",
            "RPC_URL": RPC,
            "GAS_PRICE": "0",
            "COMMIT_WINDOW": "60",
            "REVEAL_WINDOW": "60",
            "SECAUTH_KEY": DEV_KEYS["SECAUTH"],
            "OEM_KEY": DEV_KEYS["OEM"],
            "CLOUD_KEY": DEV_KEYS["CLOUD"],
            "EDGE_KEY": DEV_KEYS["EDGE"],
            "USER_KEY": DEV_KEYS["USER"],
            "CORRELATOR_KEY": DEV_KEYS["CORRELATOR"],
            "RECOVERY_VERIFIER_KEY": DEV_KEYS["RECOVERY_VERIFIER"],
        }
        _run("node scripts/compile.cjs")
        _run(os.getenv("GATEWAY_TEST_DEPLOY_CMD", "node scripts/deploy.cjs"), env=deploy_env)
        yield {"rpc": RPC}
    finally:
        node.terminate()
        try:
            node.wait(timeout=10)
        except subprocess.TimeoutExpired:
            node.kill()
        log.close()
        config.unlink(missing_ok=True)
        (CONTRACTS / "deployments" / "gwtest.json").unlink(missing_ok=True)


@pytest.fixture(scope="session")
def clients(chain):
    from gateway.client import BlockchainClient
    return {name: BlockchainClient(name) for name in DEV_KEYS}


@pytest.fixture(scope="session")
def advance(clients):
    w3 = clients["OEM"].w3

    def _advance(seconds):
        w3.provider.make_request("evm_increaseTime", [seconds])
        w3.provider.make_request("evm_mine", [])
    return _advance


@pytest.fixture
def uid():
    """Unique suffix so tests never collide on incident / device names (shared chain)."""
    return f"{int(time.time() * 1000)}"


# ---- plain helpers (test scaffolding, not DIC logic) -------------------------

def to_correlated(clients, uid, tag):
    from gateway import incidents, evidence, correlations
    iid = f"INC-{tag}-{uid}"
    edge = clients["EDGE"]
    incidents.register_incident(edge, iid, {"tag": tag, "uid": uid}, "CYBER", 7, edge.chain_time())
    evidence.commit_evidence(edge, iid, {"pcap": "abc", "tag": tag, "uid": uid})
    sub = correlations.submit_correlation(clients["CORRELATOR"], iid, {"cluster": [1, 2], "tag": tag, "uid": uid},
                                          "HIGH", ["EDGE", "CLOUD", "USER"], "algo-v1")
    correlations.attest_correlation(clients["EDGE"], iid, sub["result_hash"])
    correlations.attest_correlation(clients["CLOUD"], iid, sub["result_hash"])
    return iid


def vote_and_finalize(clients, advance, pid, votes, finalize=True):
    from gateway import voting
    voters = [clients["EDGE"], clients["CLOUD"], clients["USER"]]
    voting.start_voting(clients["EDGE"], pid)
    for c, choice in zip(voters, votes):
        if choice:
            voting.commit_vote(c, pid, choice)
    advance(61)
    for c, choice in zip(voters, votes):
        if choice:
            voting.reveal_vote(c, pid)
    advance(61)
    if finalize:
        return voting.finalize_voting(clients["OEM"], pid)


def to_approved(clients, advance, uid, tag, votes=("QUARANTINE", "QUARANTINE", "QUARANTINE"),
                device=None, actions=("QUARANTINE", "BLOCK_TRAFFIC")):
    from gateway import response_proposals as rp
    iid = to_correlated(clients, uid, tag)
    device = device or f"device-{tag}-{uid}"
    proposal = rp.create_response_proposal(clients["EDGE"], iid, "EDGE", device, list(actions),
                                           {"why": tag, "uid": uid}, 600)
    vote_and_finalize(clients, advance, proposal["proposal_id"], votes)
    return iid, proposal["proposal_id"], device

DIC_IDENTITIES = ["OEM", "CLOUD", "EDGE", "USER", "SECAUTH", "CORRELATOR", "RECOVERY_VERIFIER"]


class Federation:
    """Runs the DICs deterministically: tick everybody; when nothing is left to do, jump chain time to the
    next scheduled task (voting windows, deadlines ...). `offline` DICs are simply not ticked."""

    def __init__(self, controllers, bus, advance, tmp, factory):
        self.c, self.bus, self.advance, self.tmp, self.factory = controllers, bus, advance, tmp, factory
        self.offline = set()

    def tick_all(self):
        work = 0
        for name, ctrl in self.c.items():
            if name not in self.offline:
                result = ctrl.tick()
                work += result["events"] + result["tasks"]
        return work

    def pump(self, until, max_steps=400):
        for _ in range(max_steps):
            work = self.tick_all()
            if until():
                return True
            if work == 0:
                times = [c.store.next_task_time() for n, c in self.c.items() if n not in self.offline]
                times = [t for t in times if t is not None]
                if not times:
                    return until()
                self.advance(max(1, min(times) - self.c["OEM"].client.chain_time()))
        return until()

    def take_offline(self, *names):
        for n in names:
            self.offline.add(n)
            self.bus.offline.add(n)

    def restart_all(self):
        """Simulate a crash/restart of every DIC: new objects, same databases."""
        for name in list(self.c):
            self.c[name] = self.factory(name)
            self.bus.register(self.c[name])


@pytest.fixture
def fed(chain, advance, tmp_path):
    from dic.controller import DomainController
    from dic.store import Store
    from dic.transport import InProcessTransport

    bus = InProcessTransport()
    start = {}

    def factory(name, **kwargs):
        start.setdefault(name, "latest")
        return DomainController(name, store=Store(tmp_path / f"dic_{name}.sqlite3"), transport=bus,
                                start_block=start[name], listener_db=tmp_path / f"ev_{name}.sqlite3", **kwargs)

    controllers = {}
    for name in DIC_IDENTITIES:
        controllers[name] = factory(name)
        bus.register(controllers[name])
    for name in DIC_IDENTITIES:
        start[name] = controllers[name].listener.start_block      # a restarted DIC resumes from the same block
    return Federation(controllers, bus, advance, tmp_path, factory)