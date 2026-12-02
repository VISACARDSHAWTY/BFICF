"""
Tests against YOUR running Besu network. No local chain, no time travel, real QBFT blocks, real time.

Prerequisites: Besu running, contracts deployed (contracts/deployments/<NETWORK>.json), .env + key files in place.
    pytest besu_tests                      # everything except the slow tests
    pytest besu_tests --besu-slow          # + the 5-minute proposal-expiry test
    pytest besu_tests -k happy -s          # one test, with output

The suite SHORTENS the governance windows (commit/reveal 8 s, execution 45 s, recovery 45 s) with SECAUTH
transactions so the scenarios finish in minutes, and RESTORES the original values at the end.
Override with BESU_TEST_COMMIT / BESU_TEST_REVEAL / BESU_TEST_EXEC / BESU_TEST_RECOVERY.
"""
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

# every local database of the test session in one temp folder - BEFORE gateway is imported
_TMP = Path(tempfile.mkdtemp(prefix="besu-tests-"))
os.environ["GATEWAY_DATA_DIR"] = str(_TMP / "gateway")
os.environ["DIC_DATA_DIR"] = str(_TMP / "dic")
os.environ.setdefault("DIC_PLAN_GRACE_SECONDS", "15")
os.environ.setdefault("DIC_PROPOSAL_VOTING_SECONDS", "300")      # the contract minimum


def pytest_addoption(parser):
    parser.addoption("--besu-slow", action="store_true", help="also run tests that wait several minutes")


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: waits several minutes (needs --besu-slow)")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--besu-slow"):
        return
    skip = pytest.mark.skip(reason="slow; run with --besu-slow")
    for item in items:
        if "slow" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def besu_ready():
    from simulator import preflight
    results = preflight.run_all(quick=True)
    failed = [r for r in results if r.status == preflight.FAIL]
    if failed:
        pytest.exit("Besu is not ready for BFICF:\n" + preflight.report(results) +
                    "\n\nRun `python -m simulator.preflight` for the full report.", returncode=2)
    return results


@pytest.fixture(scope="session")
def timing(besu_ready):
    """Shorten the windows for the tests, restore them afterwards (SECAUTH transactions)."""
    from simulator.network import SimNetwork
    admin = SimNetwork(_TMP / "admin", start_block="latest")
    original = admin.governance()
    wanted = dict(commit=int(os.getenv("BESU_TEST_COMMIT", 8)), reveal=int(os.getenv("BESU_TEST_REVEAL", 8)),
                  execution_window=int(os.getenv("BESU_TEST_EXEC", 45)), recovery_window=int(os.getenv("BESU_TEST_RECOVERY", 45)))
    applied = admin.set_governance(**wanted)
    print(f"\n[besu tests] windows: commit {applied['commit_window_seconds']}s, reveal {applied['reveal_window_seconds']}s, "
          f"execution {applied['execution_window_seconds']}s, recovery {applied['recovery_validation_window_seconds']}s "
          f"(original: {original['commit_window_seconds']}/{original['reveal_window_seconds']}/"
          f"{original['execution_window_seconds']}/{original['recovery_validation_window_seconds']})")
    yield applied
    admin.set_governance(commit=original["commit_window_seconds"], reveal=original["reveal_window_seconds"],
                         execution_window=original["execution_window_seconds"],
                         recovery_window=original["recovery_validation_window_seconds"])
    print("\n[besu tests] governance windows restored")


@pytest.fixture
def net(timing, tmp_path):
    """The whole simulated federation (7 DICs) on your Besu, with its own databases for this test."""
    from simulator.network import SimNetwork
    network = SimNetwork(tmp_path / "run", start_block="latest")
    network.start()
    network.reset_faults()
    yield network
    network.reset_faults()
    network.stop()
