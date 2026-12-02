"""Your Besu network, checked the way BFICF needs it (each check is its own test)."""
import pytest

from simulator import preflight

CHECKS = None


@pytest.fixture(scope="module")
def results(besu_ready):
    global CHECKS
    CHECKS = {r.name: r for r in preflight.run_all(quick=False)}
    print("\n" + preflight.report(list(CHECKS.values())))
    return CHECKS


@pytest.mark.parametrize("name", ["config", "rpc", "blocks", "clock", "contracts", "roles", "revert reason",
                                  "logs", "free gas"])
def test_preflight_check(results, name):
    r = results[name]
    assert r.status != preflight.FAIL, f"{r.detail}  ->  {r.hint}"
