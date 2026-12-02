"""
Is this Besu network ready for BFICF?   python -m simulator.preflight

Checks (each prints OK / WARN / FAIL with a remedy):
  config        .env, deployment record, ABIs
  rpc           every identity's RPC endpoint answers and has the expected chain id
  blocks        blocks keep coming while nothing is sent (the DIC scheduler runs on block timestamps)
  clock         block timestamps are close to wall-clock time
  free gas      every identity can send a transaction with gasPrice 0 (permissioning / min-gas-price)
  contracts     code exists at every deployed address
  roles         domains registered+active, SECAUTH, CORRELATOR role, DeviceRecovery.verifier
  revert reason a failing call returns its Solidity reason (the gateway/DIC depend on it)
  logs          eth_getLogs over the whole history works for all contracts
  qbft          validators / peers (informational)
"""
import sys
import time
from dataclasses import dataclass

OK, WARN, FAIL = "ok", "warn", "fail"


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""
    hint: str = ""


def _safe(name, fn):
    try:
        return fn()
    except Exception as exc:                          # noqa: BLE001 - a failing check must not stop the others
        return Check(name, FAIL, f"{type(exc).__name__}: {exc}"[:300], "see the message above")


def run_all(quick=False, idle_wait=25):
    from dic import config as dic_config
    from gateway import config as gw_config

    results = []
    names = list(dic_config.DOMAINS)

    def config_check():
        problems = []
        if not gw_config.DEPLOYMENT_FILE.is_file():
            problems.append(f"missing {gw_config.DEPLOYMENT_FILE}")
        if not gw_config.ABI_DIR.is_dir():
            problems.append(f"missing {gw_config.ABI_DIR}")
        for n in names:
            if not gw_config.DOMAINS[n]["rpc"]:
                problems.append(f"{n}_RPC not set")
            if not gw_config.DOMAINS[n]["key"].is_file():
                problems.append(f"missing key file {gw_config.DOMAINS[n]['key']}")
        if problems:
            return Check("config", FAIL, "; ".join(problems), "fix .env / key files / deploy the contracts (NETWORK=besu)")
        return Check("config", OK, f"chain {gw_config.CHAIN_ID}, network '{gw_config.NETWORK}', {len(names)} identities")

    results.append(_safe("config", config_check))
    if results[-1].status == FAIL:
        return results

    from gateway.client import BlockchainClient
    clients = {}

    def rpc_check():
        failed = []
        for n in names:
            try:
                clients[n] = BlockchainClient(n)
            except Exception as exc:                  # noqa: BLE001
                failed.append(f"{n}: {type(exc).__name__}: {str(exc)[:90]}")
        if failed:
            return Check("rpc", FAIL, " | ".join(failed), "start the node / fix the RPC url, CHAIN_ID, host allowlist (--host-allowlist) or the deployment record")
        urls = sorted({gw_config.DOMAINS[n]["rpc"] for n in names})
        return Check("rpc", OK, f"{len(urls)} distinct endpoint(s) answer, chain id matches")

    results.append(_safe("rpc", rpc_check))
    if results[-1].status == FAIL:
        return results
    c = clients["SECAUTH"]

    def blocks_check():
        start = c.w3.eth.get_block("latest")
        t0 = time.time()
        while time.time() - t0 < idle_wait:
            if c.w3.eth.block_number > start["number"]:
                spent = time.time() - t0
                span = c.w3.eth.get_block("latest")["timestamp"] - start["timestamp"]
                return Check("blocks", OK if spent < 20 else WARN, f"a new block appeared after {spent:.1f}s with no transactions pending",
                             "" if spent < 20 else "slow idle blocks delay voting windows and deadlines")
            time.sleep(0.5)
        return Check("blocks", FAIL, f"no new block in {idle_wait}s while idle",
                     "the DICs schedule on block timestamps: set QBFT blockperiodseconds (and emptyblockperiodseconds, if you set it) to a few seconds")

    results.append(_safe("blocks", blocks_check))

    def clock_check():
        drift = c.chain_time() - int(time.time())
        status = OK if abs(drift) < 60 else WARN
        return Check("clock", status, f"latest block timestamp - wall clock = {drift}s",
                     "" if status == OK else "node and this machine disagree on the time; check NTP")

    results.append(_safe("clock", clock_check))

    def contracts_check():
        missing = [n for n, a in c.contract_addresses.items() if len(c.w3.eth.get_code(a)) == 0]
        return Check("contracts", FAIL if missing else OK, f"no code at: {missing}" if missing else f"{len(c.contract_addresses)} contracts have code",
                     "redeploy (scripts/deploy.cjs) - the chain may have been reset" if missing else "")

    results.append(_safe("contracts", contracts_check))

    def roles_check():
        reg = c.get_contract("DomainRegistry").functions
        problems = []
        for n in ("OEM", "CLOUD", "EDGE", "USER"):
            if not reg.isActiveDomain(clients[n].address).call():
                problems.append(f"{n} is not an active domain")
        if not reg.isSecurityAuthority(clients["SECAUTH"].address).call():
            problems.append("SECAUTH key is not the Security Authority")
        if not reg.isCorrelator(clients["CORRELATOR"].address).call():
            problems.append("CORRELATOR key has no CORRELATOR_ROLE (DomainRegistry.setCorrelator)")
        verifier = c.get_contract("DeviceRecovery").functions.verifier().call()
        if verifier.lower() != clients["RECOVERY_VERIFIER"].address.lower():
            problems.append(f"DeviceRecovery.verifier is {verifier}, not the RECOVERY_VERIFIER key")
        return Check("roles", FAIL if problems else OK, "; ".join(problems) or "domains active, SECAUTH, CORRELATOR role and recovery verifier all match the key files",
                     "make the key files match the deployment (chain/nodes/<name>/key) or redeploy" if problems else "")

    results.append(_safe("roles", roles_check))

    def revert_check():
        from gateway import incidents
        from gateway.errors import GatewayRevert
        try:
            incidents.close_incident(clients["EDGE"], "INC-PREFLIGHT-DOES-NOT-EXIST", {"x": 1})
        except GatewayRevert as exc:
            ok = "not found" in exc.reason.lower()
            return Check("revert reason", OK if ok else WARN, f"reason read from the node: '{exc.reason}'",
                         "" if ok else "the node returns no Solidity reason; start Besu with --revert-reason-enabled=true")
        return Check("revert reason", FAIL, "the call did not revert", "unexpected: contracts differ from the patched ones?")

    results.append(_safe("revert reason", revert_check))

    def logs_check():
        from gateway.utils import get_event_logs
        t = time.time()
        logs = get_event_logs(c, "IncidentRegistry", "IncidentStateUpdated")
        head = c.w3.eth.block_number
        return Check("logs", OK, f"eth_getLogs over blocks {c.deployment_block}..{head} returned {len(logs)} events in {time.time() - t:.2f}s",
                     "")

    results.append(_safe("logs", logs_check))

    def qbft_check():
        info = []
        try:
            v = c.w3.provider.make_request("qbft_getValidatorsByBlockNumber", ["latest"]).get("result")
            info.append(f"{len(v)} validator(s)" if v else "validators n/a")
        except Exception:                              # noqa: BLE001
            info.append("QBFT API not enabled (add QBFT to --rpc-http-api to see validators)")
        try:
            info.append(f"{int(c.w3.provider.make_request('net_peerCount', [])['result'], 16)} peer(s)")
        except Exception:                              # noqa: BLE001
            pass
        return Check("qbft", OK, ", ".join(info))

    results.append(_safe("qbft", qbft_check))

    if not quick:
        def gas_check():
            from eth_account import Account
            failed, pending = [], {}
            for n in names:
                cl = clients[n]
                acct = Account.from_key(gw_config.DOMAINS[n]["key"].read_text().strip())
                try:
                    tx = {"to": acct.address, "value": 0, "gas": 21000, "gasPrice": gw_config.GAS_PRICE,
                          "nonce": cl.w3.eth.get_transaction_count(acct.address, "pending"), "chainId": gw_config.CHAIN_ID}
                    pending[n] = (cl, cl.w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction))
                except Exception as exc:               # noqa: BLE001
                    failed.append(f"{n}: {str(exc)[:100]}")
            for n, (cl, tx_hash) in pending.items():
                try:
                    receipt = cl.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=45)
                    if receipt.status != 1:
                        failed.append(f"{n}: tx reverted")
                except Exception as exc:               # noqa: BLE001
                    failed.append(f"{n}: not mined ({str(exc)[:60]})")
            return Check("free gas", FAIL if failed else OK, "; ".join(failed) or f"all {len(names)} identities mined a gasPrice={gw_config.GAS_PRICE} transaction",
                         "start Besu with --min-gas-price=0 and (if permissioning is on) allow these accounts" if failed else "")

        results.append(_safe("free gas", gas_check))
    return results


def report(results):
    icon = {OK: "OK  ", WARN: "WARN", FAIL: "FAIL"}
    lines = []
    for r in results:
        lines.append(f"[{icon[r.status]}] {r.name:<14} {r.detail}")
        if r.hint:
            lines.append(f"       -> {r.hint}")
    return "\n".join(lines)


def main():
    results = run_all()
    print(report(results))
    failed = [r for r in results if r.status == FAIL]
    print("\nBesu is ready for BFICF." if not failed else f"\n{len(failed)} check(s) FAILED.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
