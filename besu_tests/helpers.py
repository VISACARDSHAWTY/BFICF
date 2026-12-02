import time

from gateway import incidents
from dic.util import h
from gateway.utils import incident_id_hash


def state(net, iid):
    return incidents.get_incident_state(net.c("SECAUTH").client, iid)


def wait_state(net, iid, target, timeout=300, label=None):
    """Wait for an incident state and diagnose all DICs on timeout."""
    start = time.time()
    seen = []
    last_report = start
    last_change = start
    name = label or iid

    def check():
        nonlocal last_report, last_change

        now = time.time()
        s = state(net, iid)

        if not seen or seen[-1] != s:
            seen.append(s)
            last_change = now
            print(f"   [{now-start:6.1f}s] {name}: STATE -> {s}", flush=True)
            last_report = now

        elif now - last_report >= 10:
            print(
                f"   [{now-start:6.1f}s] {name}: STILL {s}, "
                f"waiting for {target}",
                flush=True,
            )
            last_report = now

        return s == target

    ok = net.wait_until(check, timeout, every=1.5)
    elapsed = time.time() - start

    if not ok:
        print(f"\n[DIAGNOSTICS] {name}: state={state(net, iid)}", flush=True)

        for domain, node in net.nodes.items():
            c = node.controller
            print(
                f"\n[{domain}] online={node.online} "
                f"thread_alive={bool(c._thread and c._thread.is_alive())} "
                f"auto={c.auto} federation={c.is_federation}",
                flush=True,
            )
            print(f"last_error={c.last_error}", flush=True)

            tasks = c.store.list_tasks(limit=200)
            relevant = [
                t for t in tasks
                if iid in str(t.get("payload", {}))
                or iid in str(t.get("task_key", ""))
            ]
            print(f"incident_tasks={relevant}", flush=True)

            logs = c.store.get_log(limit=30)
            for entry in logs:
                print(f"  LOG: {entry}", flush=True)

        print(
            f"\n[TIMEOUT] {name}: target={target}, "
            f"elapsed={elapsed:.1f}s, states_seen={seen}",
            flush=True,
        )
    else:
        print(
            f"[SUCCESS] {name}: elapsed={elapsed:.1f}s, states={seen}",
            flush=True,
        )

    return ok, seen


def proposal_ids(net, iid):
    ih = h(incident_id_hash(iid))
    for name in ("EDGE", "OEM", "CLOUD", "USER"):
        rows = net.c(name).store.list_proposals_for_incident(ih)
        if rows:
            return [r["proposal_id"] for r in rows]
    return []


def decision(net, iid):
    from gateway import decisions
    pids = proposal_ids(net, iid)
    return decisions.get_decision(net.c("SECAUTH").client, pids[-1]) if pids else None


def holders(net, hash_hex):
    return sorted(n for n in net.nodes if net.c(n).store.get_blob(hash_hex))
