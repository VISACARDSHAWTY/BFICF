"""python -m simulator [--port 8800] [--run-dir DIR] [--from-deployment]"""
import argparse
import os
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="BFICF Besu simulator (control room)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8800)
    parser.add_argument("--run-dir", help="where this run keeps ALL its local state (default data/sim/<timestamp>)")
    parser.add_argument("--from-deployment", action="store_true",
                        help="read chain history from the deployment block instead of only new events")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    run_dir = Path(args.run_dir) if args.run_dir else root / "data" / "sim" / time.strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    # every local database of this run (gateway + DICs) goes into ONE folder: must be set BEFORE importing gateway
    os.environ["GATEWAY_DATA_DIR"] = str(run_dir)
    os.environ["DIC_DATA_DIR"] = str(run_dir)

    import uvicorn
    from simulator.app import create_app
    from simulator.network import SimNetwork

    net = SimNetwork(run_dir, start_block="deployment" if args.from_deployment else "latest")
    net.start()
    print(f"\nBFICF simulator on http://{args.host}:{args.port}   (run folder: {run_dir})\n")
    try:
        uvicorn.run(create_app(net), host=args.host, port=args.port, log_level="warning")
    finally:
        net.stop()


if __name__ == "__main__":
    main()
