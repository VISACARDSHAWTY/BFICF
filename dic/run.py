import argparse
import os


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", required=True, help="OEM | CLOUD | EDGE | USER | SECAUTH | CORRELATOR | RECOVERY_VERIFIER")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    args = parser.parse_args()

    os.environ["ACTIVE_DOMAIN"] = args.domain.upper()          
    from dic.config import get_domain_config
    import uvicorn

    uvicorn.run("dic.api:app", host=args.host, port=args.port or get_domain_config(args.domain)["port"])


if __name__ == "__main__":
    main()
