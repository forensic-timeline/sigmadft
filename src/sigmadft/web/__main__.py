# src/sigmadft/web/__main__.py

"""Run the web app: python -m sigmadft.web [--host 127.0.0.1] [--port 8766]"""

import argparse

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m sigmadft.web")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: local only)")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()
    print(f"SigmaDFT (web) on http://{args.host}:{args.port}")
    uvicorn.run("sigmadft.web.app:app", host=args.host, port=args.port, log_level="warning")


main()
