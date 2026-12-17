"""Entrypoint to launch the Sentinel Leak Investigator web platform."""

import argparse
from app.server import run_server


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel Leak Investigator Web Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
