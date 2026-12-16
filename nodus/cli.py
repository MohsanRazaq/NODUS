"""Small administrative CLI for NODUS installation diagnostics."""

from __future__ import annotations

import argparse
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nodus", description="NODUS runtime security tools")
    commands = parser.add_subparsers(dest="command", required=True)

    preflight = commands.add_parser("preflight", help="check Linux runtime prerequisites")
    preflight.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    preflight.add_argument(
        "--require-runtime",
        action="store_true",
        help="return a failure status when a required runtime capability is missing",
    )
    commands.add_parser("version", help="show installed NODUS package version")

    args = parser.parse_args(argv)
    if args.command == "version":
        try:
            installed_version = version("nodus-runtime-security")
        except PackageNotFoundError:
            installed_version = "unknown (package metadata unavailable)"
        print(f"NODUS {installed_version}")
        return 0

    command = [sys.executable, "-m", "nodus.platform.compat"]
    if args.json:
        command.append("--json")
    if args.require_runtime:
        command.append("--require-runtime")
    return subprocess.run(command, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
