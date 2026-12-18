"""NODUS diagnostics and isolated terminal-agent launcher."""

from __future__ import annotations

import argparse
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def _run_agent(command: list[str]) -> int:
    if not command:
        raise SystemExit("nodus: missing agent command")

    from nodus.runner import NodusRuntime

    runtime = NodusRuntime(
        agent_id=Path(command[0]).name,
        live_workspace=Path.cwd(),
    )

    try:
        runtime.start()
        process = runtime.launch_agent(
            command,
            stdin=None,
            stdout=None,
            stderr=None,
        )
        return_code = process.wait()
    finally:
        runtime.stop_and_revert(reason="terminal_agent_exit")

    try:
        changes, digest = runtime.review_workspace()
        if not changes:
            print("\nNODUS: no project changes detected.")
            runtime.destroy_workspace()
            return return_code

        print("\\nNODUS change review:")
        for item in changes:
            print(f"  {item.status:8} {item.path}")
        print(f"\nChange-set approval digest: {digest}")

        answer = input(
            "Apply this exact change set to the original project? [y/N] "
        ).strip().lower()

        if answer == "y":
            result = runtime.apply_workspace_changes(digest)
            print(
                f"NODUS: synchronization {result['status']}; "
                f"{len(result['applied'])} paths applied."
            )
        else:
            print("NODUS: changes rejected; original project remains unchanged.")

        runtime.destroy_workspace()
    except Exception:
        print(
            "NODUS: review/synchronization failed. "
            "The isolated session was retained for recovery.",
            file=sys.stderr,
        )
        raise

    return return_code


def main(argv: list[str] | None = None) -> int:
    values = list(sys.argv[1:] if argv is None else argv)

    if values and values[0] == "--":
        return _run_agent(values[1:])

    if values and values[0] not in {"version", "preflight", "-h", "--help"}:
        return _run_agent(values)

    parser = argparse.ArgumentParser(
        prog="nodus",
        description="NODUS runtime security tools",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    preflight = commands.add_parser(
        "preflight",
        help="check Linux runtime prerequisites",
    )
    preflight.add_argument("--json", action="store_true")
    preflight.add_argument("--require-runtime", action="store_true")
    commands.add_parser("version", help="show installed NODUS package version")

    args = parser.parse_args(values)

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
