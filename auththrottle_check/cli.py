from __future__ import annotations
import argparse, json, sys
from typing import List, Optional
from . import __version__
from .checker import ScopeError, load_config, run

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auththrottle-check",
        description="Checks whether a login/password-reset endpoint enforces rate limiting "
                   "after repeated failed attempts. Uses ONLY your own test account's "
                   "credentials (a deliberately wrong password you choose) against a host "
                   "you explicitly allow. Use only on applications you own or are "
                   "authorised to test.")
    p.add_argument("--version", action="version", version=f"auththrottle-check {__version__}")
    p.add_argument("--config", required=True, help="JSON config (see samples/config.example.json)")
    p.add_argument("--i-have-authorization", action="store_true", required=True)
    p.add_argument("--delay", type=float, default=0.5, help="seconds between attempts (default 0.5)")
    p.add_argument("--format", choices=["console", "json"], default="console")
    p.add_argument("-o", "--output")
    p.add_argument("--fail-on-not-throttled", action="store_true",
                  help="exit 1 if the endpoint never pushed back (for CI on your own app)")
    return p

def _console(result) -> str:
    lines = [f"AuthThrottle-Check | {result['url']}",
            f"Attempts sent: {result['attempts_sent']}   Verdict: {result['verdict'].upper()}"]
    if result["throttled_at_attempt"]:
        lines.append(f"Server pushed back at attempt #{result['throttled_at_attempt']}")
    lines.append(f"Recommendation: {result['recommendation']}")
    lines.append("")
    for a in result["log"]:
        lines.append(f"  #{a['seq']}: status={a['status']} ({a['elapsed_ms']}ms)"
                     + (f" error={a['error']}" if a["error"] else ""))
    return "\n".join(lines)

def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ScopeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    result = run(cfg, delay_seconds=args.delay)
    report = json.dumps(result, indent=2) if args.format == "json" else _console(result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(report)
    if args.fail_on_not_throttled and result["verdict"] == "not_throttled":
        return 1
    return 0
