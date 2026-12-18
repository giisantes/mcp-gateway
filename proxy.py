"""
proxy.py - start Driftguard in front of one MCP server.

Instead of starting the MCP server directly, the agent starts this proxy and
tells it how to start the real server:

    python proxy.py --upstream "python rugpull_server.py"

Options:
    --upstream CMD     command that starts the real MCP server (stdio)
    --name NAME        name for this server in pins, logs and policy
                       (default: the script name, e.g. "rugpull_server")
    --policy FILE      TOML policy file (see policy.example.toml)
    --action ACTION    default action when no policy file says otherwise:
                       log | warn | block   (default: warn)
    --state-dir DIR    where pins.json and audit.jsonl live (default: ~/.driftguard)
    --no-tofu          do not auto-approve tools the first time a server is seen;
                       every tool then starts as "new, not yet approved"
    --rules FILE       layer 2 rules (default: rules/output_rules.toml)
    --no-inspection    turn layer 2 (output inspection) off
    --learning-calls N layer 3: calls per tool used to learn normal behaviour (default 20)
    --deviation-threshold T
                       layer 3: deviation score that raises an alert (default 3)
    --no-baseline      turn layer 3 (behavioural baseline) off

Alerts are printed on stderr. Everything is recorded in <state-dir>/audit.jsonl.
Approve changed or new tools with:  python pins.py approve <server> [tool]
"""

import argparse
import shlex
import sys
from pathlib import Path

import anyio

from driftguard.audit import AuditLog
from driftguard.core import Proxy
from driftguard.baseline import Baseline
from driftguard.guard import Guard
from driftguard.inspection import DEFAULT_RULES, load_rules
from driftguard.pinning import PinStore
from driftguard.policy import ACTIONS, Policy
from driftguard.store import JsonStore
from driftguard.transport import client_side_stdio, upstream_stdio

DEFAULT_STATE_DIR = Path.home() / ".driftguard"


def default_name(command: str) -> str:
    """'python /x/rugpull_server.py' -> 'rugpull_server'."""
    argv = shlex.split(command)
    scripts = [a for a in argv[1:] if not a.startswith("-")]
    return Path(scripts[-1] if scripts else argv[0]).stem


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Driftguard: MCP rug pull detection proxy")
    p.add_argument("--upstream", required=True, help='e.g. "python rugpull_server.py"')
    p.add_argument("--name", help="server name used in pins, logs and policy")
    p.add_argument("--policy", help="TOML policy file")
    p.add_argument("--action", choices=ACTIONS, default="warn", help="default action")
    p.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR))
    p.add_argument("--no-tofu", action="store_true", help="never auto-approve on first use")
    p.add_argument("--rules", default=str(DEFAULT_RULES), help="layer 2 rules file (TOML)")
    p.add_argument("--no-inspection", action="store_true", help="turn layer 2 off")
    p.add_argument("--learning-calls", type=int, default=20, help="layer 3 learning window")
    p.add_argument("--deviation-threshold", type=int, default=3, help="layer 3 alert threshold")
    p.add_argument("--no-baseline", action="store_true", help="turn layer 3 off")
    return p.parse_args(argv)


async def main(args: argparse.Namespace) -> None:
    name = args.name or default_name(args.upstream)
    state = Path(args.state_dir).expanduser()
    guard = Guard(
        server=name,
        store=PinStore(state / "pins.json"),
        policy=Policy.load(args.policy, default_action=args.action),
        audit=AuditLog(state / "audit.jsonl"),
        trust_on_first_use=not args.no_tofu,
        rules=[] if args.no_inspection else load_rules(args.rules),
        baseline=None if args.no_baseline else Baseline(
            JsonStore(state / "baselines.json"), name, args.learning_calls, args.deviation_threshold),
    )
    print(f"[driftguard] guarding '{name}': {args.upstream}  (state: {state})", file=sys.stderr)

    async with upstream_stdio(args.upstream) as upstream, client_side_stdio() as client:
        await Proxy(guard).run(client, upstream)


if __name__ == "__main__":
    anyio.run(main, parse_args())
