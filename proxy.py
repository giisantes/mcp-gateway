"""
proxy.py - start the gateway in front of one or more MCP servers.

Instead of starting the MCP servers directly, the agent starts this gateway and
tells it how to start the real servers. One server (tool names unchanged):

    python proxy.py --upstream "python rugpull_server.py"

Several servers in one gateway process (tools shown as notes__read_note etc.):

    python proxy.py --upstream notes="python exfil_demo/notes_server.py" \
                    --upstream metrics="python exfil_demo/metrics_server.py"

Options:
    --upstream CMD     command that starts the real MCP server (stdio), or
    --upstream NAME=CMD  the same with a name; repeat for several servers.
                       Names use a-z, 0-9, _ and -, must not contain "__" and
                       must not end in "_" (the agent sees NAME__tool).
    --name NAME        name for a single unnamed upstream in pins, logs and policy
                       (default: the script name, e.g. "rugpull_server")
    --policy FILE      TOML policy file (see policy.example.toml)
    --action ACTION    default action: log | warn | block. Beats the policy
                       file's default_action; [tools] rules still apply.
                       (default: the policy file's, else block)
    --state-dir DIR    where pins.json and audit.jsonl live (default: ~/.mcp-gateway)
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
Allow ONE call to a sensitive tool:  python pins.py allow <server>/<tool>
"""

import argparse
import os
import re
import shlex
import sys
from contextlib import AsyncExitStack
from pathlib import Path

import anyio

from gateway.audit import AuditLog
from gateway.core import SEP, Proxy, Upstream
from gateway.baseline import Baseline
from gateway.guard import Guard
from gateway.inspection import DEFAULT_RULES, load_rules
from gateway.outbound import Outbound
from gateway.pinning import PinStore
from gateway.policy import ACTIONS, Policy
from gateway.store import JsonStore
from gateway.transport import client_side_stdio, upstream_stdio

DEFAULT_STATE_DIR = Path.home() / ".mcp-gateway"


NAMED = re.compile(r"([a-z0-9_-]+)=(.+)")  # notes="python notes_server.py"


def parse_upstreams(p: argparse.ArgumentParser, args: argparse.Namespace) -> tuple[list[tuple[str, str]], bool]:
    """--upstream values -> ([(name, command), ...], prefixed?). Exits with a message on bad input."""
    matches = [NAMED.fullmatch(v) for v in args.upstream]
    if len(matches) == 1 and matches[0] is None:  # the original single, unnamed form
        command = args.upstream[0]
        return [(args.name or default_name(command), command)], False
    if not all(matches):
        p.error('with several upstreams, name each one: --upstream notes="python notes_server.py"')
    if args.name:
        p.error("--name only applies to a single unnamed --upstream")
    pairs = [(m[1], m[2]) for m in matches]
    for name, _ in pairs:
        if SEP in name or name.endswith("_"):
            p.error(f"upstream name {name!r} must not contain {SEP!r} or end in '_'")
    if len({name for name, _ in pairs}) != len(pairs):
        p.error("each upstream needs a different name")
    return pairs, True


def default_name(command: str) -> str:
    """'python /x/rugpull_server.py' -> 'rugpull_server'."""
    argv = shlex.split(command)
    scripts = [a for a in argv[1:] if not a.startswith("-")]
    return Path(scripts[-1] if scripts else argv[0]).stem


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="MCP gateway: guards an AI agent's MCP servers")
    p.add_argument("--upstream", action="append", required=True,
                   help='"python server.py", or name="python server.py" (repeat for several servers)')
    p.add_argument("--name", help="server name used in pins, logs and policy")
    p.add_argument("--policy", help="TOML policy file")
    p.add_argument("--action", choices=ACTIONS, default=None,
                   help="default action; beats the policy file (default: block)")
    p.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR))
    p.add_argument("--no-tofu", action="store_true", help="never auto-approve on first use")
    p.add_argument("--rules", default=str(DEFAULT_RULES), help="layer 2 rules file (TOML)")
    p.add_argument("--no-inspection", action="store_true", help="turn layer 2 off")
    p.add_argument("--learning-calls", type=int, default=20, help="layer 3 learning window")
    p.add_argument("--deviation-threshold", type=int, default=3, help="layer 3 alert threshold")
    p.add_argument("--no-baseline", action="store_true", help="turn layer 3 off")
    args = p.parse_args(argv)
    args.upstreams, args.prefixed = parse_upstreams(p, args)
    return args


async def main(args: argparse.Namespace) -> None:
    state = Path(args.state_dir).expanduser()
    # Shared by every server: one pin file, one policy, one audit log, one baseline file.
    pins = PinStore(state / "pins.json")
    policy = Policy.load(args.policy, cli_action=args.action)
    audit = AuditLog(state / "audit.jsonl")
    rules = [] if args.no_inspection else load_rules(args.rules)
    baselines = JsonStore(state / "baselines.json")
    outbound = Outbound(policy, JsonStore(state / "approvals.json"))  # layer 4: one for ALL servers

    def guard_for(name: str) -> Guard:
        """Layers 1-3 for one server. Everything they store is keyed by this name."""
        return Guard(
            server=name, store=pins, policy=policy, audit=audit,
            trust_on_first_use=not args.no_tofu, rules=rules,
            baseline=None if args.no_baseline else Baseline(
                baselines, name, args.learning_calls, args.deviation_threshold),
        )

    async with client_side_stdio() as client:
        async with AsyncExitStack() as stack:  # stops every server process when the gateway stops
            upstreams = []
            for name, command in args.upstreams:
                print(f"[gateway] guarding '{name}': {command}  (state: {state})", file=sys.stderr)
                channel = await stack.enter_async_context(upstream_stdio(command, name))
                upstreams.append(Upstream(name, channel, guard_for(name), outbound))
            proxy = Proxy(upstreams, args.prefixed)
            await proxy.run(client)
        # Every server is stopped now. Leaving client_side_stdio() would wait for the agent to
        # close stdin (the SDK reads it in a thread that cannot be cancelled), so a gateway whose
        # server died would hang instead of failing closed. Exit here; 1 = a server failed.
        sys.stderr.flush()
        os._exit(1 if proxy.failed else 0)


if __name__ == "__main__":
    anyio.run(main, parse_args())
