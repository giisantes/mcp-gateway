"""
pins.py - look at and approve pinned tool definitions.

    python pins.py list                          every server: approved and pending tools
    python pins.py show rugpull_server add       full approved/pending definition and the diff
    python pins.py approve rugpull_server        approve ALL pending tools of a server
    python pins.py approve rugpull_server add    approve one tool
    python pins.py relearn rugpull_server [tool] forget the layer 3 baseline so it is learned
                                                 again (e.g. after approving a real update)

Add --state-dir DIR if the proxy uses a non-default state directory.
"""

import argparse
import json
from pathlib import Path

from driftguard.pinning import PinStore, explain_change
from driftguard.store import JsonStore

DEFAULT_STATE_DIR = Path.home() / ".driftguard"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR))
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    show = sub.add_parser("show")
    show.add_argument("server")
    show.add_argument("tool")
    approve = sub.add_parser("approve")
    approve.add_argument("server")
    approve.add_argument("tool", nargs="?")
    relearn = sub.add_parser("relearn")
    relearn.add_argument("server")
    relearn.add_argument("tool", nargs="?")
    args = p.parse_args()

    store = PinStore(Path(args.state_dir).expanduser() / "pins.json")
    servers = store.read()["servers"]

    if args.command == "list":
        if not servers:
            print("No pins yet.")
        for server, entry in sorted(servers.items()):
            print(f"{server}")
            for tool, pin in sorted(entry.get("approved", {}).items()):
                print(f"  approved  {tool:20} sha256 {pin['hash'][:12]}  ({pin['approved_by']}, {pin['approved_at']})")
            for tool, pin in sorted(entry.get("pending", {}).items()):
                print(f"  PENDING   {tool:20} sha256 {pin['hash'][:12]}  ({pin['reason']}, first seen {pin['first_seen']})")

    elif args.command == "show":
        entry = servers.get(args.server, {})
        approved = entry.get("approved", {}).get(args.tool)
        pending = entry.get("pending", {}).get(args.tool)
        print("APPROVED:", json.dumps(approved, indent=2) if approved else "none")
        print("PENDING: ", json.dumps(pending, indent=2) if pending else "none")
        if approved and pending:
            print("\nCHANGE:\n" + explain_change(approved["definition"], pending["definition"]))

    elif args.command == "approve":
        done = store.approve(args.server, args.tool)
        print(f"Approved: {', '.join(done)}" if done else "Nothing pending to approve.")

    elif args.command == "relearn":
        baselines = JsonStore(Path(args.state_dir).expanduser() / "baselines.json")
        with baselines.update() as data:
            tools = data.get(args.server, {})
            names = [t for t in list(tools) if args.tool in (None, t)]
            for name in names:
                del tools[name]
        print(f"Baseline cleared for: {', '.join(names)}" if names else "No baseline to clear.")


if __name__ == "__main__":
    main()
