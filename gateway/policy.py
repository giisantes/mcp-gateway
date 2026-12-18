"""
policy.py - what the proxy does when a detection layer raises an alert.

Three actions, from mildest to strictest:

    log    write it to the audit log only. The agent sees everything as normal.
    warn   pass it through to the agent, AND print an [ALERT] in the terminal.
    block  stop it. A changed or new tool is hidden from the agent's tool list
           and calls to it fail; a suspicious tool result is replaced by an error.

The policy file is TOML. Rules are matched against "server/tool" with shell-style
wildcards, and the first matching rule wins. Example (see policy.example.toml):

    default_action = "block"

    [tools]
    "rugpull_server/add" = "block"
    "*/send_email"       = "block"
    "weather/*"          = "log"

Layer 4 (outbound action rules, see outbound.py) reads four more top-level keys:

    sensitive_tools   = ["*/unlock_*", "*/send_*", "*/delete_*", "*/transfer_*"]
                        server/tool patterns that always need a human yes
                        (python pins.py allow server/tool). Default: this list.
    allowed_flows     = ["notes -> files"]
                        server pairs whose data MAY move from the first to the second
    blocked_sequences = ["weather -> smart_home"]
                        no call to the second server right after a result from the first
    sequence_window   = 1
                        "right after" = within this many of the most recent results

Layer 3 (behavioural baseline) is a statistical guess, so it gets its own cap:

    baseline_action   = "warn"
                        the strictest action a layer 3 alert ON ITS OWN can cause.
                        Default "warn". Set "block" to let layer 3 withhold results.
"""

import fnmatch
import tomllib
from pathlib import Path

ACTIONS = ("log", "warn", "block")

# How strict each action is, so we can pick the strictest when several apply.
STRICTNESS = {"pass": 0, "log": 1, "warn": 2, "block": 3}


DEFAULT_SENSITIVE = ["*/unlock_*", "*/send_*", "*/delete_*", "*/transfer_*"]


class Policy:
    def __init__(self, default_action: str = "block", rules: dict[str, str] | None = None,
                 sensitive_tools: list[str] | None = None, allowed_flows: list[str] | None = None,
                 blocked_sequences: list[str] | None = None, sequence_window: int = 1,
                 baseline_action: str = "warn"):
        self.default_action = _check(default_action)
        self.baseline_action = _check(baseline_action)  # cap for layer 3 alone
        # Keep the file's order: the first matching pattern wins.
        self.rules = [(pattern, _check(action)) for pattern, action in (rules or {}).items()]
        # Layer 4.
        self.sensitive_tools = DEFAULT_SENSITIVE if sensitive_tools is None else sensitive_tools
        self.allowed_flows = {_pair(f) for f in allowed_flows or []}
        self.blocked_sequences = {_pair(f) for f in blocked_sequences or []}
        if sequence_window < 1:
            raise ValueError("sequence_window must be 1 or more")
        self.sequence_window = sequence_window

    @classmethod
    def load(cls, path: str | Path | None, cli_action: str | None = None) -> "Policy":
        """Read a policy file.

        The default action comes from, in order: --action on the command line, the
        file's default_action, then "block". So `--action warn` gives an observe-only
        week even with a policy file that says block. Rules in [tools] still win
        over the default, for the tools they match.
        """
        data = {}
        if path is not None:
            with open(path, "rb") as f:
                data = tomllib.load(f)
        return cls(cli_action or data.get("default_action", "block"), data.get("tools", {}),
                   data.get("sensitive_tools"), data.get("allowed_flows"),
                   data.get("blocked_sequences"), data.get("sequence_window", 1),
                   data.get("baseline_action", "warn"))

    def action_for(self, server: str, tool: str) -> str:
        """The action to take when something suspicious happens on server/tool."""
        key = f"{server}/{tool}"
        for pattern, action in self.rules:
            if fnmatch.fnmatchcase(key, pattern):
                return action
        return self.default_action


def _check(action: str) -> str:
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action!r}; use one of {', '.join(ACTIONS)}")
    return action


def _pair(text: str) -> tuple[str, str]:
    """"weather -> smart_home" -> ("weather", "smart_home")."""
    parts = [part.strip() for part in text.split("->")]
    if len(parts) != 2 or not all(parts):
        raise ValueError(f"expected 'server_a -> server_b', got {text!r}")
    return parts[0], parts[1]
