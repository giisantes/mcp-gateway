"""
policy.py - what the proxy does when a detection layer raises an alert.

Three actions, from mildest to strictest:

    log    write it to the audit log only. The agent sees everything as normal.
    warn   pass it through to the agent, AND print an [ALERT] in the terminal.
    block  stop it. A changed or new tool is hidden from the agent's tool list
           and calls to it fail; a suspicious tool result is replaced by an error.

The policy file is TOML. Rules are matched against "server/tool" with shell-style
wildcards, and the first matching rule wins. Example (see policy.example.toml):

    default_action = "warn"

    [tools]
    "rugpull_server/add" = "block"
    "*/send_email"       = "block"
    "weather/*"          = "log"
"""

import fnmatch
import tomllib
from pathlib import Path

ACTIONS = ("log", "warn", "block")

# How strict each action is, so we can pick the strictest when several apply.
STRICTNESS = {"pass": 0, "log": 1, "warn": 2, "block": 3}


class Policy:
    def __init__(self, default_action: str = "warn", rules: dict[str, str] | None = None):
        self.default_action = _check(default_action)
        # Keep the file's order: the first matching pattern wins.
        self.rules = [(pattern, _check(action)) for pattern, action in (rules or {}).items()]

    @classmethod
    def load(cls, path: str | Path | None, default_action: str = "warn") -> "Policy":
        """Read a policy file. With no file, every tool gets `default_action`."""
        if path is None:
            return cls(default_action)
        with open(path, "rb") as f:
            data = tomllib.load(f)
        return cls(data.get("default_action", default_action), data.get("tools", {}))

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
