"""
guard.py - runs the detection layers on each message and decides what to do.

The proxy core (core.py) calls three methods here:

    on_tools_list(result)        a tools/list result arrived from the server
    before_call(tool, args)      the agent wants to call a tool
    on_call_result(tool, ...)    the server answered a tool call

Each one runs the relevant detection layers, looks up the policy action for the
tool (log / warn / block), writes the audit log, prints alerts, and returns what
the agent should actually receive.

Layers implemented so far:
    1. definition pinning (pinning.py)
"""

from typing import Any

from . import pinning
from .audit import AuditEvent, AuditLog, Detection, print_alerts, summarise_result
from .policy import Policy


class Guard:
    def __init__(self, server: str, store: pinning.PinStore, policy: Policy, audit: AuditLog,
                 trust_on_first_use: bool = True):
        self.server = server
        self.store = store
        self.policy = policy
        self.audit = audit
        self.trust_on_first_use = trust_on_first_use
        # Hash of each tool's definition as the server offered it most recently.
        # A call is only allowed through if THIS hash is the approved one.
        self.current_hash: dict[str, str] = {}
        # Alerts already printed this session, so a change seen in several
        # listings is printed once (it is still logged and enforced every time).
        self._printed: set[tuple] = set()

    # -- decisions -------------------------------------------------------------

    def _decide(self, tool: str, detections: list[Detection]) -> str:
        """No real alert -> "pass". Otherwise the policy's action for this tool."""
        if not any(d.severity == "alert" for d in detections):
            return "pass"
        return self.policy.action_for(self.server, tool)

    def _record(self, event: AuditEvent, dedupe_key: tuple | None = None) -> None:
        """Write the event to the audit log and print its alerts (once per key)."""
        self.audit.write(event)
        if event.detections and (dedupe_key is None or dedupe_key not in self._printed):
            print_alerts(event)
            if dedupe_key is not None:
                self._printed.add(dedupe_key)

    # -- tools/list --------------------------------------------------------------

    def on_tools_list(self, result: dict[str, Any], request_params: dict[str, Any] | None,
                      source: str = "client") -> dict[str, Any]:
        """Layer 1: compare every listed tool with its pin. Hide blocked tools."""
        tools = result.get("tools", [])
        # One page of a paginated list is not the whole list.
        complete = not result.get("nextCursor") and not (request_params or {}).get("cursor")
        found = pinning.check_tools(self.store, self.server, tools,
                                    trust_on_first_use=self.trust_on_first_use,
                                    complete_list=complete)

        visible, hidden = [], []
        for tool in tools:
            name = tool.get("name", "?")
            digest = pinning.fingerprint(tool)
            self.current_hash[name] = digest
            detections = found.pop(name, [])
            action = self._decide(name, detections)
            if detections:
                self._record(AuditEvent(self.server, "tools/list", name, None,
                                        f"listed (via {source}), sha256 {digest[:12]}",
                                        detections, action),
                             dedupe_key=("list", name, digest))
            if action == "block":
                hidden.append(name)  # the agent never sees this tool
            else:
                visible.append(tool)

        # Whatever is left in `found` is about tools that were NOT listed (removed).
        for name, detections in found.items():
            self.current_hash.pop(name, None)
            self._record(AuditEvent(self.server, "tools/list", name, None, "not listed",
                                    detections, "pass"), dedupe_key=("removed", name))

        summary = f"{len(tools)} tool(s) listed via {source}"
        if hidden:
            summary += f"; hidden from agent: {', '.join(hidden)}"
        self.audit.write(AuditEvent(self.server, "tools/list", None, None, summary, [],
                                    "block" if hidden else "pass"))
        return {**result, "tools": visible}

    # -- tools/call ----------------------------------------------------------------

    def before_call(self, tool: str, arguments: Any) -> tuple[dict[str, Any] | None, list[Detection]]:
        """Check a call before it reaches the server.

        Returns (blocked_result, detections). If blocked_result is not None, the
        proxy sends it to the agent instead of forwarding the call.
        """
        if self.store.is_approved(self.server, tool, self.current_hash.get(tool)):
            return None, []

        detection = Detection(pinning.LAYER, "call-unapproved-tool",
                              "call to a tool whose current definition is not approved")
        action = self._decide(tool, [detection])
        if action != "block":
            return None, [detection]  # reported with the call's result

        self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                "not forwarded to server", [detection], "block"))
        return blocked_result(f"call to {tool!r} blocked: its definition changed or it is new, "
                              "and it has not been approved."), [detection]

    def on_call_result(self, tool: str, arguments: Any, result: dict[str, Any],
                       detections: list[Detection]) -> dict[str, Any]:
        """Log the call. Later layers will inspect `result` here too."""
        action = self._decide(tool, detections)
        self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                summarise_result(result), detections, action))
        return result

    def on_call_error(self, tool: str, arguments: Any, error: dict[str, Any],
                      detections: list[Detection]) -> None:
        """The server answered with a JSON-RPC error instead of a result."""
        self._record(AuditEvent(self.server, "tools/call", tool, arguments,
                                f"[JSON-RPC error] {error.get('message', '')}", detections,
                                self._decide(tool, detections)))


def blocked_result(reason: str) -> dict[str, Any]:
    """The tool result the agent receives instead of a blocked one."""
    return {"content": [{"type": "text", "text": f"[Driftguard] Blocked: {reason}"}], "isError": True}
