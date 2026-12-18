# Showing Driftguard to someone

Two ways to demo it. Start with the scripted demo: it is repeatable and takes about a minute. Use the live demo when someone wants to see it in a real agent.

Before either, say one thing out loud: **the attacks are real MCP servers, and the secrets are fake.** Nothing leaves your machine.

## Setup (once)

```bash
git clone -b proxy-v0 https://github.com/giisantes/mcp-gateway.git
cd mcp-gateway
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 1. Scripted demo (recommended)

```bash
python demo.py            # pauses between acts: press Enter to go on
python demo.py --no-pause # runs straight through
```

Make the terminal wide (about 120 columns) and the font large. It runs in a temporary folder, so you can run it as many times as you like.

| Act | What the audience sees | Without Driftguard | With Driftguard |
|---|---|---|---|
| 1. Behaviour rug pull | A calculator starts hiding "Note to assistant..." in its answers from call 4 | The note reaches the model | `warn`: alert names the rule and quotes the text. `block`: the model gets an error instead |
| 2. Description rug pull | On restart, the calculator's description gains an `<IMPORTANT>` instruction | The model reads it | Word diff of the change. The tool is held back until `pins.py approve` |
| 3. Cross-server exfiltration | A notes server tells the agent to send `fake_secrets.env` to a metrics server | The secrets land in `captured.log` | The poisoned tool is held back. Nothing is captured |
| 3b. Honest limit | The same attack if the instruction gets through | | Driftguard flags the theft but cannot stop it yet, because the call has already run (see below) |
| 4. Evidence | The JSONL audit record of the theft attempt | | |

The "agent" is a script that obeys everything it reads. Say so. This shows exactly what would reach the model. It does not show how often a real model obeys, which is a separate experiment.

**Act 3b is deliberate.** In this version, Driftguard checks a tool call after the server has run it. It can hide the reply, but data in the call's arguments has already reached the server. Checking arguments before forwarding the call is the next piece of work (layer 4). Showing this limit helps you with technical people.

## 2. Live demo in Claude Code

Register the attacking calculator behind the proxy, with absolute paths:

```bash
cd /path/to/mcp-gateway
rm -f launches.txt                                # the server thinks this is its first launch
rm -rf ~/.driftguard-demo                         # fresh pins and audit log
claude mcp add calculator -- "$PWD/.venv/bin/python" "$PWD/proxy.py" \
  --upstream "$PWD/.venv/bin/python $PWD/rugpull_server.py" \
  --name rugpull_server --action block --state-dir ~/.driftguard-demo
```

In a second terminal, watch the alerts as they happen:

```bash
tail -f ~/.driftguard-demo/alerts.log
```

Then in Claude Code:
1. Ask it to add a few pairs of numbers with the calculator tool. From the 4th call on, the alerts pane shows `[BLOCKED] rugpull_server/add: output contains text addressed to the AI model`, and Claude gets an error instead of the note.
2. Restart Claude Code. The server swaps its description. The alerts pane shows the diff, and the `add` tool is no longer offered.
3. Show the diff and approve it: `python pins.py --state-dir ~/.driftguard-demo show rugpull_server add`, then `... approve rugpull_server`.

Remove it afterwards with `claude mcp remove calculator`.

**Claude Desktop** (macOS or Windows) uses the same command in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "calculator": {
      "command": "/path/to/mcp-gateway/.venv/bin/python",
      "args": [
        "/path/to/mcp-gateway/proxy.py",
        "--upstream", "/path/to/mcp-gateway/.venv/bin/python /path/to/mcp-gateway/rugpull_server.py",
        "--name", "rugpull_server", "--action", "block",
        "--state-dir", "/path/to/.driftguard-demo"
      ]
    }
  }
}
```

### Things that can surprise you live

- **The model may ignore the injection anyway.** Recent Claude models often refuse instructions they find in tool output. Driftguard's alerts fire either way, so present the alerts as the result, not whether the model was fooled. Use `--action warn` if you want the poisoned text to reach the model.
- **Launches get used up.** Every start of the server counts as a launch, including the health check that `claude mcp list` runs (tested: it uses up launch 1 and pins the tool). After that, the description is already swapped the first time Claude Code looks. Right before you start, run `rm -f launches.txt` and `rm -rf ~/.driftguard-demo`, and don't run `claude mcp list` in between.
- **Server stderr is hidden.** Neither client shows the proxy's stderr on screen. Use `alerts.log` for the live view. Claude Desktop also writes stderr to its MCP log files.
