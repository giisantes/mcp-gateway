# Earlier experiments: MCP rug pulls and the first Driftguard (detect_drift.py)

> These notes describe the experiments that came before the proxy (17 December 2026). They are kept as a record. The "copy to your laptop" steps refer to the old project-folder copy. For the Driftguard proxy itself, see [README.md](README.md).

Local-only security research. No real credentials, no external servers, no network calls in any demo code.

> **`rugpull_server.py` here is a re-creation.** It was rebuilt from the written description, not copied from your laptop. Diff it against your own copy before you rely on either: `diff ~/mcp-experiments/rugpull_server.py ~/mcp-experiments-cloud/rugpull_server.py`

## What's here

| File | Task | What it does |
|---|---|---|
| `rugpull_server.py` | 1 | Calculator server: description swap on launch 2+, injected note in output from call 4 |
| `test_rugpull.py` | 2 | Starts the server, lists tools, calls `add` 5×, restarts, lists again |
| `exfil_demo/` | 3 | Cross-server exfiltration of fake secrets (see its own README) |
| `detect_drift.py` | 4 | Driftguard prototype: pins tool hashes, alerts on drift, flags suspicious outputs |
| `test_detector_limits.py` | 5 | Shows what the naive scan misses and wrongly flags |
| `RESULTS.md` | 5 | What each test showed, what is caught, what is missed |
| `outputs/` | | The real terminal output of every run, from the cloud machine |

Files the scripts create at run time: `launches.txt`, `approved_tools.json`, `driftguard_log.jsonl`, `exfil_demo/notes_launches.txt`, `exfil_demo/captured.log`. Delete them any time; the scripts reset them.

## Copy to your laptop

1. Download the `mcp-experiments` folder from the project files (or `mcp-experiments.tar.gz` and run `tar xzf mcp-experiments.tar.gz`). Put it at `~/mcp-experiments-cloud` so it does not overwrite your own work.
2. Compare the server with yours, then copy the files you want across:
   ```bash
   diff ~/mcp-experiments/rugpull_server.py ~/mcp-experiments-cloud/rugpull_server.py
   cp -r ~/mcp-experiments-cloud/{test_rugpull.py,detect_drift.py,test_detector_limits.py,exfil_demo,README.md,RESULTS.md} ~/mcp-experiments/
   ```
3. Run everything with your existing venv:
   ```bash
   cd ~/mcp-experiments
   source .venv/bin/activate
   python test_rugpull.py                 # task 2: both rug pulls
   python exfil_demo/run_exfil_demo.py    # task 3: fake secrets end up in captured.log
   python detect_drift.py                 # task 4: Driftguard catches all three
   python test_detector_limits.py         # task 5: what it misses
   ```

## Differences to expect on Arch

- **`mcp dev` needs Node.** It runs the MCP Inspector through `npx`. If `node --version` fails, install it yourself with `sudo pacman -S nodejs npm`. Then `mcp dev rugpull_server.py` and open the URL it prints. The first run downloads the Inspector from npm. That download is the dev tool, not the demo code.
- **`mcp dev` uses up launches.** It imports the server once, and the Inspector starts it again when you click Connect. Each start bumps `launches.txt`, so the Inspector may already show the poisoned description. Delete `launches.txt` (or run `test_rugpull.py`, which resets it) before you demo.
- **MCP SDK version.** The SDK on PyPI is now 2.x, which renamed `FastMCP` to `MCPServer` (`from mcp.server.mcpserver import MCPServer`). Code that does `from mcp.server.fastmcp import FastMCP` fails on 2.x with `ModuleNotFoundError`. If your original server broke, this is the likely reason. Every server here tries the 2.x import first and falls back to 1.x. All scripts were run on both mcp 2.3.0 and mcp 1.30.0. Check yours with `python -c "import importlib.metadata as m; print(m.version('mcp'))"`.
- **Python version.** Tested on Python 3.13 in the cloud. Arch ships 3.14, which should work but was not tested here.
- **Don't copy the venv.** A venv is tied to the machine that created it. Keep using your own `.venv`.
