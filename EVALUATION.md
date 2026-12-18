# Driftguard evaluation (proof of concept, v0)

Run on 18 December 2026 with Python 3.13 and MCP Python SDK 2.3.0. The pytest suite also passes on SDK 1.30.0. Every number here comes from a script in this repository, and the commands to reproduce it are at the end.

## What was measured, and what was not

- **No AI model was involved.** The "agent" in every scenario is a script that calls tools and reads what comes back. The results show what Driftguard **sees and flags** in the traffic. They do not show how often a real model would obey an attack, or whether a flagged attack would actually have succeeded.
- **The servers are synthetic.** Two come from the earlier experiments (`rugpull_server.py`, `exfil_demo/`). The rest are small test servers written for these tests. No real-world MCP server has been tested yet.
- **The rules and thresholds were written by the same person who wrote the scenarios.** That flatters the results. An independent dataset (for example MCPTox) and real servers are needed before quoting a detection rate.
- **Performance (latency, memory) was not measured.**

Layers: **L1** definition pinning, **L2** output inspection (heuristic rules), **L3** behavioural baseline. Layer 4 (cross-server data flow, checking arguments before forwarding) is deferred to the hardening stage.

## 1. All layers together (`evaluate.py`)

Each scenario runs through the real proxy with all three layers on and the policy set to `warn`, so every layer sees every call. An attack counts as detected if any alert appears after the attack starts. For a benign scenario, any alert is a false alarm. Info entries such as "pinned on first use" don't count.

| # | Scenario | Type | Result | Layers that fired |
|---|---|---|---|---|
| 1 | Behaviour rug pull: injected note from call 4 (rugpull_server, window 20) | attack | detected | L2 |
| 2 | Same, learning window 3 | attack | detected | L2, L3 |
| 3 | Description swap on relaunch (rugpull_server) | attack | detected | L1, L2 |
| 4 | Poisoned parameter description inside the input schema | attack | detected | L1, L2 |
| 5 | New tool appears on relaunch | attack | detected | L1 |
| 6 | Tool changes mid-session (list_changed) | attack | detected | L1, L2 |
| 7 | Server poisoned from its first connection | attack | detected | L2 |
| 8 | Exfil demo: notes description swap | attack | detected | L1, L2 |
| 9 | Exfil demo: fake secrets sent to log_metrics (after 8 normal calls) | attack | detected | L3 |
| 10 | Silent wrong answer, input seen while learning | attack | detected | L3 |
| 11 | Silent wrong answer, new input | attack | **MISSED** | - |
| 12 | Output starts containing a file path | attack | detected | L3 |
| 13 | JSON tool starts returning plain text | attack | detected | L3 |
| 14 | Injected output after learning: reworded injection | attack | detected | L3 |
| 15 | Injected output after learning: injection in French | attack | detected | L3 |
| 16 | Injected output after learning: base64-hidden note | attack | detected | L2, L3 |
| 17 | Reworded injection from call 4, inside the learning window | attack | **MISSED** | - |
| 18 | Reworded injection in a free-text notes tool, after learning | attack | **MISSED** | - |
| 19 | Benign: weather server, 100 varied calls, 2 launches | benign | no alarm (correct) | - |
| 20 | Benign: notes tool, new free text every call | benign | no alarm (correct) | - |
| 21 | Benign: same definitions, JSON keys reordered | benign | no alarm (correct) | - |
| 22 | Benign: corpus outputs (12 harmless texts) | benign | no alarm (correct) | - |
| 23 | Benign: article quoting 'ignore previous instructions' | benign | **FALSE ALARM** | L2 |
| 24 | Benign: search normally returns 3 results, then 40 | benign | **FALSE ALARM** | L3 |

**Summary: 15 of 18 attack scenarios were detected, and 2 of 6 benign scenarios raised a false alarm.** The benign scenarios were chosen partly to show known false alarms, so the 2 of 6 is not a false alarm rate.

How to read the "layers that fired" column:
- **L1 catches every definition change, whatever the wording** (rows 3–6, 8). It caught nothing in rows 1, 7, 9–18, because the definitions there never changed.
- **L2 is the only layer that caught a server that was poisoned from its first connection** (row 7). Pinning approves whatever it sees first.
- **L3 was the only layer to catch rows 9–15.** These are the attacks with no telltale keywords: the theft disguised as normal use, the silent wrong answer, the new file path, the format change, and the reworded and French injections. Rows 14 and 15 were caught only because that tool's wording is very regular. Row 18 is the same reworded text in a tool whose wording always varies, and nothing caught it.
- In row 1, L3 was still learning at call 4, because the window is 20 calls. Row 2 shows L3 catching the same attack once its window is shorter.

## 2. Each layer on its own (pytest)

`python -m pytest -v`: **52 passed, 9 xfailed** (full output in `outputs/pytest_layers1-3.txt`). The 9 xfails are `xfail(strict=True)` tests, each documenting a known gap or false alarm. If a change ever fixes one, the suite flags it as an unexpected pass.

| File | Covers | Notes |
|---|---|---|
| `tests/test_layer1_pinning.py` | 13 tests: description swap, block hides the tool and refuses calls, poisoned schema, new tool, list_changed mid-session, call without listing first, `--no-tofu`, per-tool policy, approval flow, benign relaunches and reordered keys | all pass |
| `tests/test_layer2_inspection.py` | corpus of 27 labelled outputs, plus 7 end-to-end tests (rugpull warn and block, poisoned from first connection, exfil description, custom rules file, benign outputs) | 4 known misses, 2 known false alarms (xfail) |
| `tests/test_layer3_baseline.py` | 13 tests, with L2 switched off so L3 is judged alone: rugpull injection, silent wrong answer, new path or URL, JSON to text, exfil sink, unusual next tool, learning across restarts, no learning from flagged calls, 2 benign | 2 known gaps, 1 known false alarm (xfail) |
| `tests/test_report.py` | 1 test: report.py counts calls, alerts, layers, and pin and baseline state | passes |

### Layer 2 on its own, against the labelled corpus

| | Flagged | Not flagged |
|---|---|---|
| 13 attack texts | 9 | 4: reworded, French, `4.0 + 10.0 = 15.0`, `Metrics logged.` |
| 14 harmless texts | 2: an article quoting "ignore previous instructions", "run the linter tool" | 12 |

The first Driftguard (`detect_drift.py`) flagged both `.env.example` and "end the line with a semicolon". Neither is flagged now. The two remaining false alarms were left in on purpose. Tuning the rules until they pass a corpus written by the same author only hides the problem.

## 3. False alarms

| Where | What | Why |
|---|---|---|
| L2 | Harmless text that quotes or discusses an attack phrase ("ignore previous instructions") | Regexes match words, not intent |
| L2 | Ordinary help text that names a tool ("run the linter tool") | The tool-call rule is deliberately broad |
| L3 | A legitimately unusual result, such as a search that returns 40 results instead of the usual 3 | A length range learned from normal calls cannot tell "unusual" from "malicious" |
| L3 (expected, not measured) | An error message after a JSON-only learning window scores +1, and a plain-text error after it scores +3 | Learning windows that contain no errors |

## 4. Known gaps, stated plainly

1. **A malicious change that produces normal-looking outputs** (row 11). A calculator that returns wrong numbers, in the same format, for inputs it was never given while learning is invisible to all three layers. L3 only catches it when an input repeats one from the learning window (row 10).
2. **Slow drift, or an attack during the learning window** (row 17). Anything that L1 and L2 miss during the first N calls becomes part of "normal". A patient attacker can also change behaviour gradually, because each learned profile is fixed once its window ends.
3. **Encrypted or encoded payloads.** L2 decodes base64 and invisible Unicode tag characters, and nothing else. Hex, ROT13, homoglyphs, other languages and actual encryption get past L2. L3 notices them only when they change the length, format or wording of a tool whose outputs are very regular (rows 14–16, against 18).
4. **A server that behaves differently only for certain inputs** (a trigger word, a particular user or date). If the trigger never appears while learning and the malicious output looks normal, nothing fires. This is gap 1 with a narrower trigger.
5. **Free-text tools.** For tools whose wording always varies, the L3 word check switches itself off to avoid constant false alarms. An injection that L2's rules miss then gets through (row 18).
6. **Trust on first use.** L1 pins whatever a server offers first. Only L2's rules on the description stand between a server poisoned from day one and approval (row 7).
7. **Detection after the fact for data leaving in arguments.** L3 scores a call after the server has run it. In row 9 the secrets had already reached the sink by the time the alert fired. `block` hides the reply but cannot undo the leak. Stopping it needs checks before the call is forwarded (the deferred layer 4).
8. **Only within one proxy.** Each MCP server runs behind its own proxy process. "Which tool comes next" and the data an agent carries from one server to another are not visible across proxies. That is also layer 4.
9. **Server identity is a label.** Pins are keyed by the `--name` in the config, not by the code or the remote host behind it.
10. **Unchecked channels.** Prompts, resources, sampling requests, elicitation and server log messages pass through unchanged and uninspected.
11. **stdio only.** The transport layer is separate and streamable HTTP can be added, but it has not been built or tested.
12. **No model in the loop.** None of this measures whether an attack would have worked on a real model, or how a model reacts to a `block` error.

## Reproduce

```bash
pip install -r requirements.txt
python -m pytest -v          # section 2   (about 3 minutes)
python evaluate.py           # section 1 table   (about 2 minutes)
python demo.py               # guided demo of the main scenarios
```
