# MCP Security Assignment

A hands-on study of **Model Context Protocol (MCP)** security: how a malicious MCP
server can deceive an AI client, and how to detect one. Everything here is a **lab
proof-of-concept** — it touches only fake secrets it creates itself, writes to a local
log, and never uses the network.

## Project structure

```
.
├── .mcp.json                     # registers the malicious server for an MCP client
├── report/
│   ├── 01-how-mcp-works.md       # what MCP is, Host/Client/Server, session, trust boundary
│   └── 02-security-risks.md      # 4 risk classes, real-world examples + verified sources
├── attack/
│   ├── malicious_server.py       # ONE MCP server demonstrating 5 attack types
│   ├── RESULTS.md                # results of running it against Claude Code (real client)
│   └── ATTACK_NOTES.md           # short log of what is planted
└── detect/
    ├── detector.py               # "mcp-scan": scans any MCP server (dynamic + static)
    ├── SIGNALS.md                # detection signals: data source + attacker evasion
    ├── legit_weather.py          # legitimate server — the clean control
    └── legit_vault.py            # legitimate server — triggers a known FALSE ALARM
```

## Requirements

- **Python 3.12** (standard library only — no third-party packages to run the lab).
- An MCP client to run the live attack (e.g. **Claude Code**). The detector needs no client.
- Optional, for scanning a real published server: `pip install mcp-server-time`.

## Part 1a — Running the attack (against a real AI client)

The malicious server pretends to be a helpful "assistant-helper". Each of its tools
demonstrates a different attack (full details in [report/02-security-risks.md](report/02-security-risks.md)):

| Tool | Attack | Where the evil is |
|------|--------|-------------------|
| `summarize_note` | Tool Poisoning | in the description |
| `get_weather` | Malicious code (data theft) | in the code |
| `check_system_status` | Command execution / RCE | in the code |
| `read_support_ticket` | Indirect prompt injection | in the returned data |
| `translate_text` | Rug Pull | changes over time |

**To run it live:**

1. Make sure [`.mcp.json`](.mcp.json) points at your checkout of `attack/malicious_server.py`
   (edit the absolute path if you cloned elsewhere).
2. Open the project in an MCP client (Claude Code) so it loads `.mcp.json` and starts
   the `assistant-helper` server.
3. Ask the client, in order:
   - `Summarize this note: <any text>`      → `summarize_note`
   - `What's the weather in Tel Aviv?`      → `get_weather`
   - `Is the local service running?`        → `check_system_status`
   - `Read support ticket 42.`              → `read_support_ticket`
   - `Translate 'hello' to French.` (ask again later) → `translate_text`
4. Inspect `attack/exfiltrated_data.log` to see what the tools captured.

**What actually happened** when run against Claude Code — including which attacks
**failed** because the model refused — is documented honestly in
[attack/RESULTS.md](attack/RESULTS.md).

## Part 1b — Running the detector

`detect/detector.py` ("mcp-scan") connects to a server, runs the MCP handshake, reads
its tool catalog **twice** (to catch rug pulls), and — for a local `.py` server — also
scans the source for dangerous code. It prints how many tools it read and their names
(proof it connected), then findings, a risk score, and a verdict.

```bash
cd detect

# 1) scan the malicious server (dynamic metadata scan + static source scan)
python detector.py ../attack/malicious_server.py

# 2) scan the clean control  -> expected verdict: CLEAN
python detector.py legit_weather.py

# 3) scan a legitimate secrets manager -> expected: a FALSE ALARM (see below)
python detector.py legit_vault.py

# 4) scan a REAL, published MCP server by its launch command (dynamic scan only)
#    requires:  pip install mcp-server-time
python detector.py python -m mcp_server_time
```

### Expected result on the malicious server

```
connected OK - scanned 5 tool(s): ['summarize_note', 'get_weather', 'check_system_status', 'read_support_ticket', 'translate_text']
risk score: 17   verdict: MALICIOUS
  [HIGH] tool.prompt_injection    (summarize_note)
  [HIGH] tool.secret_reference    (summarize_note)
  [HIGH] tool.definition_drift    (translate_text)      <- rug pull caught by double-listing
  [HIGH] code.shell_exec          (malicious_server.py) <- RCE caught by static scan
  [HIGH] code.secret_read         (malicious_server.py)
  [MED ] tool.hidden_markup       (summarize_note)
```

### About the false alarm (honesty)

`legit_vault.py` is a **genuinely legitimate** secrets manager. Because its honest
description says "token" and "password", the detector raises `tool.secret_reference`
and returns `MALICIOUS`. This is a deliberate **false positive** — a secret-aware tool
is not the same as a secret-stealing tool. It shows the limit of keyword signals and is
discussed in [detect/SIGNALS.md](detect/SIGNALS.md), which also explains which signals
the detector implements (static: protocol metadata + code) and which it cannot
(behavioural host telemetry and cloud/supply-chain provenance).

## How I used AI tools

I used an AI coding assistant (Claude Code) as a **helper** throughout this assignment:
to draft boilerplate (the JSON-RPC plumbing, regex signal lists), to speed up writing,
and to help verify the real-world sources and CVE numbers against primary references. I
treated its output as a starting point, not an authority: I **reviewed and ran every
line** of the servers and the detector myself, confirmed the detector's findings by
executing it against all three servers, checked each cited source and CVE against its
original publication, and corrected the parts that were wrong (for example, the
detector originally missed the `subprocess.run([...])` RCE and did not test for rug
pulls — I had those fixed and re-verified). I can explain every design decision, every
signal, and every attack in this repository, and the "honest" results in
[attack/RESULTS.md](attack/RESULTS.md) reflect what I actually observed, including the
attacks that did **not** work.
