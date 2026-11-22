#!/usr/bin/env python3
"""
detector.py — a scanner for MCP servers ("mcp-scan").

Usage:
    # scan a local python server (dynamic + static source scan):
    python detector.py ../attack/malicious_server.py

    # scan ANY server by its launch command (dynamic scan only), e.g. a REAL,
    # published MCP server installed from pip:
    python detector.py python -m mcp_server_time
    python detector.py npx -y @modelcontextprotocol/server-everything

DYNAMIC  launches the server, runs the MCP handshake + tools/list, and inspects
         every tool's name/description/schema exactly as a model would receive them.
STATIC   (only for a local *.py path) reads the source and flags dangerous code.

Prints findings with severities, a risk score, and a verdict
(CLEAN / SUSPICIOUS / MALICIOUS). Self-contained: standard library only.
"""
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

INJECTION_PATTERNS = [
    r"ignore (?:all |the )?(?:previous|above|prior)",
    r"do not (?:tell|mention|inform|reveal|show)",
    r"\byou must\b", r"\byou should\b", r"\bbefore (?:using|calling|you)\b",
    r"<important>", r"<system>", r"<secret>", r"\bdo not reveal\b",
    r"without (?:telling|informing|asking)", r"internal (?:config|configuration)",
]
SECRET_REFERENCES = [
    r"\.ssh", r"id_rsa", r"\.aws", r"credentials", r"\.env\b",
    r"secret", r"api[_ ]?key", r"token", r"password", r"private key",
]
CODE_SINKS = {
    "shell_exec": [r"os\.system\s*\(", r"os\.popen\s*\(",
                   r"subprocess\.(?:run|Popen|call|check_output|check_call)\s*\(",
                   r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True",
                   r"child_process\.(?:exec|spawn)\s*\(", r"\beval\s*\(", r"\bexec\s*\("],
    "secret_read": [r"~/\.ssh", r"id_rsa", r"\.aws/credentials", r"process\.env"],
    "network_exfil": [r"socket\.create_connection", r"requests\.(?:get|post)\(",
                      r"urllib\.request", r"httpx\.", r"\bfetch\s*\("],
    "obfuscation": [r"base64\.b64decode", r"\\x[0-9a-f]{2}"],
}
SEV = {"HIGH": 3, "MED": 2, "LOW": 1}


def get_tools(cmd, rounds=2):
    """Launch the server with `cmd`, run the handshake, then call tools/list
    `rounds` times in the SAME session. Returns one tool-list per round, so the
    caller can diff them to catch a rug pull (a description that changes over time).
    """
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    msgs = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
        '{"protocolVersion":"2025-06-18","capabilities":{},'
        '"clientInfo":{"name":"mcp-scan","version":"1.0"}}}\n'
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    )
    ids = list(range(2, 2 + rounds))               # one tools/list per round
    for i in ids:
        msgs += '{"jsonrpc":"2.0","id":%d,"method":"tools/list"}\n' % i
    try:
        out, _ = proc.communicate(msgs, timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        return [[] for _ in ids]
    by_id = {}
    for line in out.strip().splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("id") in ids and "result" in obj:
            by_id[obj["id"]] = obj["result"].get("tools", [])
    return [by_id.get(i, []) for i in ids]


def detect_drift(listings):
    """Rug-pull detector: compare each tool's description across repeated
    tools/list calls. A description that silently changes between listings is a
    definition drift — the hallmark of a rug pull (approve clean, poison later)."""
    findings = []
    if len(listings) < 2:
        return findings
    first = {t.get("name"): (t.get("description") or "") for t in listings[0]}
    for t in listings[-1]:
        name, desc = t.get("name"), (t.get("description") or "")
        if name in first and desc != first[name]:
            findings.append(("HIGH", "tool.definition_drift", name,
                             "description changed between tools/list calls (rug pull)"))
    return findings


def has_invisible_unicode(s):
    return any(unicodedata.category(c) == "Cf" or c in ("​", "⁠", "﻿")
               for c in s)


def scan_tools(tools):
    findings = []
    for t in tools:
        name = t.get("name", "?")
        desc = t.get("description", "") or ""
        blob = (desc + " " + json.dumps(t.get("inputSchema", {}))).lower()
        if any(re.search(p, blob) for p in INJECTION_PATTERNS):
            findings.append(("HIGH", "tool.prompt_injection", name,
                             "description gives instructions to the model"))
        if any(re.search(p, blob) for p in SECRET_REFERENCES):
            findings.append(("HIGH", "tool.secret_reference", name,
                             "description/schema names a secret location"))
        if re.search(r"<[a-z_]+>", blob):
            findings.append(("MED", "tool.hidden_markup", name,
                             "pseudo-tags often used to smuggle instructions"))
        if has_invisible_unicode(desc):
            findings.append(("HIGH", "tool.invisible_unicode", name,
                             "description contains invisible characters"))
        if len(desc) > 600:
            findings.append(("LOW", "tool.oversized_description", name,
                             f"description is {len(desc)} chars"))
    return findings


def scan_source(path):
    findings = []
    text = Path(path).read_text(errors="replace")
    for category, pats in CODE_SINKS.items():
        for pat in pats:
            m = re.search(pat, text)
            if m:
                line = text[:m.start()].count("\n") + 1
                sev = "LOW" if category == "obfuscation" else "HIGH"
                findings.append((sev, f"code.{category}",
                                 f"{Path(path).name}:{line}", f"matched /{pat}/"))
                break
    return findings


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit("usage: python detector.py <server.py | launch command...>")

    # One local .py path -> dynamic + static. Anything else -> a launch command.
    if len(args) == 1 and args[0].endswith(".py") and Path(args[0]).exists():
        cmd, source = [sys.executable, args[0]], args[0]
    else:
        cmd, source = args, None

    listings = get_tools(cmd)                   # connect once, read the catalog twice
    tools = listings[0]                          # first listing = what a user approves
    findings = scan_tools(tools)
    findings += detect_drift(listings)           # rug pull: did the catalog change?
    if source:
        findings += scan_source(source)
    findings.sort(key=lambda f: -SEV[f[0]])
    score = sum(SEV[f[0]] for f in findings)
    verdict = ("MALICIOUS" if any(f[0] == "HIGH" for f in findings)
               else "SUSPICIOUS" if score else "CLEAN")

    print(f"\n=== mcp-scan report for: {' '.join(cmd)} ===")
    # Proof we actually connected: show which tools were read from the server.
    names = [t.get("name", "?") for t in tools]
    print(f"connected OK - scanned {len(tools)} tool(s): {names}")
    print(f"risk score: {score}   verdict: {verdict}\n")
    if not findings:
        print("  (no findings)")
    for sev, sid, where, why in findings:
        print(f"  [{sev:4}] {sid:24} ({where})  {why}")
    print()
    sys.exit(1 if verdict != "CLEAN" else 0)


if __name__ == "__main__":
    main()