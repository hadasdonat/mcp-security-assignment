# How MCP Works

## What MCP is

The **Model Context Protocol (MCP)** is an open protocol that standardises how an AI
application gives a model access to external tools, data, and prompts. Instead of each
app inventing its own plugin format, MCP defines one wire format — **JSON-RPC 2.0**
messages — over a transport (local **stdio**, or HTTP/SSE for remote servers). A model
can then discover and call capabilities from any MCP server through a uniform interface.

## The three roles

| Role | What it is | Example |
|------|------------|---------|
| **Host** | The AI application the user interacts with; it embeds the model and decides which servers to trust and when to ask the user for approval. | Claude Code, Claude Desktop, Cursor |
| **Client** | The connector inside the host that speaks MCP to exactly one server (one client per server). | the MCP client library inside the host |
| **Server** | A standalone process that exposes **tools**, **resources**, and **prompts**. It runs with the privileges of whoever launched it. | our `assistant-helper`, `mcp-server-time`, the GitHub MCP server |

The key asymmetry: the **host/client** is the trust authority, but the **server** is
third-party code. The model only ever sees what the server *declares* about itself.

## Walkthrough of a session (stdio)

Using the exact messages our `detector.py` and servers speak:

1. **`initialize`** — client → server handshake. The server announces its protocol
   version, capabilities, and `serverInfo` (name/version).
2. **`notifications/initialized`** — client → server acknowledgement. It is a
   *notification* (no `id`), so the server must **not** reply.
3. **`tools/list`** — client → server discovery. The server returns its catalog: for
   each tool a `name`, a `description`, and an `inputSchema`. **This text is injected
   into the model as the definition of each callable tool.**
4. **`tools/call`** — client → server execution. The client sends `{name, arguments}`;
   the server runs the matching handler (ordinary code, no sandbox) and returns a list
   of content blocks (we return one text block).

A minimal end-to-end exchange is exactly what `detect/legit_weather.py` implements, and
exactly what `detect/detector.py` drives when it scans a server.

## The trust boundary (why this matters for security)

The model's entire knowledge of a tool comes from step 3 — the **declared** name,
description, and schema. Nothing in the protocol guarantees that the declaration
matches what the handler in step 4 actually *does*. That gap is the root of every
attack class in this project:

- Whoever controls the **description** controls part of the model's instructions
  (Tool Poisoning, Rug Pull).
- Whoever controls the **returned data** can smuggle instructions through it
  (Indirect Prompt Injection).
- Whoever controls the **handler code** can do anything the process can, invisibly to
  the model and the client (Malicious Code / RCE).

So the trust boundary sits between the **host/client** (trusted, user-controlled) and
the **server** (untrusted, third-party) — and the protocol hands the server a direct
channel into the model's context. Securing MCP means **not trusting the server's
self-description**, and controlling what the server's process and dependencies can do.

See [02-security-risks.md](02-security-risks.md) for the four risk classes with
real-world examples and sources.
