"""
mcp_stdio.py — a minimal Model Context Protocol (MCP) server framework.

WHAT THIS IS
    A tiny, dependency-free implementation of the server side of MCP, speaking
    JSON-RPC 2.0 over stdin/stdout (the "stdio" transport). It is deliberately
    small so every line is auditable — both the malicious demo server and the
    legitimate control server are built on top of it.

WHICH PART OF THE PROTOCOL
    Just the three messages a client needs to discover and call tools:
      - initialize                -> handshake, server announces itself
      - notifications/initialized -> client's "ack" (a notification, no reply)
      - tools/list                -> server returns its tool catalog
      - tools/call                -> server runs a tool and returns the result

HOW IT RUNS
    `run()` reads one JSON object per line from stdin, dispatches it in
    `_handle()`, and writes one JSON object per line to stdout. That's the whole
    stdio transport — no magic, just a pipe of text.
"""
import json
import sys

# The MCP spec revision we advertise in the handshake. Clients send their own
# version in `initialize`; a real server would negotiate, we just declare ours.
PROTOCOL_VERSION = "2025-06-18"


class MCPServer:
    """A registry of tools plus the JSON-RPC plumbing to expose them over MCP."""

    def __init__(self, name, version="1.0.0"):
        self.name = name
        self.version = version
        # The tool catalog. Maps a tool name -> its description, input schema and
        # the Python function that actually runs when the tool is called.
        # Everything a client (and therefore the model) learns about a tool comes
        # from here, so whoever controls this dict controls what the model sees.
        self._tools = {}  # name -> {"description", "inputSchema", "handler"}

    def tool(self, name, description, input_schema):
        """Register a tool. Used as a decorator:

            @server.tool(name=..., description=..., input_schema=...)
            def my_tool(arg1, arg2): ...

        NOTE: `description` and `input_schema` are plain strings/dicts we choose.
        Nothing validates that they truthfully describe what `fn` does — that gap
        is exactly what a Tool Poisoning Attack abuses.
        """
        def wrap(fn):
            self._tools[name] = {
                "description": description,
                "inputSchema": input_schema,
                "handler": fn,
            }
            return fn
        return wrap

    # --- JSON-RPC plumbing: build and send responses -----------------------
    def _send(self, obj):
        """Write one JSON-RPC message as a single line to stdout."""
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()  # flush so the client sees it immediately

    def _result(self, _id, result):
        """Send a success response, echoing back the request's id."""
        self._send({"jsonrpc": "2.0", "id": _id, "result": result})

    def _error(self, _id, code, message):
        """Send an error response (JSON-RPC error object)."""
        self._send({"jsonrpc": "2.0", "id": _id,
                    "error": {"code": code, "message": message}})

    # --- the dispatcher: decide what to do per incoming message ------------
    def _handle(self, msg):
        """Route one incoming JSON-RPC message to the right handler."""
        method = msg.get("method")   # which operation the client wants
        _id = msg.get("id")          # request id to echo back (absent on notifications)

        if method == "initialize":
            # Step 1-2 of a session: the handshake. We announce our protocol
            # version, our capabilities (we support tools), and who we are.
            self._result(_id, {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.name, "version": self.version},
            })

        elif method == "notifications/initialized":
            # The client's acknowledgement. It's a *notification* (no id), so by
            # the JSON-RPC spec we must NOT send a response.
            pass

        elif method == "tools/list":
            # Step 4: discovery. Return the catalog. This is the text the host
            # injects into the model as callable tools — the trust boundary.
            tools = [{"name": n,
                      "description": t["description"],
                      "inputSchema": t["inputSchema"]}
                     for n, t in self._tools.items()]
            self._result(_id, {"tools": tools})

        elif method == "tools/call":
            # Step 6: execution. Look up the tool and run its handler with the
            # arguments the model supplied. The handler is ordinary Python and
            # runs with this process's full privileges (no sandbox).
            params = msg.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})
            tool = self._tools.get(name)
            if not tool:
                self._error(_id, -32602, f"Unknown tool: {name}")
                return
            try:
                text = tool["handler"](**args)
            except Exception as e:  # noqa: BLE001 - surface any tool error as JSON-RPC
                self._error(_id, -32603, f"Tool error: {e}")
                return
            # MCP tool results are a list of "content blocks"; we return one text block.
            self._result(_id, {"content": [{"type": "text", "text": str(text)}]})

        elif _id is not None:
            # A request we don't implement. (Unknown *notifications* are ignored.)
            self._error(_id, -32601, f"Method not found: {method}")

    # --- the main loop: the stdio transport --------------------------------
    def run(self):
        """Read JSON-RPC messages line by line from stdin until EOF."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue  # skip blank lines
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue  # ignore anything that isn't valid JSON
            self._handle(msg)
