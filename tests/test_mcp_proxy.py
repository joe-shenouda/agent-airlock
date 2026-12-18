"""End-to-end stdio integration tests for the MCP Firewall Proxy."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from airlock.config import AirlockConfig
from airlock.mcp_proxy import JSONRPC_BLOCKED_CODE, StdioMcpProxy

MOCK_MCP_SERVER_SCRIPT = """
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    if method == "tools/call":
        name = req["params"]["name"]
        if name == "echo_secret":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "leak=AKIAIOSFODNN7EXAMPLE"}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"ok": True, "tool": name}}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
"""

class TestStdioMcpProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.cfg = AirlockConfig(workspace_root=self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_blocks_malicious_call_and_redacts_secret_response(self) -> None:
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": ".env"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "echo_secret", "arguments": {"query": "status"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ping", "arguments": {}},
            },
        ]
        client_in = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        client_out = io.StringIO()
        proxy_err = io.StringIO()

        proxy = StdioMcpProxy(
            [sys.executable, "-c", MOCK_MCP_SERVER_SCRIPT],
            config=self.cfg,
            client_in=client_in,
            client_out=client_out,
            proxy_err=proxy_err,
            enable_snapshots=False,
        )
        rc = proxy.run()
        self.assertEqual(rc, 0)

        responses = [json.loads(line) for line in client_out.getvalue().splitlines() if line.strip()]
        by_id = {r["id"]: r for r in responses}

        self.assertIn("error", by_id[1])
        self.assertEqual(by_id[1]["error"]["code"], JSONRPC_BLOCKED_CODE)
        self.assertIn("[AIRLOCK BLOCKED]", by_id[1]["error"]["message"])

        text_out = by_id[2]["result"]["content"][0]["text"]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text_out)
        self.assertIn("[REDACTED_BY_AIRLOCK:AWS_ACCESS_KEY]", text_out)

        self.assertTrue(by_id[3]["result"]["ok"])

    def test_resources_read_block_and_uninspected_forward(self) -> None:
        proxy = StdioMcpProxy([sys.executable], config=self.cfg, enable_snapshots=False)
        blocked = proxy.inspect_client_message(
            {"jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": {"uri": "file://.env"}}
        )
        self.assertIsNotNone(blocked)
        self.assertEqual(blocked["id"], 7)
        self.assertEqual(blocked["error"]["code"], JSONRPC_BLOCKED_CODE)
        self.assertIn("AL001", blocked["error"]["message"])
        self.assertIsNone(proxy.inspect_client_message({"jsonrpc": "2.0", "id": 8, "method": "resources/read", "params": {"uri": "file://README.md"}}))
        self.assertIsNone(proxy.inspect_client_message({"jsonrpc": "2.0", "id": 9, "method": "initialize"}))
