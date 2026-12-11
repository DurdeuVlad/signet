import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = Path(os.environ.get("SIGNET_EXE", ROOT / "target" / "debug" / "signet.exe"))
PROTOCOL = "2026-07-28"
MAX_MESSAGE = 1024 * 1024
TOOL = "signet_describe_contracts"


def request(request_id, method, extra=None):
    params = {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL,
            "io.modelcontextprotocol/clientInfo": {
                "name": "synthetic-secret-marker",
                "version": "0.0",
            },
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    }
    params.update(extra or {})
    frame = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    return json.dumps(frame, separators=(",", ":")) + "\n"


def run_server(data, cwd=None):
    process = subprocess.Popen(
        [str(EXE), "mcp", "serve", "--stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
    )
    stdout, stderr = process.communicate(data)
    return process.returncode, stdout, stderr


def responses(stdout):
    frames = []
    for line in stdout.decode("utf-8").splitlines():
        frame = json.loads(line)
        assert frame["jsonrpc"] == "2.0"
        assert ("result" in frame) != ("error" in frame)
        frames.append(frame)
    return frames


class McpStdioTests(unittest.TestCase):
    def test_discovery_resources_static_tool_stdout_purity_and_no_writes(self):
        with tempfile.TemporaryDirectory(prefix="signet-mcp-") as directory:
            data = "".join([
                request("discover", "server/discover"),
                request("tools", "tools/list"),
                request("resources", "resources/list"),
                request("read", "resources/read", {"uri": "signet://skills/mcp"}),
                request("call", "tools/call", {"name": TOOL, "arguments": {}}),
            ]).encode()
            code, stdout, stderr = run_server(data, cwd=directory)
            self.assertEqual((code, stderr, list(Path(directory).iterdir())), (0, b"", []))

        self.assertNotIn(b"synthetic-secret-marker", stdout)
        frames = responses(stdout)
        self.assertEqual(len(frames), 5)
        discovery = frames[0]["result"]
        self.assertEqual(discovery["resultType"], "complete")
        self.assertEqual(discovery["supportedVersions"], [PROTOCOL])
        self.assertEqual(discovery["capabilities"], {"tools": {}, "resources": {}})

        tool = frames[1]["result"]["tools"][0]
        self.assertEqual(tool["name"], TOOL)
        self.assertEqual(tool["inputSchema"]["type"], "object")
        self.assertIs(tool["inputSchema"]["additionalProperties"], False)
        self.assertIs(tool["annotations"]["readOnlyHint"], True)
        self.assertIn("no token, network, credential", tool["description"])

        resources = frames[2]["result"]["resources"]
        self.assertEqual(len(resources), 2)
        self.assertEqual([resource["uri"] for resource in resources], ["signet://skills/mcp", "signet://skills/cli-results"])
        self.assertEqual(resources[0]["mimeType"], "text/markdown")
        content = frames[3]["result"]["contents"][0]
        self.assertEqual(content["uri"], "signet://skills/mcp")
        self.assertEqual(content["text"], (ROOT / "docs" / "mcp-discovery.md").read_bytes().decode("utf-8"))
        self.assertIn("CLI-only operations are inspect-path, file-hash, pdf-parse-check, pdf-inspect, document-preview, pdf-verify-integrity, pdf-sign-preview, batch-preview, token-list, identity-list, identity-setup, doctor-preview, and plan-validate", frames[4]["result"]["content"][0]["text"])
        self.assertIs(frames[4]["result"]["isError"], False)

    def test_malformed_batch_wrong_version_method_and_params_fail_closed(self):
        wrong_version = request("wrong-version", "tools/list").replace(PROTOCOL, "2025-11-25")
        data = "".join([
            "{bad json\n",
            "[]\n",
            '{"jsonrpc":"2.0","id":"legacy","method":"initialize","params":{}}\n',
            '{"jsonrpc":"2.0","id":"missing-meta","method":"tools/list","params":{}}\n',
            request("unknown", "unknown/method"),
            wrong_version,
            request("missing-resource", "resources/read", {"uri": "signet://missing"}),
            request("bad-call", "tools/call", {"name": TOOL, "arguments": {"unexpected": True}}),
            request("valid-after-errors", "server/discover"),
        ]).encode()
        code, stdout, stderr = run_server(data)
        self.assertEqual((code, stderr), (0, b""))
        frames = responses(stdout)
        self.assertEqual(len(frames), 9)
        for index, error_code in [(0, -32700), (1, -32600), (4, -32601), (5, -32022)]:
            self.assertEqual(frames[index]["error"]["code"], error_code)
        reasons = {
            2: "legacy-initialize-unsupported",
            3: "missing-or-invalid-request-meta",
            6: "resource-not-found",
            7: "invalid-tool-arguments",
        }
        for index, expected in reasons.items():
            self.assertEqual(frames[index]["error"]["data"]["reason"], expected)
        self.assertEqual(frames[5]["error"]["data"]["supported"], [PROTOCOL])
        self.assertEqual(frames[5]["error"]["data"]["requested"], "2025-11-25")
        self.assertEqual(frames[8]["result"]["resultType"], "complete")

    def test_unsafe_requested_protocol_version_is_redacted(self):
        marker = "synthetic-credential-canary-b52c"
        data = request("bad-version", "tools/list").replace(PROTOCOL, marker).encode()
        code, stdout, stderr = run_server(data)
        self.assertEqual((code, stderr), (0, b""))
        error = responses(stdout)[0]["error"]
        self.assertEqual(error["code"], -32022)
        self.assertEqual(error["data"]["requested"], "redacted-version")
        self.assertNotIn(marker.encode(), stdout)

    def test_eof_partial_frame_and_exact_message_limit(self):
        code, stdout, stderr = run_server(b"")
        self.assertEqual((code, stdout, stderr), (0, b"", b""))

        partial = request("partial", "server/discover")[:-1].encode()
        code, stdout, stderr = run_server(partial)
        self.assertEqual((code, stderr), (2, b""))
        partial_frames = responses(stdout)
        self.assertEqual(len(partial_frames), 1)
        self.assertEqual(partial_frames[0]["error"]["data"]["reason"], "unterminated-message")

        empty_id = request("", "server/discover")[:-1]
        padding = MAX_MESSAGE - len(empty_id.encode())
        payload = request("x" * padding, "server/discover")[:-1]
        self.assertEqual(len(payload.encode()), MAX_MESSAGE)
        code, stdout, stderr = run_server((payload + "\n").encode())
        self.assertEqual((code, stderr), (0, b""))
        self.assertEqual(responses(stdout)[0]["result"]["resultType"], "complete")

        code, stdout, stderr = run_server((payload + "x\n").encode())
        self.assertEqual((code, stderr), (2, b""))
        limited = responses(stdout)
        self.assertEqual(len(limited), 1)
        self.assertIsNone(limited[0]["id"])
        self.assertEqual(limited[0]["error"]["data"]["reason"], "message-exceeds-1048576-bytes")
        self.assertLess(len(stdout), 4096)


if __name__ == "__main__":
    unittest.main()
