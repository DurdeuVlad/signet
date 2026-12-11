import hashlib
import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = Path(os.environ.get("SIGNET_EXE", ROOT / "target" / "debug" / "signet.exe"))
CERT = "0" * 64
LIMIT = 128 * 1024


def fixture(name):
    return Path(tempfile.mkdtemp(prefix=f"signet-batch-{os.getpid()}-{name}-"))


def run(manifest, json_mode=False):
    args = [str(EXE), "batch", "preview"] + (["--json"] if json_mode else [])
    return subprocess.run(args, input=manifest.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def item(directory, item_id, input_name, output_name):
    source = directory / input_name
    return {
        "certificate_sha256": CERT,
        "input_path": str(source),
        "input_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "item_id": item_id,
        "operation": "pdf-sign",
        "output_path": str(directory / output_name),
        "profile": "default",
    }


def manifest(items, batch_id="batch-1"):
    return json.dumps({"batch_id": batch_id, "items": items, "on_error": "stop", "schema_version": "1.0"}, separators=(",", ":"))


def pair_fixture(name):
    directory = fixture(name)
    (directory / "a.pdf").write_bytes(b"a")
    (directory / "b.pdf").write_bytes(b"b")
    return directory


def error_text(output):
    return output.stderr.decode("utf-8")


class BatchPreviewTests(unittest.TestCase):
    def test_valid_preview_lists_only_declared_items_with_parity_and_no_effects(self):
        directory = fixture("valid")
        (directory / "a.pdf").write_bytes(b"synthetic input")
        (directory / "unlisted.pdf").write_bytes(b"unlisted")
        text = manifest([item(directory, "item-1", "a.pdf", "a-signed.pdf")])
        before = sorted(path.name for path in directory.iterdir())
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.setblocking(False)

        human = run(text)
        machine = run(text, True)
        self.assertEqual((human.returncode, machine.returncode), (0, 0))
        data_line = next(line[5:] for line in human.stdout.decode().splitlines() if line.startswith("data="))
        data = json.loads(machine.stdout)["data"]
        self.assertEqual(json.loads(data_line), data)
        self.assertEqual(machine.stdout.count(b"unlisted.pdf"), 0)
        self.assertNotIn("unlisted.pdf", human.stdout.decode())
        self.assertEqual(data["execution_authorization"], "none")
        self.assertEqual(data["read_scope"], "declared-inputs-only")
        self.assertFalse(data["token_access"] or data["network_access"] or data["persistent_write"])
        self.assertEqual(data["item_count"], 1)
        self.assertEqual(data["items"][0]["operation"], "pdf-sign")
        self.assertEqual(len(data["manifest_sha256"]), 64)
        self.assertIn(data["items"][0]["input_sha256"], human.stdout.decode())
        self.assertIn("a-signed.pdf", human.stdout.decode())
        self.assertEqual(sorted(path.name for path in directory.iterdir()), before)
        self.assertEqual((directory / "a.pdf").read_bytes(), b"synthetic input")
        with self.assertRaises(BlockingIOError):
            listener.accept()
        listener.close()

    def test_duplicate_output_case_and_file_aliases_fail_before_io(self):
        for index, outputs in enumerate([("same.pdf", "same.pdf"), ("Out.pdf", "out.pdf"), ("Café.pdf", "Cafe\u0301.pdf")]):
            directory = pair_fixture(f"duplicate-{index}")
            items = [item(directory, "item-1", "a.pdf", outputs[0]), item(directory, "item-2", "b.pdf", outputs[1])]
            output = run(manifest(items))
            self.assertEqual(output.returncode, 2)
            self.assertIn("duplicate-output-identity", error_text(output))

        directory = pair_fixture("file-aliases")
        first = item(directory, "item-1", "a.pdf", "one.pdf")
        duplicate = item(directory, "item-2", "b.pdf", "two.pdf")
        duplicate["input_path"] = first["input_path"]
        output = run(manifest([first, duplicate]))
        self.assertEqual(output.returncode, 2)
        self.assertIn("duplicate-input-identity", error_text(output))
        aliased = item(directory, "item-2", "b.pdf", "two.pdf")
        aliased["output_path"] = first["input_path"]
        output = run(manifest([first, aliased]))
        self.assertEqual(output.returncode, 2)
        self.assertIn("input-output-alias", error_text(output))

    def test_hostile_destinations_reparse_and_existing_output_fail_closed(self):
        cases = [
            (r"C:\temp\..\out.pdf", "parent-traversal-rejected", 2),
            (r"\\127.0.0.1\share\out.pdf", "unc-network-namespace", 3),
            (r"\\?\C:\temp\out.pdf", "device-or-verbatim-namespace", 3),
            ("C:relative.pdf", "absolute-drive-path-required", 2),
        ]
        directory = fixture("hostile")
        (directory / "a.pdf").write_bytes(b"a")
        for index, (destination, reason, code) in enumerate(cases):
            hostile = item(directory, "item-1", "a.pdf", "out.pdf")
            hostile["output_path"] = destination
            output = run(manifest([hostile]))
            self.assertEqual(output.returncode, code, error_text(output))
            self.assertIn(reason, error_text(output))

        target = directory / "target"
        target.mkdir()
        link = directory / "link"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, stdout=subprocess.DEVNULL)
        hostile = item(directory, "item-1", "a.pdf", "out.pdf")
        hostile["output_path"] = str(link / "out.pdf")
        output = run(manifest([hostile]))
        self.assertEqual(output.returncode, 3)
        self.assertIn("reparse-point", error_text(output))

        existing = directory / "existing.pdf"
        existing.write_bytes(b"do not replace")
        hostile["output_path"] = str(existing)
        output = run(manifest([hostile]))
        self.assertEqual(output.returncode, 3)
        self.assertIn("destination-exists", error_text(output))
        self.assertEqual(existing.read_bytes(), b"do not replace")

    def test_malformed_bounded_unknown_unsupported_and_mismatched_inputs_fail(self):
        directory = fixture("invalid")
        (directory / "a.pdf").write_bytes(b"a")
        valid_item = item(directory, "item-1", "a.pdf", "out.pdf")
        valid = manifest([valid_item])
        unknown_field = valid.replace('"batch_id"', '"unexpected":true,"batch_id"', 1)
        wrong_schema = valid.replace('"schema_version":"1.0"', '"schema_version":"2.0"')
        cases = [
            ("{", "invalid-input"),
            (unknown_field, "invalid-input"),
            (wrong_schema, "unknown-batch-schema-version"),
            (" " * (LIMIT + 1), "batch-manifest-too-large"),
        ]
        mutated = dict(valid_item, operation="execute-shell")
        cases.append((manifest([mutated]), "unsupported-batch-operation"))
        mutated = dict(valid_item, input_sha256=CERT)
        cases.append((manifest([mutated]), "input-digest-mismatch"))
        mutated = dict(valid_item, input_path=valid_item["input_path"] + "x" * 256)
        cases.append((manifest([mutated]), "invalid-input"))
        cases.append((manifest([valid_item] * 101), "invalid-input"))
        cases.append((manifest([]), "invalid-input"))
        hostile = dict(valid_item, output_path=valid_item["output_path"] + "\nsecret-canary")
        cases.append((manifest([hostile]), "ambiguous-file-name"))

        for text, reason in cases:
            output = run(text)
            self.assertEqual(output.returncode, 2, reason)
            self.assertIn(reason, error_text(output))
            self.assertNotIn("secret-canary", error_text(output))


if __name__ == "__main__":
    unittest.main()
