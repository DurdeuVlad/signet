import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = Path(os.environ.get("SIGNET_EXE", ROOT / "target" / "debug" / "signet.exe"))


def cert(hex_der, key_id=None):
    return {"type": "x509", "der_hex": hex_der, "issuer": "Synthetic Issuer",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "key_usage": ["digital-signature"], "extended_usage": ["client-authentication"],
            "key_id": key_id}


def token(label, serial, access, certs=(), key_ids=()):
    return {"label": label, "manufacturer": "Synthetic Manufacturer", "model": "Synthetic Model",
            "serial": serial, "certificate_access": access,
            "certificates": list(certs), "key_ids": list(key_ids)}


def write_tokens(directory, tokens):
    path = Path(directory) / "tokens.json"
    path.write_text(json.dumps({"schema_version": "1.0", "tokens": tokens}, separators=(",", ":")), encoding="utf-8")
    return path


def run_token(path=None, json_mode=True, cwd=None):
    command = [str(EXE), "token", "list"]
    if json_mode:
        command.append("--json")
    if path is not None:
        command.extend(["--fixture", str(path)])
    return subprocess.run(command, capture_output=True, text=True, cwd=cwd)


class TokenDiscoveryTests(unittest.TestCase):
    def test_missing_unique_and_duplicate_labels_are_distinct(self):
        with tempfile.TemporaryDirectory(prefix="signet-token-k01-") as directory:
            path = write_tokens(directory, [])
            missing = run_token(path, json_mode=False)
            self.assertEqual(missing.returncode, 5)
            self.assertIn("token-not-found", missing.stderr)

            write_tokens(directory, [token("Alpha", "serial-a", "public")])
            unique = run_token(path, json_mode=False)
            self.assertEqual(unique.returncode, 0, unique.stderr)
            self.assertIn('"discovery_state":"unique"', unique.stdout)

            write_tokens(directory, [token("Alpha", "serial-a", "public"), token("Alpha", "serial-b", "public")])
            ambiguous = run_token(path, json_mode=False)
            self.assertEqual(ambiguous.returncode, 5)
            self.assertIn("token-ambiguous", ambiguous.stderr)
            self.assertNotIn("serial-a", ambiguous.stderr)

    def test_public_metadata_has_no_login_or_secret_material(self):
        der = "3003020101"
        key_id = "synthetic-key-id-canary"
        serial = "synthetic-serial-canary"
        with tempfile.TemporaryDirectory(prefix="signet-token-metadata-") as directory:
            record = token("Synthetic Token", serial, "public",
                           [cert(der, key_id), cert("3003020102", "other-key")], [key_id])
            path = write_tokens(directory, [record])
            first = run_token(path)
            second = run_token(path)
            self.assertEqual((first.returncode, first.stderr), (0, ""))
            self.assertEqual((second.returncode, second.stderr), (0, ""))
            envelope = json.loads(first.stdout)
            data = envelope["data"]
            self.assertEqual((data["discovery_state"], data["login_used"]), ("unique", False))
            token_data = data["tokens"][0]
            self.assertEqual(token_data["selector"], json.loads(second.stdout)["data"]["tokens"][0]["selector"])
            self.assertEqual(len(token_data["selector"]), 64)

            certificates = token_data["certificates"]
            self.assertEqual(certificates[0]["fingerprint"], hashlib.sha256(bytes.fromhex(der)).hexdigest())
            self.assertEqual(certificates[0]["issuer"], "Synthetic Issuer")
            self.assertEqual(certificates[0]["key_usage"], ["digital-signature"])
            self.assertEqual(certificates[0]["extended_usage"], ["client-authentication"])
            self.assertEqual(certificates[0]["key_capability"], "present")
            self.assertEqual(certificates[1]["key_capability"], "absent")
            self.assertIn("fixture-backed-discovery-not-live-token", envelope["warnings"])
            for forbidden in (serial, key_id, der, str(path)):
                self.assertNotIn(forbidden, first.stdout)

    def test_unsupported_access_and_duplicate_certificates_stay_token_bound(self):
        same = "3003020103"
        with tempfile.TemporaryDirectory(prefix="signet-token-k02-") as directory:
            records = [
                token("Closed", "serial-c", "login-required"),
                token("MissingId", "serial-m", "public", [cert(same)]),
                token("DuplicateId", "serial-d", "public", [cert(same, "duplicate-key")], ["duplicate-key", "duplicate-key"]),
            ]
            path = write_tokens(directory, records)
            before = sorted(os.listdir(directory))
            output = run_token(path, cwd=directory)
            self.assertEqual((output.returncode, output.stderr), (0, ""))
            self.assertEqual(sorted(os.listdir(directory)), before)

            data = json.loads(output.stdout)["data"]
            tokens = data["tokens"]
            self.assertEqual(data["discovery_state"], "multiple")
            self.assertEqual(tokens[0]["certificate_state"], "login-required")
            self.assertEqual(tokens[0]["certificates"], [])
            first, second = tokens[1]["certificates"][0], tokens[2]["certificates"][0]
            self.assertEqual(first["fingerprint"], second["fingerprint"])
            self.assertNotEqual(tokens[1]["selector"], tokens[2]["selector"])
            self.assertEqual((first["key_capability"], second["key_capability"]), ("unknown", "unknown"))
            self.assertFalse(data["login_used"])

    def test_exact_fixture_size_boundary(self):
        with tempfile.TemporaryDirectory(prefix="signet-token-limit-") as directory:
            path = Path(directory) / "tokens.json"
            base = json.dumps({"schema_version": "1.0", "tokens": [token("Alpha", "serial-a", "public")]}, separators=(",", ":"))
            path.write_text(base + " " * (64 * 1024 - len(base)), encoding="utf-8")
            exact = run_token(path)
            self.assertEqual(exact.returncode, 0, exact.stderr)
            path.write_text(base + " " * (64 * 1024 + 1 - len(base)), encoding="utf-8")
            oversized = run_token(path)
            self.assertEqual(oversized.returncode, 2)
            self.assertIn("token-fixture-invalid", oversized.stdout)

    def test_hostile_fields_output_redaction_and_live_unsupported_state(self):
        with tempfile.TemporaryDirectory(prefix="signet-token-hostile-") as directory:
            bad = token("Alpha", "serial-a", "public")
            bad["private_key_pem"] = "synthetic-private-key-canary"
            path = write_tokens(directory, [bad])
            invalid = run_token(path)
            self.assertEqual(invalid.returncode, 2)
            combined = invalid.stdout + invalid.stderr
            self.assertIn("token-fixture-invalid", combined)
            self.assertNotIn("synthetic-private-key-canary", combined)
            self.assertNotIn(str(path), combined)

            hostile = token("bad\nlabel", "serial-h", "public")
            path = write_tokens(directory, [hostile])
            redacted = run_token(path)
            self.assertEqual(redacted.returncode, 0, redacted.stderr)
            self.assertEqual(json.loads(redacted.stdout)["data"]["tokens"][0]["label"], "[redacted]")

            malformed_hex = token("BadHex", "serial-x", "public", [cert("zz")])
            path = write_tokens(directory, [malformed_hex])
            invalid_hex = run_token(path)
            self.assertEqual(invalid_hex.returncode, 2)
            self.assertIn("token-fixture-invalid", invalid_hex.stdout)

        live = run_token()
        self.assertEqual(live.returncode, 6)
        self.assertIn("live-token-discovery-unsupported", live.stdout)


if __name__ == "__main__":
    unittest.main()
