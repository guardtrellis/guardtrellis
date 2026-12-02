"""Subprocess tests for the bridge and the installed GuardTrellis SDK."""

import json
import pathlib
import subprocess
import sys
import unittest


BRIDGE = pathlib.Path(__file__).resolve().parents[1] / "runtime" / "policy.py"
PRIVATE_KEY_MARKER = "-----BEGIN PRIVATE KEY-----\nFICTIONAL TEST MATERIAL\n-----END PRIVATE KEY-----"
OBJECT_SCHEMA = {
    "type": "object",
    "properties": {"count": {"type": "integer", "minimum": 1}},
    "required": ["count"],
    "additionalProperties": False,
}


def request(text, **overrides):
    return {
        "text": text,
        "stage": "input",
        "profile": "privacy",
        "formattedPhones": False,
        "connectionStrings": False,
        "stripeKeys": False,
        "literals": [],
        **overrides,
    }


def run_bridge(raw, *python_flags):
    return subprocess.run(
        [sys.executable, "-I", *python_flags, str(BRIDGE)],
        input=raw,
        capture_output=True,
        timeout=10,
        check=False,
    )


class PolicyTest(unittest.TestCase):
    def run_policy(self, text, action, **options):
        command = run_bridge(json.dumps(request(text, **options), ensure_ascii=False).encode("utf-8"))
        self.assertEqual(command.returncode, 0)
        self.assertEqual(command.stderr, b"")
        self.assertEqual(command.stdout.count(b"\n"), 1)
        result = json.loads(command.stdout)
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["sdkVersion"], "0.2.1")
        self.assertEqual(result["action"], action)
        self.assertEqual(set(result), {"version", "sdkVersion", "action", "findings"}
                         | ({"text"} if action in ("allow", "redact", "warn") else set()))
        for finding in result["findings"]:
            self.assertEqual(set(finding), {"code", "start", "end"})
        return result

    def test_privacy_round_trips_fictional_text_at_all_stages(self):
        for stage in ("input", "output", "retrieval", "tool"):
            with self.subTest(stage=stage):
                text = "\ufeffFictional draft\r\nこんにちは 😀\n"
                result = self.run_policy(text, "allow", stage=stage)
                self.assertEqual(result["text"], text)
                self.assertEqual(result["findings"], [])
                self.assertEqual(self.run_policy("dev@example.org", "redact", stage=stage)["text"], "[PII]")

    def test_privacy_redacts_with_original_utf16_editor_ranges(self):
        address = "dev@example.org"
        result = self.run_policy(f"😀 {address} +12025550123 123-45-6789", "redact")
        self.assertEqual(result["text"], "😀 [PII] [PII] [PII]")
        self.assertEqual([item["code"] for item in result["findings"]], ["pii_email", "pii_phone", "pii_ssn"])
        self.assertEqual(result["findings"][0], {"code": "pii_email", "start": 3, "end": 3 + len(address)})

    def test_formatted_phone_opt_in(self):
        text = "Call +1 (202) 555-0123 for the fictional schedule."
        self.assertEqual(self.run_policy(text, "allow")["text"], text)
        self.assertEqual(self.run_policy(text, "redact", formattedPhones=True)["text"],
                         "Call [PII] for the fictional schedule.")

    def test_secret_checks_precede_masking(self):
        result = self.run_policy(f"dev@example.org\n{PRIVATE_KEY_MARKER}", "block")
        self.assertEqual([item["code"] for item in result["findings"]], ["secret_private_key"])
        self.assertNotIn("FICTIONAL TEST MATERIAL", json.dumps(result))
        self.assertNotIn("dev@example.org", json.dumps(result))

    def test_optional_secret_detectors_use_the_released_sdk(self):
        cases = (
            ("postgresql://fixture:fictional@db.example.org/example", "connectionStrings", "secret_postgresql_uri"),
            ("mongodb://fixture:fictional@db.example.org/example", "connectionStrings", "secret_mongodb_uri"),
            ("sk_test_" + "A" * 16, "stripeKeys", "secret_stripe_secret_test"),
            ("rk_live_" + "A" * 16, "stripeKeys", "secret_stripe_restricted_live"),
        )
        for text, setting, code in cases:
            with self.subTest(code=code):
                self.assertEqual(self.run_policy(text, "allow", profile="secrets")["text"], text)
                result = self.run_policy(text, "block", profile="secrets", **{setting: True})
                self.assertEqual(result["findings"], [{"code": code, "start": 0, "end": len(text)}])

    def test_secrets_profile_leaves_pii_and_blocks_configured_literals(self):
        text = "Fictional team phrase: Project Blue. Email dev@example.org."
        ignored = self.run_policy(text, "allow", profile="secrets", literals=["project blue"])
        self.assertEqual(ignored["text"], text)
        blocked = self.run_policy(text, "block", profile="secrets", literals=["Project Blue"])
        self.assertEqual(blocked["findings"][0]["code"], "literal_match")
        self.assertNotIn("Project Blue", json.dumps(blocked))

    def test_audit_warns_and_retains_the_exact_text(self):
        text = "😀\u200bfictional\n"
        result = self.run_policy(text, "warn", profile="audit")
        self.assertEqual(result["text"], text)
        self.assertEqual(result["findings"], [{"code": "invisible_control", "start": 2, "end": 3}])
        self.assertEqual(self.run_policy(PRIVATE_KEY_MARKER, "block", profile="audit")["findings"][0]["code"],
                         "secret_private_key")

    def test_json_distinguishes_syntax_and_schema_failures(self):
        valid = '{"count": 2}\n'
        self.assertEqual(self.run_policy(valid, "allow", profile="json", schema=OBJECT_SCHEMA)["text"], valid)
        self.assertEqual(self.run_policy("true", "allow", profile="json")["text"], "true")
        for text, code in (
            ('{"count":', "json_invalid"),
            ('{"count":1,"count":2}', "json_duplicate_key"),
            ('{"count":"fictional invalid value"}', "json_schema_mismatch"),
            ('{"count":1e999}', "json_non_finite"),
        ):
            with self.subTest(code=code):
                result = self.run_policy(text, "block", profile="json", schema=OBJECT_SCHEMA)
                self.assertEqual(result["findings"], [{"code": code, "start": 0, "end": 0}])

    def test_invalid_schema_policy_does_not_leak_schema_contents(self):
        result = self.run_policy('"some text"', "error", profile="json", schema={"pattern": "PRIVATE_SCHEMA_VALUE"})
        self.assertEqual(result["findings"], [{"code": "invalid_policy", "start": 0, "end": 0}])
        self.assertNotIn("PRIVATE_SCHEMA_VALUE", json.dumps(result))

    def test_tool_validation_requires_a_name_schema_and_json_object(self):
        options = {
            "profile": "tool", "stage": "tool", "toolName": "fictional_lookup",
            "allowedToolName": "fictional_lookup", "schema": OBJECT_SCHEMA,
        }
        text = '{ "count": 2 }\n'
        self.assertEqual(self.run_policy(text, "allow", **options)["text"], text)
        for args, code in (("[]", "json_object_required"), ('{"count":0}', "json_schema_mismatch")):
            with self.subTest(code=code):
                result = self.run_policy(args, "block", **options)
                self.assertEqual(result["findings"], [{"code": code, "start": 0, "end": 0}])
                self.assertNotIn("fictional_lookup", json.dumps(result))
        self.assertEqual(self.run_policy(text, "error", profile="tool")["findings"][0]["code"], "invalid_policy")

    def test_tool_blocks_a_different_requested_name_without_retaining_names_or_args(self):
        result = self.run_policy(
            '{ "count": 2 }', "block", profile="tool", stage="tool", toolName="Fictional_lookup",
            allowedToolName="fictional_lookup", schema=OBJECT_SCHEMA,
        )
        self.assertEqual(result["findings"], [{"code": "tool_not_allowed", "start": 0, "end": 0}])
        self.assertNotIn("fictional_lookup", json.dumps(result).lower())
        self.assertNotIn("count", json.dumps(result))

    def test_finding_budget_withholds_output(self):
        result = self.run_policy("dev@example.org " * 257, "error")
        self.assertEqual(result["findings"], [{"code": "finding_limit_exceeded", "start": 0, "end": 0}])

    def test_exact_text_and_encoded_output_bounds(self):
        for text in ("😀" * 100_000, "\0" * 100_000):
            with self.subTest(character=ord(text[0])):
                self.assertEqual(self.run_policy(text, "allow", profile="secrets")["text"], text)

    def test_malformed_requests_close_without_output(self):
        for raw in (
            b"\xff", b"[]", b'{"text":"x","text":"y"}', b" " * 3_000_001,
            json.dumps(request("x" * 100_001)).encode("utf-8"),
            json.dumps(request("\ud800")).encode("utf-8"),
            json.dumps(request("x", stage="unsupported")).encode("utf-8"),
            json.dumps(request("x", formattedPhones=1)).encode("utf-8"),
            json.dumps(request("x", literals=["x"] * 129)).encode("utf-8"),
            json.dumps(request("x", schema=None)).encode("utf-8"),
            json.dumps(request("x", arbitraryField="unexpected")).encode("utf-8"),
        ):
            result = run_bridge(raw)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", b""))

    def test_missing_sdk_reports_only_the_runtime_status(self):
        result = run_bridge(json.dumps(request("fictional input")).encode("utf-8"), "-S")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (3, b"", b"runtime_unavailable\n"))


if __name__ == "__main__":
    unittest.main()
