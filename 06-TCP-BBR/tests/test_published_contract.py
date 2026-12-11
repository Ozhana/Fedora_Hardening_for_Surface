#!/usr/bin/env python3
"""Non-root, non-mutating publication checks for archived AEGIS TCP-BBR rc2.

No live sysctl modification, modprobe loading, file installation or rollback.
The original comprehensive development tests from the historical ZIP are not
reproduced here, because their exact bytes were unavailable for this release.
"""
import hashlib
import pathlib
import re
import subprocess
import tempfile
import unittest

BASE = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = BASE / "aegis-net-bbr.sh"
EXPECTED_SOURCE = "876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91"


def run_bash(source: str, *args: str, input_text: str | None = None):
    # Only source the script and call a named pure text parser.
    return subprocess.run(
        ["/usr/bin/bash", "-p", "-c", source, "aegis-test", str(SCRIPT), *args],
        input=input_text, text=True, capture_output=True, timeout=15,
        check=False,
    )


class SourceSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = SCRIPT.read_text(encoding="utf-8")

    def test_source_identity(self):
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), EXPECTED_SOURCE)
        self.assertIn("VERSION=0.3.1-rc2", self.code)

    def test_bash_parser_only(self):
        result = subprocess.run(["/usr/bin/bash", "-n", str(SCRIPT)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_help_has_no_root_requirement(self):
        result = subprocess.run(["/usr/bin/bash", "-p", "--", str(SCRIPT), "--help"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("audit", "plan", "apply", "verify", "rollback", "status", "--files-only", "--approve"):
            self.assertIn(command, result.stdout)

    def test_explicit_action_dispatch_and_rollback_guard(self):
        for marker in ("status)", "rollback)", "verify)", "plan) make_plan; show_plan;;",
                       "apply) acquire_lock; make_plan; apply_plan;;",
                       'confirm ROLLBACK "$digest"',
                       "if exists \"$TX\"; then", "OPEN_TX=1", "rollback_impl"):
            self.assertIn(marker, self.code)

    def test_no_unintended_policy_managers(self):
        self.assertNotRegex(self.code, r"(?m)^\s*(?:tc\s+qdisc\s+(?:add|replace|del)|nft\s+flush\s+ruleset)")
        self.assertIn("CONF=/etc/sysctl.d/99-aegis-bbr.conf", self.code)
        self.assertIn("No network restart, benchmark, firewall or buffer-size changes.", self.code)

    def test_algorithm_canonicalization(self):
        result = run_bash('source "$1"; normal_list', input_text="reno cubic bbr reno\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "bbr cubic reno")

    def _parse_fixture(self, data: str, owned: str = "yes"):
        with tempfile.TemporaryDirectory(prefix="aegis-bbr-test-") as temp:
            file = pathlib.Path(temp) / "fixture.conf"
            file.write_text(data, encoding="utf-8")
            return run_bash('source "$1"; parse_keys "$2" "$3"', str(file), owned)

    def test_managed_sysctl_valid(self):
        result = self._parse_fixture(
            "# benign comment\nnet.core.default_qdisc = fq\n"
            "net.ipv4.tcp_congestion_control = bbr\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("net/core/default_qdisc\tfq", result.stdout)
        self.assertIn("net/ipv4/tcp_congestion_control\tbbr", result.stdout)

    def test_managed_sysctl_rejects_unrelated_key(self):
        result = self._parse_fixture("net.core.default_qdisc=fq\nkernel.printk=1\n")
        self.assertNotEqual(result.returncode, 0)

    def test_managed_sysctl_rejects_duplicate(self):
        result = self._parse_fixture("net.core.default_qdisc=fq\nnet.core.default_qdisc=fq_codel\n")
        self.assertNotEqual(result.returncode, 0)

    def test_managed_sysctl_rejects_untrusted_value(self):
        result = self._parse_fixture("net.ipv4.tcp_congestion_control = bbr; rm -rf /\n")
        self.assertNotEqual(result.returncode, 0)


class DocumentationContractTests(unittest.TestCase):
    def test_main_readme_is_two_column_html(self):
        text = (BASE / "README.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(text.count("<table>"), 20)
        self.assertEqual(text.count("<table>"), text.count("</table>"))
        self.assertEqual(text.count("<th width=\"50%\">ENGLISH 🇬🇧"),
                         text.count("<th width=\"50%\">TÜRKÇE 🇹🇷"))
        for tag in ("p", "h3"):
            for match in re.finditer(rf"<{tag}(?:\s[^>]*)?>(.*?)</{tag}>", text, re.DOTALL):
                body = re.sub(r"<code>.*?</code>", "", match.group(1), flags=re.DOTALL)
                self.assertNotIn("**", body)
                self.assertNotIn("`", body)
                self.assertNotRegex(body, r"\[[^\]]+\]\([^)]+\)")

    def test_readmes_cover_cli_and_arabic(self):
        en_tr = (BASE / "README.md").read_text(encoding="utf-8")
        arabic = (BASE / "README_AR.md").read_text(encoding="utf-8")
        for command in ("audit", "plan", "apply", "verify", "rollback", "status", "--files-only", "--approve", "--help"):
            self.assertIn(command, en_tr)
            self.assertIn(command, arabic)
        self.assertGreater(len(re.findall(r"[\u0600-\u06ff]", arabic)), 5000)
        self.assertIn("not field-tested", en_tr.lower())
        self.assertIn("لم يُجرَ اختبار", arabic)

    def test_manifest_integrity(self):
        manifest = (BASE / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(manifest), 10)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            path = BASE / rel
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_no_real_machine_addresses_in_release_text(self):
        for p in BASE.rglob("*"):
            if not p.is_file() or p.name == "SHA256SUMS":
                continue
            if p.suffix not in (".md", ".sh", ".py"):
                continue
            text = p.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"/home/[A-Za-z0-9_.-]+/")
            self.assertNotRegex(text, r"\bwlp\d+s\d+f\d+\b")
            self.assertNotRegex(text, r"\b192\.168\.1\.\d+\b")


if __name__ == "__main__":
    unittest.main(verbosity=2)
