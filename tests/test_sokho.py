import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from sokho.cli import app
from sokho.correlation import build_intelligence_graph
from sokho.modules.dorks import detect_target_type, generate_dorks
from sokho.modules.email import run_email_osint
from sokho.modules.image import run_image_metadata
from sokho.modules.phone import run_phone_osint
from sokho.reporter import build_report, export_report
from sokho.runners import _parse_sherlock_stdout, run_combined_scan, run_domain_recon
from sokho.utils import extract_emails, extract_social_links


class TestUtilsAndDorks(unittest.TestCase):
    def test_extractors(self) -> None:
        text = "Contact: Admin@Example.com or https://github.com/octocat and https://t.me/sokho_test"
        self.assertEqual(extract_emails(text), ["admin@example.com"])
        social = extract_social_links(text)
        self.assertEqual(social["github"], ["octocat"])
        self.assertEqual(social["telegram"], ["sokho_test"])

    def test_dork_auto_detection(self) -> None:
        self.assertEqual(detect_target_type("user@example.com"), "email")
        self.assertEqual(detect_target_type("1.1.1.1"), "ip")
        self.assertEqual(detect_target_type("+989121234567"), "phone")
        self.assertEqual(detect_target_type("example.com"), "domain")
        self.assertEqual(detect_target_type("octocat"), "username")

        dorks = generate_dorks("example.com")
        self.assertEqual(dorks["detected_type"], "domain")
        self.assertGreaterEqual(len(dorks["dorks"]), 5)


class TestModules(unittest.TestCase):
    def test_phone_iran_fallback(self) -> None:
        res = run_phone_osint("+989121234567", scan_social=False)
        self.assertTrue(res["valid"])
        self.assertEqual(res["e164"], "+989121234567")
        self.assertEqual(res["country"], "Iran")
        self.assertIn("MCI", res["carrier"])
        self.assertIn("whatsapp", res["messaging_links"])

    @patch("sokho.modules.email.doh_query", return_value=["10 mail.example.com."])
    @patch("sokho.modules.email._check_gravatar", return_value={"found": False, "md5": "abc", "sha256": "def"})
    @patch("sokho.modules.email._check_github_email", return_value=[])
    def test_email_osint(self, _gh, _grav, _doh) -> None:
        res = run_email_osint("test@mailinator.com")
        self.assertTrue(res["valid_syntax"])
        self.assertTrue(res["is_disposable"])
        self.assertTrue(res["dns_mail"]["has_mx"])

    def test_image_metadata_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_file = Path(tmpdir) / "sample.bin"
            sample_file.write_bytes(b"sokho-test-data")
            res = run_image_metadata(sample_file)
            self.assertTrue(res["exists"])
            self.assertEqual(res["size_bytes"], 15)
            self.assertIn("sha256", res["hashes"])


class TestCorrelationAndReporting(unittest.TestCase):
    def test_parse_sherlock_stdout(self) -> None:
        sample = (
            "[*] Checking username octocat on:\n"
            "[+] GitHub: https://github.com/octocat\n"
            "[+] GitLab: https://gitlab.com/octocat\n"
        )
        matches = _parse_sherlock_stdout(sample)
        self.assertEqual(len(matches), 2)
        self.assertEqual(matches[0]["site"], "GitHub")

    @patch("sokho.modules.domain.doh_query", return_value=["93.184.216.34"])
    @patch("sokho.modules.domain._fetch_rdap", return_value={"registrar": "IANA"})
    @patch("sokho.modules.domain._fetch_crtsh_subdomains", return_value=["www.example.com"])
    @patch("sokho.modules.domain._fetch_wayback", return_value={"archived": True, "timestamp": "20250101"})
    @patch("sokho.modules.domain.shutil.which", return_value=None)
    def test_run_domain_recon_passive(self, _which, _wb, _crt, _rdap, _doh) -> None:
        res = run_domain_recon("example.com", passive_only=True)
        self.assertEqual(res["domain"], "example.com")
        self.assertIn("www.example.com", res["subdomains"])
        self.assertEqual(res["rdap"]["registrar"], "IANA")

    @patch("sokho.runners.run_username_osint", return_value={"target": "octocat", "matches": [{"site": "GitHub", "url": "https://github.com/octocat"}], "match_count": 1, "pivots": {"emails": [], "domains": []}})
    @patch("sokho.runners.run_domain_recon", return_value={"domain": "example.com", "ips": ["1.2.3.4"], "subdomains": [], "email_security": {"grade": "F"}, "http": {}})
    @patch("sokho.runners.run_ip_recon", return_value={"ip": "1.2.3.4", "valid": True, "geo": {"country": "US", "asn": "AS13335"}, "open_ports": []})
    def test_combined_scan_and_correlation(self, _ip, _dom, _user) -> None:
        res = run_combined_scan(user="octocat", dom="example.com", auto_pivot=True)
        self.assertIn("auto_pivots", res)
        self.assertIn("correlation", res)
        corr = res["correlation"]
        self.assertGreaterEqual(corr["stats"]["node_count"], 3)
        self.assertGreater(corr["stats"]["exposure_score"], 0)

    def test_export_all_formats(self) -> None:
        corr = build_intelligence_graph({"phone": {"e164": "+989121234567", "country": "Iran", "carrier": "MCI"}})
        report = build_report("combined", "test", {"correlation": corr})
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "dossier"
            saved = export_report(report, base, fmt="all")
            self.assertEqual(len(saved), 3)
            for p in saved:
                self.assertTrue(p.exists())
            html_content = (Path(tmpdir) / "dossier.html").read_text(encoding="utf-8")
            self.assertIn("Sokho Finder v2.0", html_content)
            self.assertIn("graph-svg", html_content)
            loaded = json.loads((Path(tmpdir) / "dossier.json").read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.0.0")


class TestCLI(unittest.TestCase):
    def test_cli_dorks_and_help(self) -> None:
        runner = CliRunner()
        res_help = runner.invoke(app, ["--help"])
        self.assertEqual(res_help.exit_code, 0)
        for cmd in ("username", "email", "phone", "domain", "ip", "meta", "dorks", "scan", "interactive"):
            self.assertIn(cmd, res_help.stdout)

        res_dorks = runner.invoke(app, ["dorks", "example.com"])
        self.assertEqual(res_dorks.exit_code, 0)
        self.assertIn("Shodan", res_dorks.stdout)


if __name__ == "__main__":
    unittest.main()
