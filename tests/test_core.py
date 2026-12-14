"""Unit tests for the SOKHO Finder core (no network access needed)."""
from __future__ import annotations

import unittest
from pathlib import Path

from sokho_finder.core.http import Response
from sokho_finder.core.reporter import render_html, sanitize
from sokho_finder.core.scan import detect_kind
from sokho_finder.models import FOUND, NOT_FOUND, ERROR, ScanResult, Finding
from sokho_finder.modules import external
from sokho_finder.modules.phone import country_for, normalize
from sokho_finder.modules.username import _classify, build_url, load_sites


class UsernameTests(unittest.TestCase):
    def test_build_url_encodes_username(self) -> None:
        self.assertEqual(
            build_url("https://example.com/{username}", "a b/c"),
            "https://example.com/a%20b%2Fc",
        )

    def test_build_url_supports_lowercase_variant(self) -> None:
        self.assertEqual(
            build_url("https://{username_lower}.example.com", "JohnDoe"),
            "https://johndoe.example.com",
        )

    def test_classify_404_is_not_found(self) -> None:
        status, _ = _classify({}, Response(url="u", status=404))
        self.assertEqual(status, NOT_FOUND)

    def test_classify_soft_404_marker(self) -> None:
        site = {"error_text": ["No such user"]}
        status, _ = _classify(site, Response(url="u", status=200, text="... No Such User ..."))
        self.assertEqual(status, NOT_FOUND)

    def test_classify_200_is_found(self) -> None:
        status, _ = _classify({}, Response(url="u", status=200, text="profile"))
        self.assertEqual(status, FOUND)

    def test_classify_403_is_blocked(self) -> None:
        status, _ = _classify({}, Response(url="u", status=403))
        self.assertEqual(status, "blocked")

    def test_classify_connection_error(self) -> None:
        status, _ = _classify({}, Response(url="u", status=0, error="timeout"))
        self.assertEqual(status, ERROR)

    def test_site_database_is_valid(self) -> None:
        sites = load_sites()
        self.assertGreater(len(sites), 40)
        for site in sites:
            self.assertIn("name", site)
            self.assertIn("url", site)
            self.assertIn("{username", site["url"])


class TargetDetectionTests(unittest.TestCase):
    def test_kinds(self) -> None:
        self.assertEqual(detect_kind("torvalds"), "username")
        self.assertEqual(detect_kind("user@example.com"), "email")
        self.assertEqual(detect_kind("example.com"), "domain")
        self.assertEqual(detect_kind("https://example.com/path"), "domain")
        self.assertEqual(detect_kind("8.8.8.8"), "ip")
        self.assertEqual(detect_kind("2001:4860:4860::8888"), "ip")
        self.assertEqual(detect_kind("+14155552671"), "phone")
        self.assertEqual(detect_kind("example.com:8080"), "domain")
        self.assertEqual(detect_kind("http://1.2.3.4/path"), "ip")

    def test_existing_file(self) -> None:
        self.assertEqual(detect_kind(str(Path(__file__))), "file")


class PhoneTests(unittest.TestCase):
    def test_normalize(self) -> None:
        self.assertEqual(normalize("+1 (415) 555-2671"), "+14155552671")
        self.assertEqual(normalize("00989121234567"), "+989121234567")

    def test_country(self) -> None:
        self.assertIn("United States", country_for("+14155552671") or "")
        self.assertIn("Iran", country_for("+989121234567") or "")


class ExternalParserTests(unittest.TestCase):
    def test_sherlock_parser(self) -> None:
        output = (
            "[*] Checking username torvalds on:\n"
            "[+] GitHub: https://github.com/torvalds\n"
            "[+] GitLab: https://gitlab.com/torvalds\n"
        )
        findings = external.parse_colon_urls("sherlock", "torvalds", output)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].url, "https://github.com/torvalds")

    def test_holehe_parser(self) -> None:
        output = "[+] github.com\n[+] spotify.com\n[-] twitter.com\n"
        findings = external.parse_holehe("holehe", "a@b.com", output)
        self.assertEqual([finding.platform for finding in findings], ["github.com", "spotify.com"])

    def test_subfinder_parser(self) -> None:
        output = "www.example.com\nmail.example.com\nnot a host\n"
        findings = external.parse_subfinder("subfinder", "example.com", output)
        self.assertEqual(len(findings), 2)


class ReporterTests(unittest.TestCase):
    def test_sanitize(self) -> None:
        self.assertEqual(sanitize("a/b c"), "a_b_c")

    def test_render_html_escapes_target(self) -> None:
        result = ScanResult(
            kind="username",
            target="<script>alert(1)</script>",
            findings=[
                Finding(
                    module="username",
                    target="x",
                    platform="GitHub",
                    status=FOUND,
                    url="https://github.com/x",
                )
            ],
        )
        page = render_html(result)
        self.assertIn("SOKHO FINDER", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
