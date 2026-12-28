"""Unit tests for alit-152fz-check using offline HTML fixtures and mocked network probes."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from alit_152fz_check.checker import (
    SiteReport,
    aggregate_reports,
    analyze_html,
    check_robots_txt,
    check_site,
    normalize_target,
)
from alit_152fz_check.cli import format_batch_summary, format_single_report, main


COMPLIANT_HTML = """<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <link rel="stylesheet" href="/static/main.css">
  <script src="https://mc.yandex.ru/metrika/tag.js"></script>
</head>
<body>
  <a href="https://youtube.com/@ourchannel">Наш канал на YouTube</a>
  <form action="/lead" method="post">
    <input type="text" name="client_name" placeholder="Ваше имя">
    <input type="tel" name="phone" placeholder="Телефон">
    <label>
      <input type="checkbox" name="pd_agree" required>
      Даю <a href="/soglasie/">согласие на обработку персональных данных</a>
      в соответствии с <a href="/privacy/">Политикой конфиденциальности</a>.
    </label>
    <button type="submit">Отправить</button>
  </form>
  <div id="cookie-banner">
    Мы используем файлы cookie для улучшения работы сайта.
  </div>
</body>
</html>
"""

VIOLATING_HTML = """<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="robots" content="noindex, nofollow">
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swiper@11/swiper-bundle.min.css">
  <script async src="https://www.googletagmanager.com/gtag/js?id=G-12345"></script>
  <script src="https://www.google.com/recaptcha/api.js"></script>
  <script>
    !function(){var s="https://connect.facebook.net/en_US/fbevents.js";}();
  </script>
</head>
<body>
  <iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ"></iframe>
  <form role="search" action="/search">
    <input type="search" name="q" placeholder="Поиск по сайту">
  </form>
  <form action="/callback" method="post">
    <input type="text" name="fio" placeholder="Имя">
    <input type="tel" name="tel" placeholder="+7">
    <input type="checkbox" name="agree" checked>
    <span>Согласен с <a href="/privacy/">Политикой конфиденциальности</a></span>
    <button type="submit">Заказать звонок</button>
  </form>
</body>
</html>
"""


class TestNormalizeTarget(unittest.TestCase):
    def test_bare_domain(self) -> None:
        host, url = normalize_target("example.ru")
        self.assertEqual(host, "example.ru")
        self.assertEqual(url, "https://example.ru/")

    def test_http_url_promoted_to_https(self) -> None:
        host, url = normalize_target("http://clinic.msk.ru/about")
        self.assertEqual(host, "clinic.msk.ru")
        self.assertEqual(url, "https://clinic.msk.ru/about")

    def test_empty_raises(self) -> None:
        with self.assertRaises(ValueError):
            normalize_target("   ")


class TestAnalyzeHTML(unittest.TestCase):
    def test_compliant_fixture(self) -> None:
        res = analyze_html(COMPLIANT_HTML)
        self.assertFalse(res["has_foreign_resources"])
        self.assertEqual(res["foreign_resources"], {})
        self.assertEqual(res["pii_forms_count"], 1)
        self.assertEqual(res["forms_missing_policy_link"], 0)
        self.assertEqual(res["forms_missing_separate_consent"], 0)
        self.assertEqual(res["forms_with_prechecked_checkbox"], 0)
        self.assertEqual(res["forms_without_checkbox"], 0)
        self.assertTrue(res["page_has_policy_link"])
        self.assertTrue(res["page_has_separate_consent_link"])
        self.assertTrue(res["has_cookie_banner_html"])
        self.assertFalse(res["meta_noindex"])

    def test_violating_fixture(self) -> None:
        res = analyze_html(VIOLATING_HTML)
        self.assertTrue(res["has_foreign_resources"])
        cats = set(res["foreign_resources"].keys())
        self.assertEqual(
            cats,
            {
                "google_fonts",
                "foreign_cdn",
                "google_analytics_gtm",
                "google_recaptcha",
                "meta_facebook",
                "youtube_embed",
            },
        )
        # Search form must be excluded from PII forms
        self.assertEqual(res["total_forms"], 2)
        self.assertEqual(res["pii_forms_count"], 1)
        self.assertEqual(res["forms_missing_policy_link"], 0)
        self.assertEqual(res["forms_missing_separate_consent"], 1)
        self.assertEqual(res["forms_with_prechecked_checkbox"], 1)
        self.assertFalse(res["has_cookie_banner_html"])
        self.assertTrue(res["meta_noindex"])

    def test_malformed_bracketed_urls_do_not_crash(self) -> None:
        broken_html = """<html><body>
          <a href="http://[761]/bad-link">broken</a>
          <img src="https://[not-ipv6]/pic.png">
          <form><input type="tel" name="phone"><a href="/privacy/">Политика</a></form>
        </body></html>"""
        res = analyze_html(broken_html)
        self.assertEqual(res["pii_forms_count"], 1)
        self.assertTrue(res["page_has_policy_link"])


class TestRobotsTxt(unittest.TestCase):
    def test_disallow_root(self) -> None:
        body = "User-agent: *\nDisallow: /\nSitemap: https://example.ru/sitemap.xml\n"
        disallow_all, has_sitemap = check_robots_txt(body)
        self.assertTrue(disallow_all)
        self.assertTrue(has_sitemap)

    def test_allow_normal_robots(self) -> None:
        body = "User-agent: *\nDisallow: /admin/\nDisallow: /cart/\nSitemap: https://example.ru/sitemap.xml\n"
        disallow_all, has_sitemap = check_robots_txt(body)
        self.assertFalse(disallow_all)
        self.assertTrue(has_sitemap)

    def test_disallow_root_only_for_specific_bot(self) -> None:
        body = "User-agent: AhrefsBot\nDisallow: /\n\nUser-agent: *\nDisallow: /wp-admin/\n"
        disallow_all, _ = check_robots_txt(body)
        self.assertFalse(disallow_all)


class TestLiveOrchestrationMocked(unittest.TestCase):
    @mock.patch("alit_152fz_check.checker._http_get")
    @mock.patch("alit_152fz_check.checker.check_ssl_cert")
    def test_check_site_full_flow(self, mock_ssl, mock_get) -> None:
        mock_ssl.return_value = (True, 85, "Let's Encrypt", None)

        def fake_get(url: str, timeout: float = 8.0, follow_redirects: bool = True):
            if url.startswith("http://"):
                return 301, url, {"location": "https://demo.ru/"}, "", None
            if url.endswith("/robots.txt"):
                return 200, url, {}, "User-agent: *\nDisallow: /bitrix/\nSitemap: https://demo.ru/sitemap.xml", None
            if "alit-404-probe" in url:
                return 200, url, {"content-type": "text/html"}, "<html>soft 404</html>", None
            return 200, "https://demo.ru/", {"content-type": "text/html; charset=utf-8"}, VIOLATING_HTML, None

        mock_get.side_effect = fake_get
        rep = check_site("demo.ru")
        self.assertTrue(rep.ok)
        self.assertTrue(rep.ssl_valid)
        self.assertTrue(rep.http_redirects_to_https)
        self.assertTrue(rep.soft_404)
        self.assertTrue(rep.meta_noindex)
        self.assertEqual(rep.forms_with_prechecked_checkbox, 1)

        text_out = format_single_report(rep)
        self.assertIn("SOFT 404", text_out)
        self.assertIn("google_fonts", text_out)

    @mock.patch("alit_152fz_check.checker._http_get")
    @mock.patch("alit_152fz_check.checker.check_ssl_cert")
    def test_antibot_skipped_cleanly(self, mock_ssl, mock_get) -> None:
        mock_ssl.return_value = (True, 60, "GlobalSign", None)
        mock_get.return_value = (403, "https://blocked.ru/", {}, "Forbidden", None)
        rep = check_site("blocked.ru")
        self.assertFalse(rep.ok)
        self.assertEqual(rep.skipped_reason, "http_403")

    @mock.patch("alit_152fz_check.checker._http_get")
    @mock.patch("alit_152fz_check.checker.check_ssl_cert")
    def test_http_200_antibot_stub_skipped(self, mock_ssl, mock_get) -> None:
        mock_ssl.return_value = (True, 60, "Let's Encrypt", None)
        stub_html = (
            '<!DOCTYPE html><html><head>'
            '<meta name="robots" content="noindex, nofollow, noarchive, noai, noimageai">'
            '<title></title></head><body>' + ("x" * 1000) + '</body></html>'
        )
        mock_get.return_value = (200, "https://waf-stub.ru/", {"content-type": "text/html"}, stub_html, None)
        rep = check_site("waf-stub.ru")
        self.assertFalse(rep.ok)
        self.assertTrue((rep.skipped_reason or "").startswith("antibot:"))


class TestAggregateAndCLI(unittest.TestCase):
    def test_aggregate_reports(self) -> None:
        r1 = SiteReport(
            target="a.ru",
            ok=True,
            uses_https=True,
            ssl_valid=True,
            ssl_days_left=50,
            http_redirects_to_https=True,
            foreign_resources={"google_fonts": ["fonts.googleapis.com"]},
            has_foreign_resources=True,
            pii_forms_count=1,
            forms_missing_policy_link=0,
            forms_missing_separate_consent=1,
            forms_with_prechecked_checkbox=1,
            page_has_policy_link=True,
            page_has_separate_consent_link=False,
            has_cookie_banner_html=False,
            robots_status=200,
            soft_404=True,
        )
        r2 = SiteReport(target="b.ru", ok=False, skipped_reason="http_403")
        summary = aggregate_reports([r1, r2])
        self.assertEqual(summary.parsed_count, 1)
        self.assertEqual(summary.skipped_count, 1)
        self.assertEqual(summary.with_foreign_resources, 1)
        self.assertEqual(summary.soft_404_detected, 1)
        table = format_batch_summary(summary)
        self.assertIn("BATCH AUDIT SUMMARY", table)
        self.assertNotIn("a.ru", table)

    @mock.patch("alit_152fz_check.cli.check_site")
    def test_cli_json_output(self, mock_check) -> None:
        mock_check.return_value = SiteReport(target="sample.ru", ok=True, uses_https=True, ssl_valid=True)
        with mock.patch("sys.stdout") as fake_stdout:
            buf: list[str] = []
            fake_stdout.write.side_effect = buf.append
            code = main(["sample.ru", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads("".join(buf))
        self.assertEqual(parsed["target"], "sample.ru")
        self.assertTrue(parsed["ok"])


if __name__ == "__main__":
    unittest.main()
