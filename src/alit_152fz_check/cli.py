"""Command-line interface for alit-152fz-check."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
from pathlib import Path

from . import __version__
from .checker import BatchSummary, SiteReport, aggregate_reports, check_site


def _fmt_bool(val: bool | None, ok_text: str = "OK", bad_text: str = "WARN") -> str:
    if val is None:
        return "N/A"
    return ok_text if val else bad_text


def format_single_report(r: SiteReport) -> str:
    """Render a readable terminal summary for a single site."""
    lines = [
        f"Target: {r.target}",
        f"Status: {'OK (HTTP 200)' if r.ok else f'SKIPPED ({r.skipped_reason})'}",
    ]
    if r.final_url:
        lines.append(f"Final URL: {r.final_url}")
    if not r.ok:
        return "\n".join(lines)

    rows = [
        (
            "HTTPS / SSL",
            f"OK ({r.ssl_days_left}d left)" if r.uses_https and r.ssl_valid else f"ISSUE ({r.ssl_error or 'invalid'})",
        ),
        (
            "HTTP -> HTTPS",
            _fmt_bool(r.http_redirects_to_https, "OK (301/302)", "NO REDIRECT (HTTP 200)"),
        ),
        (
            "Foreign resources",
            ", ".join(f"{cat} ({len(hosts)})" for cat, hosts in r.foreign_resources.items())
            if r.has_foreign_resources
            else "None detected in static HTML",
        ),
        (
            "PII forms found",
            str(r.pii_forms_count) + (f" (total <form>: {r.total_forms})" if r.total_forms else ""),
        ),
        (
            "Policy link in form",
            "N/A (no PII forms)"
            if r.pii_forms_count == 0
            else (
                "OK"
                if r.forms_missing_policy_link == 0
                else f"MISSING in {r.forms_missing_policy_link}/{r.pii_forms_count} forms"
            ),
        ),
        (
            "Separate consent (156-FZ)",
            "N/A (no PII forms)"
            if r.pii_forms_count == 0
            else (
                "OK"
                if r.forms_missing_separate_consent == 0
                else f"MISSING in {r.forms_missing_separate_consent}/{r.pii_forms_count} forms"
            ),
        ),
        (
            "Pre-checked checkbox",
            "FOUND" if r.forms_with_prechecked_checkbox > 0 else "None",
        ),
        (
            "Cookie banner (static HTML)",
            "Detected" if r.has_cookie_banner_html else "Not detected in static HTML",
        ),
        (
            "robots.txt",
            "DISALLOW / (BLOCKED!)"
            if r.robots_disallow_all
            else (f"HTTP {r.robots_status}" + (" + Sitemap" if r.robots_has_sitemap else "")),
        ),
        (
            "noindex tag/header",
            "FOUND" if (r.meta_noindex or r.header_noindex) else "None",
        ),
        (
            "404 probe",
            f"SOFT 404 (HTTP {r.probe_404_status})" if r.soft_404 else f"OK (HTTP {r.probe_404_status})",
        ),
    ]

    width = max(len(k) for k, _ in rows) + 2
    sep = "-" * (width + 44)
    lines.append(sep)
    for k, v in rows:
        lines.append(f"{k:<{width}} | {v}")
    lines.append(sep)
    lines.append(
        "Note: static HTML/HTTP check only. Does not replace a legal audit, JS runtime inspection, "
        "or DB localization check."
    )
    return "\n".join(lines)


def format_batch_summary(summary: BatchSummary) -> str:
    """Render an anonymized aggregate summary table for batch runs."""
    n = summary.parsed_count or 1
    p_n = summary.sites_with_pii_forms or 1

    def pct(val: int, denom: int) -> str:
        return f"{val}/{denom} ({round(val * 100 / denom, 1)}%)"

    rows = [
        ("Parsed sites (HTTP 200 HTML)", f"{summary.parsed_count} (attempted {summary.total_attempted}, skipped {summary.skipped_count})"),
        ("Valid HTTPS + TLS", pct(summary.https_ok, n)),
        ("No HTTP -> HTTPS redirect", pct(summary.http_redirect_missing, n)),
        ("Foreign resources in HTML", pct(summary.with_foreign_resources, n)),
        ("  - Google Fonts", pct(summary.foreign_by_category.get("google_fonts", 0), n)),
        ("  - Google Analytics / GTM", pct(summary.foreign_by_category.get("google_analytics_gtm", 0), n)),
        ("  - Google reCAPTCHA", pct(summary.foreign_by_category.get("google_recaptcha", 0), n)),
        ("  - Foreign CDN (jsDelivr/Cloudflare/etc.)", pct(summary.foreign_by_category.get("foreign_cdn", 0), n)),
        ("  - YouTube embed", pct(summary.foreign_by_category.get("youtube_embed", 0), n)),
        ("  - Meta / Facebook Pixel", pct(summary.foreign_by_category.get("meta_facebook", 0), n)),
        ("Sites with static PII <form>", pct(summary.sites_with_pii_forms, n)),
        ("  - Missing policy link inside form", pct(summary.pii_sites_missing_policy_in_form, p_n)),
        ("  - Missing separate consent link (156-FZ)", pct(summary.pii_sites_missing_separate_consent, p_n)),
        ("  - Pre-checked consent checkbox", pct(summary.pii_sites_with_prechecked_checkbox, p_n)),
        ("  - No checkbox in PII form", pct(summary.pii_sites_without_checkbox, p_n)),
        ("No privacy policy link on page", pct(summary.sites_without_page_policy_link, n)),
        ("No separate consent link on page", pct(summary.sites_without_page_separate_consent, n)),
        ("No cookie banner cue in static HTML", pct(summary.sites_without_cookie_banner_html, n)),
        ("robots.txt missing/error", pct(summary.robots_missing_or_error, n)),
        ("robots.txt Disallow: /", pct(summary.robots_disallow_all, n)),
        ("noindex meta or X-Robots-Tag", pct(summary.noindex_detected, n)),
        ("Soft 404 on unknown URL", pct(summary.soft_404_detected, n)),
    ]

    width = max(len(k) for k, _ in rows) + 2
    sep = "=" * (width + 32)
    out = [sep, "BATCH AUDIT SUMMARY (ANONYMIZED)", sep]
    for k, v in rows:
        out.append(f"{k:<{width}} | {v}")
    out.append(sep)
    return "\n".join(out)


def _load_urls(path: Path) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            urls.append(item)
    return urls


def run_batch(
    urls: list[str],
    timeout: float = 8.0,
    workers: int = 6,
    limit: int | None = None,
) -> list[SiteReport]:
    """Check a list of URLs politely with bounded concurrency, optionally stopping at `limit` OK sites."""
    results: list[SiteReport] = []
    ok_count = 0

    if limit is None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(check_site, u, timeout) for u in urls]
            for fut in futs:
                results.append(fut.result())
        return results

    # Process in small batches so we stop cleanly once we hit `limit` parsed sites
    idx = 0
    while idx < len(urls) and ok_count < limit:
        remaining_needed = limit - ok_count
        chunk_size = min(max(workers, remaining_needed), len(urls) - idx)
        chunk = urls[idx : idx + chunk_size]
        idx += chunk_size
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(check_site, u, timeout) for u in chunk]
            for fut in futs:
                rep = fut.result()
                if rep.ok:
                    if ok_count < limit:
                        results.append(rep)
                        ok_count += 1
                else:
                    results.append(rep)
    return results


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="alit-152fz-check",
        description="Check public websites for external 152-FZ/156-FZ signals and basic SEO/TLS hygiene.",
    )
    p.add_argument("target", nargs="?", help="Single URL or domain to check (e.g. example.ru)")
    p.add_argument("--batch", type=Path, help="Path to a text file with one URL/domain per line")
    p.add_argument("--limit", type=int, default=None, help="Stop batch after N successfully parsed sites")
    p.add_argument("--workers", type=int, default=6, help="Concurrent workers for --batch (default: 6)")
    p.add_argument("--timeout", type=float, default=8.0, help="Per-request timeout in seconds (default: 8)")
    p.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON output")
    p.add_argument(
        "--summary-only",
        action="store_true",
        help="In --batch --json mode, output only anonymized aggregate summary (no domains)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.batch:
        parser.error("Provide either a target URL/domain or --batch <file>")

    if args.batch:
        urls = _load_urls(args.batch)
        reports = run_batch(urls, timeout=args.timeout, workers=args.workers, limit=args.limit)
        summary = aggregate_reports(reports)
        if args.as_json:
            payload = (
                {"summary": summary.to_dict()}
                if args.summary_only
                else {"summary": summary.to_dict(), "sites": [r.to_dict() for r in reports]}
            )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(format_batch_summary(summary))
        return 0

    report = check_site(args.target, timeout=args.timeout)
    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(format_single_report(report))
    return 0 if report.ok else 2
