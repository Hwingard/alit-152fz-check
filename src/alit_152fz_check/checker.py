"""Core static HTTP/TLS/HTML analyzer for external 152-FZ/156-FZ and SEO signals.

Uses only the Python standard library (zero third-party dependencies).
Performs polite lightweight GET requests without bypassing anti-bot or CAPTCHA gates.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import gzip
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from html.parser import HTMLParser
from typing import Any

USER_AGENT = (
    "Mozilla/5.0 (compatible; alit-152fz-check/0.1; +https://github.com/Hwingard/alit-152fz-check)"
)
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB cap for polite parsing
PROBE_404_PATH = "/alit-404-probe-9f8e7d6c5b"

# Foreign resource host patterns grouped by category.
# Only embedded assets/scripts/iframes/stylesheets/preloads are checked (not outbound <a> social links).
FOREIGN_RESOURCE_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "google_fonts",
        (
            "fonts.googleapis.com",
            "fonts.gstatic.com",
        ),
    ),
    (
        "google_analytics_gtm",
        (
            "googletagmanager.com",
            "google-analytics.com",
            "analytics.google.com",
        ),
    ),
    (
        "google_recaptcha",
        (
            "recaptcha.net",
            "google.com/recaptcha",
            "gstatic.com/recaptcha",
        ),
    ),
    (
        "google_ads",
        (
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
        ),
    ),
    (
        "meta_facebook",
        (
            "connect.facebook.net",
            "facebook.net",
            "facebook.com/tr",
        ),
    ),
    (
        "youtube_embed",
        (
            "youtube.com/embed",
            "youtube-nocookie.com/embed",
            "youtu.be/",
        ),
    ),
    (
        "foreign_cdn",
        (
            "cdnjs.cloudflare.com",
            "cdn.jsdelivr.net",
            "unpkg.com",
            "ajax.googleapis.com",
            "code.jquery.com",
            "stackpath.bootstrapcdn.com",
            "maxcdn.bootstrapcdn.com",
            "use.fontawesome.com",
            "kit.fontawesome.com",
            "cdn.tailwindcss.com",
            "cdn.cloudflare.steamstatic.com",
        ),
    ),
    (
        "foreign_widgets",
        (
            "static.hotjar.com",
            "clarity.ms",
            "widget.intercom.io",
            "embed.tawk.to",
            "static.zdassets.com",
            "js.hs-scripts.com",
            "client.crisp.chat",
        ),
    ),
]

ANTIBOT_MARKERS = (
    "cf-browser-verification",
    "challenge-platform",
    "just a moment...",
    "ddos-guard",
    "qrator",
    "checking your browser",
    "enable javascript and cookies to continue",
    "smartcaptcha",
    "вы не робот",
    "подтвердите, что запросы отправляли вы",
    "gorizontal-vertikal",
    "noai, noimageai",
    "antibot.cloud",
)

PII_INPUT_RE = re.compile(
    r"(phone|tel|телефон|моб|mail|e-mail|почт|name|имя|фио|fio|client|contact|контакт|заявк|сообщен|comment|комментар)",
    re.IGNORECASE,
)
SEARCH_INPUT_RE = re.compile(r"(search|поиск|^q$|^s$|query|filter|фильтр)", re.IGNORECASE)

POLICY_HREF_RE = re.compile(
    r"(privacy|policy|politika|confidential|konfidencial|konfidentsial|personal|pdn|pers-dann|obrabotk|rules)",
    re.IGNORECASE,
)
POLICY_TEXT_RE = re.compile(
    r"(политик\w*|конфиденциальн\w*|персональн\w*\s+данн\w*)",
    re.IGNORECASE,
)

CONSENT_HREF_RE = re.compile(
    r"(soglasie|soglas|consent|pd-accept|accept-pd|personal-consent)",
    re.IGNORECASE,
)
CONSENT_TEXT_RE = re.compile(
    r"(согласи\w*\s+на\s+обработк|даю\s+согласи|выражаю\s+согласи|согласие\s+на\s+передач|согласие\s+пользовател)",
    re.IGNORECASE,
)
CONSENT_LINK_TEXT_RE = re.compile(
    r"(согласи\w*(?:\s+на\s+обработк\w*)?|обработк\w*\s+персональн\w*\s+данн\w*)",
    re.IGNORECASE,
)

COOKIE_ATTR_RE = re.compile(
    r"(cookie[-_]?(banner|notice|consent|bar|popup|modal|alert|box|widget|panel|policy|accept|info)|"
    r"cookies[-_]?(banner|notice|consent|bar|popup|modal|alert|box)|"
    r"t-cookies|cookieyes|cookiebot|onetrust|js-cookie)",
    re.IGNORECASE,
)
COOKIE_TEXT_RE = re.compile(
    r"(использу\w*\s+(?:файлы\s+)?(?:cookie|куки)|"
    r"(?:файлы|файлов)\s+(?:cookie|куки)|"
    r"мы\s+собираем\s+(?:cookie|куки)|"
    r"продолжая\s+(?:использовать|пользоваться)\s+сайт\w*.{0,120}(?:cookie|куки)|"
    r"нажимая.{0,80}(?:cookie|куки))",
    re.IGNORECASE | re.DOTALL,
)

INLINE_URL_RE = re.compile(r"""(?:https?:)?//([a-zA-Z0-9.-]+(?:/[^\s"'<>()\\]*)?)""")


@dataclasses.dataclass
class FormReport:
    is_pii_form: bool
    pii_fields: list[str]
    has_checkbox: bool
    has_prechecked_checkbox: bool
    has_policy_link: bool
    has_consent_text: bool
    has_separate_consent_link: bool
    policy_hrefs: list[str]
    consent_hrefs: list[str]


@dataclasses.dataclass
class SiteReport:
    target: str
    final_url: str | None = None
    http_status: int | None = None
    ok: bool = False
    skipped_reason: str | None = None

    # 1. HTTPS / SSL / Redirect
    uses_https: bool = False
    ssl_valid: bool = False
    ssl_days_left: int | None = None
    ssl_issuer: str | None = None
    ssl_error: str | None = None
    http_redirects_to_https: bool | None = None
    http_redirect_target: str | None = None

    # 2. Foreign resources in HTML
    foreign_resources: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    has_foreign_resources: bool = False

    # 3. Forms & 152-FZ / 156-FZ
    total_forms: int = 0
    pii_forms_count: int = 0
    forms_missing_policy_link: int = 0
    forms_missing_separate_consent: int = 0
    forms_with_prechecked_checkbox: int = 0
    forms_without_checkbox: int = 0
    page_has_policy_link: bool = False
    page_has_separate_consent_link: bool = False
    forms: list[FormReport] = dataclasses.field(default_factory=list)

    # 4. Cookie banner signs in static HTML
    has_cookie_banner_html: bool = False

    # 5. SEO hygiene
    robots_status: int | None = None
    robots_disallow_all: bool = False
    robots_has_sitemap: bool = False
    meta_noindex: bool = False
    header_noindex: bool = False
    probe_404_status: int | None = None
    soft_404: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class BatchSummary:
    total_attempted: int
    parsed_count: int
    skipped_count: int
    https_ok: int
    http_redirect_missing: int
    ssl_invalid_or_expiring_14d: int
    with_foreign_resources: int
    foreign_by_category: dict[str, int]
    sites_with_pii_forms: int
    pii_sites_missing_policy_in_form: int
    pii_sites_missing_separate_consent: int
    pii_sites_with_prechecked_checkbox: int
    pii_sites_without_checkbox: int
    sites_without_page_policy_link: int
    sites_without_page_separate_consent: int
    sites_without_cookie_banner_html: int
    robots_missing_or_error: int
    robots_disallow_all: int
    noindex_detected: int
    soft_404_detected: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _PageHTMLParser(HTMLParser):
    """Lightweight single-pass HTML parser extracting assets, forms, links, meta, and cookie cues."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.asset_urls: list[str] = []
        self.inline_script_chunks: list[str] = []
        self.inline_style_chunks: list[str] = []
        self.meta_robots: list[str] = []
        self.page_links: list[tuple[str, str]] = []  # (href, text)
        self.cookie_attr_hit: bool = False
        self.visible_text_parts: list[str] = []

        self._in_script = False
        self._in_style = False
        self._in_a = False
        self._current_a_href = ""
        self._current_a_text: list[str] = []

        self._in_form = False
        self._current_form: dict[str, Any] | None = None
        self.raw_forms: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        # Cookie banner cues in id/class/data-* attributes
        if not self.cookie_attr_hit:
            for k in ("id", "class", "data-component", "data-widget", "aria-label"):
                val = attr_map.get(k, "")
                if val and COOKIE_ATTR_RE.search(val):
                    self.cookie_attr_hit = True
                    break

        if t == "script":
            self._in_script = True
            src = attr_map.get("src", "").strip()
            if src:
                self.asset_urls.append(src)
                if COOKIE_ATTR_RE.search(src):
                    self.cookie_attr_hit = True
        elif t == "style":
            self._in_style = True
        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "").strip()
            if href and any(
                r in rel for r in ("stylesheet", "preconnect", "preload", "dns-prefetch", "modulepreload")
            ):
                self.asset_urls.append(href)
        elif t in ("iframe", "img", "source", "embed"):
            for key in ("src", "data-src"):
                val = attr_map.get(key, "").strip()
                if val:
                    self.asset_urls.append(val)
        elif t == "meta":
            name = attr_map.get("name", "").lower().strip()
            if name in ("robots", "yandex", "googlebot"):
                content = attr_map.get("content", "").lower()
                if content:
                    self.meta_robots.append(content)
        elif t == "a":
            self._in_a = True
            self._current_a_href = attr_map.get("href", "").strip()
            self._current_a_text = []
        elif t == "form":
            self._in_form = True
            self._current_form = {
                "attrs": attr_map,
                "inputs": [],
                "links": [],
                "text_parts": [],
            }
        elif t in ("input", "textarea", "select") and self._in_form and self._current_form is not None:
            input_entry = {
                "tag": t,
                "type": attr_map.get("type", "text" if t == "input" else t).lower(),
                "name": attr_map.get("name", ""),
                "id": attr_map.get("id", ""),
                "placeholder": attr_map.get("placeholder", ""),
                "aria_label": attr_map.get("aria-label", ""),
                "checked": any(k.lower() == "checked" for k, _ in attrs),
                "required": any(k.lower() == "required" for k, _ in attrs),
            }
            self._current_form["inputs"].append(input_entry)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script":
            self._in_script = False
        elif t == "style":
            self._in_style = False
        elif t == "a" and self._in_a:
            link_text = " ".join("".join(self._current_a_text).split())
            self.page_links.append((self._current_a_href, link_text))
            if self._in_form and self._current_form is not None:
                self._current_form["links"].append((self._current_a_href, link_text))
            self._in_a = False
            self._current_a_href = ""
            self._current_a_text = []
        elif t == "form" and self._in_form and self._current_form is not None:
            self.raw_forms.append(self._current_form)
            self._in_form = False
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._in_script:
            self.inline_script_chunks.append(data)
            return
        if self._in_style:
            self.inline_style_chunks.append(data)
            return
        self.visible_text_parts.append(data)
        if self._in_a:
            self._current_a_text.append(data)
        if self._in_form and self._current_form is not None:
            self._current_form["text_parts"].append(data)


def normalize_target(raw: str) -> tuple[str, str]:
    """Return (hostname, normalized_https_url) from user input like 'example.ru' or 'https://...'."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Empty URL or domain")
    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    parsed = urllib.parse.urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"Cannot parse hostname from: {raw!r}")
    path = parsed.path or "/"
    url = urllib.parse.urlunsplit(("https", parsed.netloc, path, parsed.query, ""))
    return host, url


def _classify_foreign_url(raw_url: str) -> tuple[str, str] | None:
    """Return (category, matched_host_or_pattern) if raw_url points to a tracked foreign resource."""
    url_l = raw_url.strip().lower()
    if not url_l or url_l.startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
        return None
    if url_l.startswith("//"):
        url_l = "https:" + url_l
    elif not url_l.startswith(("http://", "https://")):
        return None

    try:
        parsed = urllib.parse.urlsplit(url_l)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    host_path = f"{host}{parsed.path}"

    for category, patterns in FOREIGN_RESOURCE_RULES:
        for pat in patterns:
            if "/" in pat:
                if pat in host_path:
                    return category, pat
            else:
                if host == pat or host.endswith("." + pat):
                    return category, host
    return None


def _normalize_href(href: str) -> str:
    """Normalize href for comparing whether policy and consent point to distinct URLs."""
    h = href.strip().lower()
    if not h or h in ("#", "javascript:void(0)", "javascript:;"):
        return ""
    try:
        parsed = urllib.parse.urlsplit(h)
    except ValueError:
        return h[:80]
    return (parsed.path.rstrip("/") or "/") + (f"#{parsed.fragment}" if parsed.fragment else "")


def _is_policy_link(href: str, text: str) -> bool:
    if CONSENT_HREF_RE.search(href) and not POLICY_HREF_RE.search(href):
        return False
    return bool(POLICY_HREF_RE.search(href) or POLICY_TEXT_RE.search(text))


def _is_consent_link(href: str, text: str) -> bool:
    if CONSENT_HREF_RE.search(href):
        return True
    if CONSENT_LINK_TEXT_RE.search(text) and not re.search(r"политик|конфиденциальн", text, re.IGNORECASE):
        return True
    return False


def _analyze_form(raw_form: dict[str, Any]) -> FormReport:
    inputs = raw_form["inputs"]
    attrs = raw_form["attrs"]
    form_role = attrs.get("role", "").lower()
    form_class = attrs.get("class", "").lower()
    form_id = attrs.get("id", "").lower()
    form_action = attrs.get("action", "").lower()

    visible_inputs = [
        inp for inp in inputs if inp["type"] not in ("hidden", "submit", "button", "reset", "image")
    ]
    is_search_form = (
        form_role == "search"
        or "search" in form_class
        or "search" in form_id
        or "/search" in form_action
        or (
            len(visible_inputs) == 1
            and (
                visible_inputs[0]["type"] == "search"
                or bool(SEARCH_INPUT_RE.search(visible_inputs[0]["name"]))
                or bool(SEARCH_INPUT_RE.search(visible_inputs[0]["placeholder"]))
            )
        )
    )

    pii_fields: list[str] = []
    has_checkbox = False
    has_prechecked = False

    for inp in visible_inputs:
        itype = inp["type"]
        if itype == "checkbox":
            has_checkbox = True
            if inp["checked"]:
                has_prechecked = True
            continue
        if itype in ("radio", "file", "range", "color", "date", "number"):
            continue
        blob = " ".join([inp["name"], inp["id"], inp["placeholder"], inp["aria_label"]])
        if itype in ("tel", "email") or PII_INPUT_RE.search(blob):
            label = inp["name"] or inp["placeholder"] or itype
            pii_fields.append(label[:40])

    is_pii = bool(pii_fields) and not is_search_form

    policy_hrefs: list[str] = []
    consent_hrefs: list[str] = []
    for href, text in raw_form["links"]:
        norm = _normalize_href(href)
        if _is_consent_link(href, text):
            consent_hrefs.append(norm or text[:40])
        elif _is_policy_link(href, text):
            policy_hrefs.append(norm or text[:40])

    form_text = " ".join(" ".join(raw_form["text_parts"]).split())
    has_consent_text = bool(CONSENT_TEXT_RE.search(form_text))

    # Separate consent link means there is a consent link pointing to a URL distinct from policy URLs
    # (or a consent link exists when policy link is separate/absent).
    policy_norm_set = {h for h in policy_hrefs if h.startswith("/")}
    has_separate_consent = False
    for ch in consent_hrefs:
        if not ch.startswith("/") or ch not in policy_norm_set:
            has_separate_consent = True
            break

    return FormReport(
        is_pii_form=is_pii,
        pii_fields=pii_fields,
        has_checkbox=has_checkbox,
        has_prechecked_checkbox=has_prechecked,
        has_policy_link=bool(policy_hrefs),
        has_consent_text=has_consent_text,
        has_separate_consent_link=has_separate_consent,
        policy_hrefs=sorted(set(policy_hrefs)),
        consent_hrefs=sorted(set(consent_hrefs)),
    )


def analyze_html(html_text: str) -> dict[str, Any]:
    """Pure offline HTML analysis (used both by live check_site and unit tests)."""
    parser = _PageHTMLParser()
    parser.feed(html_text)
    parser.close()

    # 1. Foreign resources
    foreign: dict[str, set[str]] = {}
    candidates = list(parser.asset_urls)
    for chunk in parser.inline_script_chunks + parser.inline_style_chunks:
        for match in INLINE_URL_RE.finditer(chunk):
            candidates.append("https://" + match.group(1))

    for url in candidates:
        hit = _classify_foreign_url(url)
        if hit is not None:
            cat, matched = hit
            foreign.setdefault(cat, set()).add(matched)

    foreign_sorted = {k: sorted(v) for k, v in sorted(foreign.items())}

    # 2. Forms & page-level legal links
    forms = [_analyze_form(rf) for rf in parser.raw_forms]
    pii_forms = [f for f in forms if f.is_pii_form]

    page_policy_urls: set[str] = set()
    page_consent_urls: set[str] = set()
    for href, text in parser.page_links:
        norm = _normalize_href(href)
        if _is_consent_link(href, text):
            page_consent_urls.add(norm or text.lower()[:40])
        elif _is_policy_link(href, text):
            page_policy_urls.add(norm or text.lower()[:40])

    page_has_policy = bool(page_policy_urls)
    page_has_separate_consent = any(
        (not u.startswith("/") or u not in page_policy_urls) for u in page_consent_urls
    )

    # 3. Cookie banner cues in static HTML
    visible_text = " ".join("".join(parser.visible_text_parts).split())
    has_cookie_banner = parser.cookie_attr_hit or bool(COOKIE_TEXT_RE.search(visible_text))

    # 4. Meta noindex
    meta_noindex = any("noindex" in content for content in parser.meta_robots)

    return {
        "foreign_resources": foreign_sorted,
        "has_foreign_resources": bool(foreign_sorted),
        "forms": forms,
        "total_forms": len(forms),
        "pii_forms_count": len(pii_forms),
        "forms_missing_policy_link": sum(1 for f in pii_forms if not f.has_policy_link),
        "forms_missing_separate_consent": sum(1 for f in pii_forms if not f.has_separate_consent_link),
        "forms_with_prechecked_checkbox": sum(1 for f in pii_forms if f.has_prechecked_checkbox),
        "forms_without_checkbox": sum(1 for f in pii_forms if not f.has_checkbox),
        "page_has_policy_link": page_has_policy,
        "page_has_separate_consent_link": page_has_separate_consent,
        "has_cookie_banner_html": has_cookie_banner,
        "meta_noindex": meta_noindex,
    }


def check_robots_txt(robots_body: str) -> tuple[bool, bool]:
    """Parse robots.txt text and return (disallow_all_for_star_or_yandex, has_sitemap)."""
    disallow_all = False
    has_sitemap = False
    active_agents: list[str] = []
    seen_directive_in_group = False

    for raw_line in robots_body.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            active_agents = []
            seen_directive_in_group = False
            continue
        if ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        key_l = key.lower()
        if key_l == "sitemap" and val:
            has_sitemap = True
        elif key_l == "user-agent":
            if seen_directive_in_group:
                active_agents = []
                seen_directive_in_group = False
            active_agents.append(val.lower())
        elif key_l == "disallow":
            seen_directive_in_group = True
            if val == "/" and any(a in ("*", "yandex", "googlebot") for a in active_agents):
                disallow_all = True
    return disallow_all, has_sitemap


def check_ssl_cert(host: str, port: int = 443, timeout: float = 8.0) -> tuple[bool, int | None, str | None, str | None]:
    """Verify TLS certificate and return (is_valid, days_left, issuer_cn, error_message)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
        if not cert:
            return False, None, None, "Empty certificate"
        not_after = cert.get("notAfter")
        days_left: int | None = None
        if not_after:
            exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            days_left = (exp - dt.datetime.now(dt.timezone.utc)).days
        issuer_cn: str | None = None
        for rdn in cert.get("issuer", ()):
            for key, value in rdn:
                if key in ("organizationName", "commonName"):
                    issuer_cn = value
        return (days_left is None or days_left >= 0), days_left, issuer_cn, None
    except Exception as exc:  # noqa: BLE001 - report TLS error cleanly
        return False, None, None, f"{type(exc).__name__}: {exc}"


def _decode_body(raw_bytes: bytes, content_encoding: str, content_type: str) -> str:
    data = raw_bytes
    enc = content_encoding.lower().strip()
    try:
        if enc == "gzip":
            data = gzip.decompress(data)
        elif enc == "deflate":
            data = zlib.decompress(data)
    except Exception:  # noqa: BLE001
        pass

    charset = "utf-8"
    m = re.search(r"charset=([a-zA-Z0-9._-]+)", content_type, re.IGNORECASE)
    if m:
        charset = m.group(1)
    else:
        head_sample = data[:4096].decode("ascii", errors="ignore")
        m_meta = re.search(r"""charset=["']?([a-zA-Z0-9._-]+)""", head_sample, re.IGNORECASE)
        if m_meta:
            charset = m_meta.group(1)

    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _http_get(
    url: str,
    timeout: float = 8.0,
    follow_redirects: bool = True,
) -> tuple[int | None, str, dict[str, str], str, str | None]:
    """Perform a polite HTTP GET and return (status, final_url, headers_lower, body_text, error)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        },
        method="GET",
    )
    opener = (
        urllib.request.build_opener()
        if follow_redirects
        else urllib.request.build_opener(_NoRedirectHandler())
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            final_url = resp.geturl()
            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(MAX_BODY_BYTES)
            text = _decode_body(raw, headers.get("content-encoding", ""), headers.get("content-type", ""))
            return status, final_url, headers, text, None
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            raw = exc.read(65536)
            text = _decode_body(raw, headers.get("content-encoding", ""), headers.get("content-type", ""))
        except Exception:  # noqa: BLE001
            text = ""
        return exc.code, getattr(exc, "url", url), headers, text, None
    except Exception as exc:  # noqa: BLE001
        return None, url, {}, "", f"{type(exc).__name__}: {exc}"


def _detect_antibot(status: int | None, headers: dict[str, str], body: str) -> str | None:
    if status in (401, 403, 429, 503):
        return f"http_{status}"
    if status != 200:
        return f"http_{status}" if status else "network_error"
    if not body or len(body.strip()) < 200:
        return "empty_or_tiny_body"
    low = body[:25000].lower()
    if "cf-mitigated" in headers:
        return "cloudflare_challenge"
    for marker in ANTIBOT_MARKERS:
        if marker in low:
            # Verify it's actually a challenge page, not a normal page mentioning recaptcha/smartcaptcha in a form
            if marker == "smartcaptcha" and len(body) > 15000 and "<form" in low:
                continue
            if marker in (
                "just a moment...",
                "cf-browser-verification",
                "challenge-platform",
                "ddos-guard",
                "qrator",
                "gorizontal-vertikal",
                "antibot.cloud",
            ):
                return f"antibot:{marker}"
            if marker == "noai, noimageai" and "<title></title>" in low:
                return "antibot:empty_title_challenge"
            if len(body) < 15000:
                return f"antibot:{marker}"
    return None


def check_site(target: str, timeout: float = 8.0) -> SiteReport:
    """Run all external checks against a single domain/URL."""
    host, https_url = normalize_target(target)
    report = SiteReport(target=host)

    # 1. TLS certificate check
    ssl_valid, ssl_days, ssl_issuer, ssl_err = check_ssl_cert(host, timeout=timeout)
    report.ssl_valid = ssl_valid
    report.ssl_days_left = ssl_days
    report.ssl_issuer = ssl_issuer
    report.ssl_error = ssl_err

    # 2. HTTP -> HTTPS redirect check
    http_status, _, http_headers, _, _ = _http_get(f"http://{host}/", timeout=timeout, follow_redirects=False)
    if http_status in (301, 302, 303, 307, 308):
        loc = http_headers.get("location", "").strip()
        report.http_redirect_target = loc
        report.http_redirects_to_https = loc.lower().startswith("https://")
    elif http_status == 200:
        report.http_redirects_to_https = False
    else:
        report.http_redirects_to_https = None

    # 3. Main page fetch over HTTPS
    status, final_url, headers, body, err = _http_get(https_url, timeout=timeout, follow_redirects=True)
    report.http_status = status
    report.final_url = final_url
    report.uses_https = bool(final_url and final_url.lower().startswith("https://"))

    if err is not None:
        report.skipped_reason = f"fetch_error:{err[:80]}"
        return report

    ctype = headers.get("content-type", "").lower()
    if ctype and "html" not in ctype and "xml" not in ctype:
        report.skipped_reason = f"non_html:{ctype.split(';', 1)[0]}"
        return report

    skip = _detect_antibot(status, headers, body)
    if skip is not None:
        report.skipped_reason = skip
        return report

    # Parse main HTML
    parsed = analyze_html(body)
    report.foreign_resources = parsed["foreign_resources"]
    report.has_foreign_resources = parsed["has_foreign_resources"]
    report.forms = parsed["forms"]
    report.total_forms = parsed["total_forms"]
    report.pii_forms_count = parsed["pii_forms_count"]
    report.forms_missing_policy_link = parsed["forms_missing_policy_link"]
    report.forms_missing_separate_consent = parsed["forms_missing_separate_consent"]
    report.forms_with_prechecked_checkbox = parsed["forms_with_prechecked_checkbox"]
    report.forms_without_checkbox = parsed["forms_without_checkbox"]
    report.page_has_policy_link = parsed["page_has_policy_link"]
    report.page_has_separate_consent_link = parsed["page_has_separate_consent_link"]
    report.has_cookie_banner_html = parsed["has_cookie_banner_html"]
    report.meta_noindex = parsed["meta_noindex"]
    report.header_noindex = "noindex" in headers.get("x-robots-tag", "").lower()

    # Determine canonical origin after redirects (e.g. www.example.ru)
    final_parts = urllib.parse.urlsplit(final_url)
    origin = f"{final_parts.scheme}://{final_parts.netloc}"

    # 4. robots.txt
    r_status, _, _, r_body, _ = _http_get(f"{origin}/robots.txt", timeout=timeout, follow_redirects=True)
    report.robots_status = r_status
    if r_status == 200 and r_body:
        disallow_all, has_sitemap = check_robots_txt(r_body)
        report.robots_disallow_all = disallow_all
        report.robots_has_sitemap = has_sitemap

    # 5. Soft 404 probe
    p_status, p_final, _, _, _ = _http_get(
        f"{origin}{PROBE_404_PATH}", timeout=timeout, follow_redirects=True
    )
    report.probe_404_status = p_status
    if p_status == 200:
        report.soft_404 = True
    elif p_status in (301, 302) and p_final.rstrip("/") == origin.rstrip("/"):
        report.soft_404 = True

    report.ok = True
    return report


def aggregate_reports(reports: list[SiteReport]) -> BatchSummary:
    """Compute anonymized aggregate statistics across a batch of SiteReport objects."""
    ok_reports = [r for r in reports if r.ok]
    foreign_by_cat: dict[str, int] = {}
    for cat, _ in FOREIGN_RESOURCE_RULES:
        foreign_by_cat[cat] = sum(1 for r in ok_reports if cat in r.foreign_resources)

    pii_sites = [r for r in ok_reports if r.pii_forms_count > 0]

    return BatchSummary(
        total_attempted=len(reports),
        parsed_count=len(ok_reports),
        skipped_count=len(reports) - len(ok_reports),
        https_ok=sum(1 for r in ok_reports if r.uses_https and r.ssl_valid),
        http_redirect_missing=sum(1 for r in ok_reports if r.http_redirects_to_https is False),
        ssl_invalid_or_expiring_14d=sum(
            1 for r in ok_reports if (not r.ssl_valid) or (r.ssl_days_left is not None and r.ssl_days_left <= 14)
        ),
        with_foreign_resources=sum(1 for r in ok_reports if r.has_foreign_resources),
        foreign_by_category=foreign_by_cat,
        sites_with_pii_forms=len(pii_sites),
        pii_sites_missing_policy_in_form=sum(1 for r in pii_sites if r.forms_missing_policy_link > 0),
        pii_sites_missing_separate_consent=sum(1 for r in pii_sites if r.forms_missing_separate_consent > 0),
        pii_sites_with_prechecked_checkbox=sum(1 for r in pii_sites if r.forms_with_prechecked_checkbox > 0),
        pii_sites_without_checkbox=sum(1 for r in pii_sites if r.forms_without_checkbox > 0),
        sites_without_page_policy_link=sum(1 for r in ok_reports if not r.page_has_policy_link),
        sites_without_page_separate_consent=sum(1 for r in ok_reports if not r.page_has_separate_consent_link),
        sites_without_cookie_banner_html=sum(1 for r in ok_reports if not r.has_cookie_banner_html),
        robots_missing_or_error=sum(1 for r in ok_reports if r.robots_status != 200),
        robots_disallow_all=sum(1 for r in ok_reports if r.robots_disallow_all),
        noindex_detected=sum(1 for r in ok_reports if r.meta_noindex or r.header_noindex),
        soft_404_detected=sum(1 for r in ok_reports if r.soft_404),
    )
