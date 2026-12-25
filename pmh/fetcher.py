"""
Acquisition layer: turn a target (page or JS URL) into JavaScript assets.

Input shapes supported by the CLI, all funnelled through here:
  * https://target.com            -> fetch HTML, harvest inline + external JS
  * https://cdn.target.com/app.js -> fetch the script directly
  * a file with a list of either
  * a local .js / .html file or a directory of them (offline triage)
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from typing import Iterable

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import utils as U

requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/125.0 Safari/537.36 pmhunter/1.0")

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.I)
INLINE_SCRIPT_RE = re.compile(
    r"<script(?![^>]*\bsrc\s*=)([^>]*)>(.*?)</script\s*>", re.I | re.S)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)")
LINK_RE = re.compile(r"<a[^>]+href\s*=\s*[\"']([^\"'#]+)[\"']", re.I)
# types whose body is not JavaScript. `module` is deliberately NOT here: an
# inline <script type="module"> is JavaScript, and skipping it lost every handler
# a modern bundle registers from inline module code.
NON_JS_TYPE_RE = re.compile(r"\b(?:importmap|speculationrules|application/json|"
                            r"text/template|text/x-template|application/ld\+json)\b", re.I)
# the content attribute is quoted with " or ', and a CSP is full of the other quote
# character - match on the actual delimiter instead of "any quote"
META_CSP_RE = re.compile(r"<meta[^>]+http-equiv=[\"']?content-security-policy[\"']?"
                         r"[^>]*?content=([\"'])(.*?)\1", re.I | re.S)


@dataclass
class Asset:
    """One unit of JavaScript to analyse."""
    url: str                 # canonical location (or page_url#inline-N)
    source: str
    kind: str = "external"   # external | inline | sourcemap | local
    page_url: str = ""       # page it was discovered on ("" for direct JS input)
    status: int = 0
    content_type: str = ""
    sha1: str = ""
    size: int = 0
    third_party: bool = False

    def __post_init__(self):
        self.size = len(self.source)
        self.sha1 = U.sha1(self.source)

    @property
    def label(self) -> str:
        return self.url


@dataclass
class PageContext:
    """Everything about the page that changes how a PoC must be delivered."""
    url: str = ""
    status: int = 0
    final_url: str = ""
    xfo: str = ""
    csp: str = ""
    frame_ancestors: str = ""
    script_src: str = ""
    inline_js: bool = True          # can an injected event handler / inline script run?
    eval_allowed: bool = True
    csp_note: str = "no Content-Security-Policy seen"
    framable: bool = True
    framable_reason: str = "no X-Frame-Options / frame-ancestors seen"
    cookies_samesite: str = ""
    title: str = ""
    headers: dict = field(default_factory=dict)
    error: str = ""

    @property
    def delivery(self) -> str:
        return "iframe" if self.framable else "popup"


# frame-ancestors sources that let an *arbitrary* page frame the target. A host
# wildcard (`https://*.partner.com`) is not one of them - an attacker would have
# to own a subdomain of that host - so treating it as framable picks the iframe
# delivery for a page that will refuse the frame, and an exploitable handler comes
# back as a silent "no signal".
_FRAME_ANCESTORS_ANY = {"*", "*:*", "http:", "https:", "http://*", "https://*",
                        "ws:", "wss:"}


def _frame_ancestors_allow_anyone(value: str) -> bool:
    return any(tok.strip().strip("'\"").rstrip("/").lower() in _FRAME_ANCESTORS_ANY
               for tok in value.split())


# the three values page_context() records for cookies_samesite; two of them mean
# the browser withholds the cookie from a cross-site frame or popup
SAMESITE_NONE = "None"
SAMESITE_EXPLICIT = "Lax/Strict"
SAMESITE_DEFAULT = "unset (browser default Lax)"


def samesite_blocks_cross_site(value: str) -> bool:
    """Would a browser withhold this page's cookies from a cross-site delivery?

    The caller used to test `cookies_samesite in ("Lax", "Strict")`, and
    page_context has never produced either of those strings - so the one
    explanation that tells a hunter why a logged-in handler was simply not there
    could not fire on any target. An unset SameSite counts too: the browser
    default is Lax.
    """
    return value in (SAMESITE_EXPLICIT, SAMESITE_DEFAULT)


def split_policies(header_value: str) -> list:
    """The individual policies in one Content-Security-Policy value.

    A comma in the header separates two policies, and `requests` joins repeated
    headers with ", " as well - so one string can carry several, each of which
    the browser enforces on its own.
    """
    return [p.strip() for p in (header_value or "").split(",") if p.strip()]


def _analyse_csp(ctx: PageContext, html: str) -> None:
    """Decide whether an injected inline handler could actually run.

    A postMessage HTML-injection finding is only DOM XSS if the page's CSP lets
    the injected handler execute; otherwise it is still markup injection, but the
    report has to say so.
    """
    policies = split_policies(ctx.csp)
    for mm in META_CSP_RE.finditer(html):
        policies.extend(split_policies(mm.group(2)))
    if not policies:
        return
    # Every policy is enforced independently and the strictest one wins, so a
    # page may only run injected inline script when *all* of them allow it.
    # Reading the first policy and stopping called a page with an
    # `'unsafe-inline'` header and a nonce-based <meta> CSP wide open, and the
    # report then claimed DOM XSS on a page where the injected handler never
    # runs - the inflation `apply_page_context` exists to prevent.
    restrictive = []
    for pol in policies:
        m = re.search(r"(?:^|;)\s*script-src(?:-elem)?\s([^;]*)", pol, re.I)
        if not m:
            m = re.search(r"(?:^|;)\s*default-src\s([^;]*)", pol, re.I)
        if not m:
            continue            # this policy does not govern script at all
        directive = m.group(1).strip()
        low = directive.lower()
        has_unsafe_inline = "'unsafe-inline'" in low
        # a nonce/hash source list makes 'unsafe-inline' inert in CSP2+ browsers
        has_nonce_or_hash = ("'nonce-" in low or "'sha256-" in low
                             or "'sha384-" in low or "'sha512-" in low)
        allows_inline = has_unsafe_inline and not has_nonce_or_hash
        restrictive.append((directive, allows_inline, "'unsafe-eval'" in low))
    if not restrictive:
        ctx.csp_note = "CSP present but no script-src/default-src - inline script unrestricted"
        return
    ctx.inline_js = all(a for _d, a, _e in restrictive)
    ctx.eval_allowed = all(e for _d, _a, e in restrictive)
    # name the policy that does the blocking, not whichever came first
    blocking = next((d for d, a, _e in restrictive if not a), restrictive[0][0])
    ctx.script_src = blocking
    plural = (f" ({len(restrictive)} policies enforced together)"
              if len(restrictive) > 1 else "")
    if ctx.inline_js:
        ctx.csp_note = (f"script-src {blocking}{plural} - 'unsafe-inline' allows "
                        f"injected handlers")
    else:
        ctx.csp_note = (f"script-src {blocking}{plural} - injected inline handlers "
                        f"(onerror=, javascript:) are blocked"
                        + (", and eval() is blocked" if not ctx.eval_allowed else
                           ", but eval() is allowed ('unsafe-eval')"))


# a header whose value is a credential: it identifies the hunter's session and
# must never travel to a host outside the target's own registrable domain
CREDENTIAL_HEADER_RE = re.compile(
    r"^(?:cookie|authorization|proxy-authorization|x-csrf[-_]?token|x-xsrf[-_]?token)$"
    r"|(?:^|[-_])(?:auth|token|session|secret|api[-_]?key|apikey|password|bearer)"
    r"(?:$|[-_])", re.I)

MAX_REDIRECTS = 6


class Fetcher:
    def __init__(self, timeout: int = 20, proxy: str = "", insecure: bool = True,
                 headers: dict | None = None, cookie: str = "", delay: float = 0.0,
                 max_bytes: int = 8_000_000, retries: int = 1,
                 scope: Iterable[str] | None = None, allow_private: bool = False):
        self.timeout = timeout
        self.delay = delay
        self.max_bytes = max_bytes
        self.allow_private = allow_private
        # registrable domains the credentials belong to
        self.scope = {U.registrable_hint(h) for h in (scope or []) if h}
        self.session = requests.Session()
        self.session.verify = not insecure
        self.session.headers.update({"User-Agent": DEFAULT_UA,
                                     "Accept": "*/*",
                                     "Accept-Language": "en-US,en;q=0.9"})
        # Credentials are held back from the session and attached per request, so
        # a third-party CDN script, an off-host redirect or a crawl that wanders
        # never receives the hunter's session. Non-credential custom headers (a
        # program's required identification header, a UA override) still go
        # everywhere, which is what those are for.
        self.credentials: dict = {}
        for k, v in (headers or {}).items():
            if CREDENTIAL_HEADER_RE.search(k):
                self.credentials[k] = v
            else:
                self.session.headers[k] = v
        if cookie:
            self.credentials["Cookie"] = cookie
        self._warned_scope: set = set()
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        adapter = HTTPAdapter(max_retries=Retry(total=retries, backoff_factor=0.4,
                                                status_forcelist=[429, 502, 503, 504],
                                                allowed_methods=["GET"]),
                              pool_maxsize=32)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self._cache: dict = {}

    # ------------------------------------------------------------------
    def in_scope(self, url: str) -> bool:
        """Does this URL belong to a registrable domain the credentials are for?"""
        if not self.scope:
            return True
        return U.registrable_hint(U.host_of(url)) in self.scope

    def _allowed(self, url: str) -> bool:
        """Refuse a request that leaves the public internet, unless told otherwise."""
        if self.allow_private:
            return True
        reason = U.private_reason(url)
        if not reason:
            return True
        if reason not in self._warned_scope:
            self._warned_scope.add(reason)
            U.warn(f"refusing {U.clamp(url, 70)}: {reason} "
                   f"(pass --allow-private to scan internal hosts)")
        return False

    def _creds_for(self, url: str) -> dict:
        if not self.credentials:
            return {}
        if self.in_scope(url):
            return dict(self.credentials)
        host = U.host_of(url)
        if host not in self._warned_scope:
            self._warned_scope.add(host)
            U.dbg(f"credentials withheld from out-of-scope host {host}")
        return {}

    def get(self, url: str):
        if url in self._cache:
            return self._cache[url]
        if self.delay:
            time.sleep(self.delay)
        try:
            r = self._follow(url)
            if r is None:
                self._cache[url] = None
                return None
            body = r.raw.read(self.max_bytes, decode_content=True) or b""
            try:
                text = body.decode(r.encoding or "utf-8", "replace")
            except (LookupError, TypeError):
                text = body.decode("utf-8", "replace")
            r._pmh_text = text  # type: ignore[attr-defined]
            self._cache[url] = r
            return r
        except Exception as exc:
            U.dbg(f"fetch failed {url}: {exc}")
            self._cache[url] = None
            return None

    def _follow(self, url: str):
        """GET with the redirect chain walked by hand.

        requests would follow the chain itself, but then every hop reuses the
        headers of the first one: a target that redirects to an internal address
        or to a third party would be handed the hunter's Cookie anyway, and the
        private-address check would only ever see the URL that was typed. Judging
        each hop on its own is the point.
        """
        seen = set()
        for _ in range(MAX_REDIRECTS + 1):
            if not self._allowed(url):
                return None
            r = self.session.get(url, timeout=self.timeout, allow_redirects=False,
                                 stream=True, headers=self._creds_for(url))
            if not r.is_redirect or not r.headers.get("location"):
                return r
            nxt = U.absolutise(r.url, r.headers["location"])
            if not nxt.lower().startswith(("http://", "https://")):
                U.dbg(f"stopping at non-http redirect {U.clamp(nxt, 80)}")
                return r
            if nxt in seen:
                U.dbg(f"redirect loop at {U.clamp(nxt, 80)}")
                return r
            seen.add(nxt)
            r.close()
            url = nxt
        U.dbg(f"too many redirects from {U.clamp(url, 80)}")
        return None

    @staticmethod
    def text_of(resp) -> str:
        return getattr(resp, "_pmh_text", "") if resp is not None else ""

    # ------------------------------------------------------------------
    def page_context(self, url: str, resp=None) -> PageContext:
        ctx = PageContext(url=url)
        r = resp if resp is not None else self.get(url)
        if r is None:
            ctx.error = "request failed"
            ctx.framable = True
            ctx.framable_reason = "unknown (page could not be fetched)"
            return ctx
        html = self.text_of(r)
        ctx.status = r.status_code
        ctx.final_url = r.url
        ctx.headers = {k.lower(): v for k, v in r.headers.items()}
        ctx.xfo = ctx.headers.get("x-frame-options", "")
        ctx.csp = ctx.headers.get("content-security-policy", "")
        m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        if m:
            ctx.title = U.clamp(m.group(1), 90)
        # frame-ancestors is a *header-only* directive: the CSP specification says
        # it is ignored when the policy is delivered in a <meta> element, and no
        # browser enforces it there. Honouring a meta copy marked a page that
        # frames perfectly well as "not framable", which drops the iframe delivery
        # and, for a frame-gated listener, buries a live handler as INFO with no
        # PoC at all.
        # Every policy is enforced on its own and the strictest wins - the same
        # rule rule 36 applied to script-src, which this directive was left out
        # of. Stopping at the first `frame-ancestors` read a page carrying
        # `frame-ancestors *` from an edge policy and `frame-ancestors 'none'`
        # from the app as framable, picked the iframe delivery for a frame the
        # browser refuses, and returned a silent "no signal".
        fa_all = []
        for pol in split_policies(ctx.csp):
            fam = re.search(r"frame-ancestors([^;]*)", pol, re.I)
            if fam and fam.group(1).strip():
                fa_all.append(fam.group(1).strip())
        # the one that decides: the first that does NOT let an arbitrary page frame it
        fa = next((v for v in fa_all if not _frame_ancestors_allow_anyone(v)),
                  fa_all[0] if fa_all else "")
        meta_fa = ""
        for mm in META_CSP_RE.finditer(html):
            fam = re.search(r"frame-ancestors([^;]*)", mm.group(2), re.I)
            if fam and not meta_fa:
                meta_fa = fam.group(1).strip()
        if meta_fa and not fa:
            U.dbg(f"ignoring meta-delivered frame-ancestors {meta_fa!r} - browsers do "
                  f"not enforce frame-ancestors from a <meta> tag")
        ctx.frame_ancestors = fa
        _analyse_csp(ctx, html)
        xfo_l = ctx.xfo.lower()
        if fa:
            if _frame_ancestors_allow_anyone(fa):
                ctx.framable, ctx.framable_reason = True, (
                    f"CSP frame-ancestors {fa} (any origin may frame it)")
            else:
                ctx.framable, ctx.framable_reason = False, f"CSP frame-ancestors {fa}"
        elif "deny" in xfo_l or "sameorigin" in xfo_l:
            ctx.framable, ctx.framable_reason = False, f"X-Frame-Options: {ctx.xfo}"
        elif "allow-from" in xfo_l:
            ctx.framable, ctx.framable_reason = True, (
                f"X-Frame-Options: {ctx.xfo} (ALLOW-FROM is ignored by Chrome/Firefox)")
        # ctx.headers is already lower-cased; reading the raw response map assumed
        # it was case-insensitive, which it is for requests and is not in general
        sc = ctx.headers.get("set-cookie", "")
        if sc:
            ctx.cookies_samesite = (
                SAMESITE_NONE if re.search(r"samesite=none", sc, re.I)
                else SAMESITE_EXPLICIT if re.search(r"samesite=", sc, re.I)
                else SAMESITE_DEFAULT)
        return ctx

    # ------------------------------------------------------------------
    def assets_from_page(self, url: str, include_third_party: bool = True,
                         max_scripts: int = 60, sourcemaps: bool = False):
        """Return (PageContext, [Asset]) for an HTML target."""
        r = self.get(url)
        ctx = self.page_context(url, r)
        assets: list = []
        if r is None:
            return ctx, assets
        html = self.text_of(r)
        base = r.url
        page_host = U.registrable_hint(U.host_of(base))

        for idx, m in enumerate(INLINE_SCRIPT_RE.finditer(html)):
            attrs, code = m.group(1) or "", m.group(2) or ""
            if NON_JS_TYPE_RE.search(attrs):
                continue
            if len(code.strip()) < 20:
                continue
            assets.append(Asset(url=f"{base}#inline-{idx + 1}", source=code,
                                kind="inline", page_url=base, status=ctx.status,
                                content_type="inline/html"))

        srcs = U.dedupe(U.absolutise(base, s) for s in SCRIPT_SRC_RE.findall(html))
        for s in srcs[:max_scripts]:
            if not s.lower().startswith(("http://", "https://")):
                continue
            third = U.registrable_hint(U.host_of(s)) != page_host
            if third and not include_third_party:
                continue
            a = self.fetch_js(s, page_url=base, sourcemaps=sourcemaps)
            for one in a:
                one.third_party = third
                assets.append(one)
        return ctx, assets

    # ------------------------------------------------------------------
    def fetch_js(self, url: str, page_url: str = "", sourcemaps: bool = False):
        out: list = []
        r = self.get(url)
        if r is None:
            return out
        src = self.text_of(r)
        ct = r.headers.get("content-type", "")
        if not src.strip():
            return out
        if "html" in ct.lower() and "<html" in src[:600].lower():
            U.dbg(f"skipping HTML served at {url}")
            return out
        out.append(Asset(url=r.url, source=src, kind="external", page_url=page_url,
                         status=r.status_code, content_type=ct))
        if sourcemaps:
            m = SOURCEMAP_RE.search(src[-4000:] or src)
            if m and not m.group(1).startswith("data:"):
                map_url = U.absolutise(r.url, m.group(1))
                mr = self.get(map_url)
                if mr is not None and mr.status_code == 200:
                    try:
                        import json as _json
                        data = _json.loads(self.text_of(mr))
                        names = data.get("sources") or []
                        for i, content in enumerate(data.get("sourcesContent") or []):
                            if not content or len(content) < 40:
                                continue
                            nm = names[i] if i < len(names) else f"src-{i}"
                            out.append(Asset(url=f"{map_url}::{nm}", source=content,
                                             kind="sourcemap", page_url=page_url,
                                             status=200, content_type="sourcemap"))
                    except Exception as exc:
                        U.dbg(f"sourcemap parse failed {map_url}: {exc}")
        return out

    # ------------------------------------------------------------------
    def crawl_pages(self, url: str, depth: int = 1, max_pages: int = 10):
        """Light same-host BFS to widen script discovery (depth 0 = just `url`)."""
        seen, queue, pages = {U.canon_url(url)}, [(url, 0)], []
        host = U.host_of(url)
        while queue and len(pages) < max_pages:
            cur, d = queue.pop(0)
            pages.append(cur)
            if d >= depth:
                continue
            r = self.get(cur)
            if r is None or "html" not in r.headers.get("content-type", "").lower():
                continue
            for href in LINK_RE.findall(self.text_of(r)):
                nxt = U.absolutise(r.url, href)
                key = U.canon_url(nxt)
                if U.host_of(nxt) != host or key in seen:
                    continue
                if re.search(r"\.(?:png|jpe?g|gif|svg|css|pdf|zip|woff2?|ico|mp4)$",
                             U.safe_urlparse(nxt).path, re.I):
                    continue
                seen.add(key)
                queue.append((nxt, d + 1))
        return pages


# --------------------------------------------------------------------------
# local input
# --------------------------------------------------------------------------

def local_page_context(path: str, html: str) -> PageContext:
    """Offline HTML has no response headers, but a meta CSP is still readable."""
    url = "file:///" + os.path.abspath(path).replace("\\", "/")
    ctx = PageContext(url=url, final_url=url, status=200)
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if m:
        ctx.title = U.clamp(m.group(1), 90)
    _analyse_csp(ctx, html)
    # frame-ancestors in a <meta> is ignored by every browser (header-only
    # directive), so it is recorded but never allowed to decide framability -
    # and offline there are no headers to read, so framability is simply unknown
    for mm in META_CSP_RE.finditer(html):
        fam = re.search(r"frame-ancestors([^;]*)", mm.group(2), re.I)
        if fam:
            ctx.frame_ancestors = fam.group(1).strip()
            ctx.framable_reason = (
                f"meta CSP frame-ancestors {ctx.frame_ancestors} - not enforced by "
                f"browsers from a <meta> tag; check the response headers on the live "
                f"page before ruling the iframe delivery out")
    if ctx.csp_note == "no Content-Security-Policy seen":
        ctx.csp_note = ("no CSP visible offline - response headers are not available "
                        "when analysing a local file")
    return ctx


def local_assets(path: str):
    out = []
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for f in files:
                if re.search(r"\.(?:js|mjs|cjs|html?|jsx|ts)$", f, re.I):
                    out.extend(local_assets(os.path.join(root, f)))
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = fh.read()
    except Exception as exc:
        U.err(f"cannot read {path}: {exc}")
        return out
    url = "file:///" + os.path.abspath(path).replace("\\", "/")
    if re.search(r"\.html?$", path, re.I):
        for idx, m in enumerate(INLINE_SCRIPT_RE.finditer(data)):
            if NON_JS_TYPE_RE.search(m.group(1) or ""):
                continue
            code = m.group(2)
            if len(code.strip()) > 20:
                out.append(Asset(url=f"{url}#inline-{idx + 1}", source=code,
                                 kind="inline", page_url=url, status=200))
    else:
        out.append(Asset(url=url, source=data, kind="local", page_url="", status=200))
    return out


def classify_input(raw: str) -> str:
    """Return one of: local, js, page."""
    if os.path.exists(raw):
        return "local"
    u = U.normalise_url(raw)
    if not u:
        return ""
    return "js" if U.looks_like_js(u) else "page"
