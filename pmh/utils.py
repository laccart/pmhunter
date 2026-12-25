"""Shared helpers: logging, URL handling, hashing, file IO."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
from dataclasses import asdict, is_dataclass
from typing import Any, Iterable
from urllib.parse import urljoin, urlparse, urlunparse

# --------------------------------------------------------------------------
# terminal output
# --------------------------------------------------------------------------

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()


class C:
    RESET = "" if _NO_COLOR else "\033[0m"
    BOLD = "" if _NO_COLOR else "\033[1m"
    DIM = "" if _NO_COLOR else "\033[2m"
    RED = "" if _NO_COLOR else "\033[31m"
    GREEN = "" if _NO_COLOR else "\033[32m"
    YELLOW = "" if _NO_COLOR else "\033[33m"
    BLUE = "" if _NO_COLOR else "\033[34m"
    MAGENTA = "" if _NO_COLOR else "\033[35m"
    CYAN = "" if _NO_COLOR else "\033[36m"
    GREY = "" if _NO_COLOR else "\033[90m"


SEVERITY_COLOR = {
    "CRITICAL": C.MAGENTA + C.BOLD,
    "HIGH": C.RED + C.BOLD,
    "MEDIUM": C.YELLOW,
    "LOW": C.BLUE,
    "INFO": C.GREY,
}

_VERBOSE = False
_QUIET = False


def set_verbosity(verbose: bool = False, quiet: bool = False) -> None:
    global _VERBOSE, _QUIET
    _VERBOSE = verbose
    _QUIET = quiet


def log(msg: str = "") -> None:
    if not _QUIET:
        print(msg)


def info(msg: str) -> None:
    log(f"{C.CYAN}[*]{C.RESET} {msg}")


def good(msg: str) -> None:
    log(f"{C.GREEN}[+]{C.RESET} {msg}")


def warn(msg: str) -> None:
    log(f"{C.YELLOW}[!]{C.RESET} {msg}")


def err(msg: str) -> None:
    print(f"{C.RED}[-]{C.RESET} {msg}", file=sys.stderr)


def dbg(msg: str) -> None:
    if _VERBOSE and not _QUIET:
        print(f"{C.GREY}[d] {msg}{C.RESET}")


def sev(severity: str) -> str:
    return f"{SEVERITY_COLOR.get(severity, '')}{severity}{C.RESET}"


# --------------------------------------------------------------------------
# url helpers
# --------------------------------------------------------------------------

JS_EXT_RE = re.compile(r"\.(?:js|mjs|cjs|jsx|ts|tsx)(?:$|[?#])", re.I)


def safe_urlparse(url: str):
    """urlparse that never raises.

    A single malformed line in a `-l targets.txt` (`http://[not a url`) makes
    urlparse raise ValueError, which used to abort the whole scan with a
    traceback instead of skipping that one target.
    """
    try:
        return urlparse(url)
    except ValueError:
        return urlparse("")


def normalise_url(raw: str) -> str:
    raw = raw.strip().strip('"').strip("'")
    if not raw:
        return ""
    if raw.startswith("//"):
        raw = "https:" + raw
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    p = safe_urlparse(raw)
    if not p.netloc:
        return ""
    try:
        return urlunparse(p)
    except ValueError:
        return ""


def looks_like_js(url: str) -> bool:
    p = safe_urlparse(url)
    return bool(JS_EXT_RE.search(p.path + ("?" + p.query if p.query else "")))


def host_of(url: str) -> str:
    return safe_urlparse(url).netloc.lower()


def origin_of(url: str) -> str:
    p = safe_urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def registrable_hint(host: str) -> str:
    """Cheap eTLD+1 guess - good enough for scope grouping, not for policy."""
    host = host.split(":")[0].strip("[]")
    # an IP literal has no registrable domain; trimming it to its last two labels
    # would make 10.0.0.1 and 127.0.0.1 both "0.1" and collapse two different
    # hosts into one scope
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = ".".join(parts[-2:])
    multi = {
        "co.uk", "com.br", "com.au", "co.jp", "co.in", "com.tr", "com.mx",
        "co.kr", "com.cn", "co.za", "com.sg", "org.uk", "net.au", "gov.uk",
    }
    if two in multi and len(parts) >= 3:
        return ".".join(parts[-3:])
    return two


def canon_url(url: str) -> str:
    """Canonical form for de-duplication: lowercase host, explicit root path.

    Keeps a crawl from spending two of its page slots on `https://t.com` and
    `https://t.com/`, which are the same document.
    """
    p = safe_urlparse(url)
    if not p.netloc:
        return url
    try:
        return urlunparse((p.scheme.lower(), p.netloc.lower(), p.path or "/",
                           p.params, p.query, ""))
    except ValueError:
        return url


# --------------------------------------------------------------------------
# address scoping
# --------------------------------------------------------------------------

# names that resolve inside a network rather than on the public internet; they
# are blocked by name as well as by address so a DNS failure is not a bypass
_INTERNAL_NAME_RE = re.compile(
    r"(?:^|\.)(?:local|internal|intranet|corp|lan|home\.arpa)$", re.I)

_resolve_cache: dict = {}


def resolved_ips(host: str) -> list:
    """Every address a host resolves to (cached). Empty list if it does not."""
    host = host.split(":")[0].strip("[]")
    if host in _resolve_cache:
        return _resolve_cache[host]
    try:
        ip = ipaddress.ip_address(host)
        out = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
            out = dedupe_objs(ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos)
        except Exception:
            out = []
    _resolve_cache[host] = out
    return out


def dedupe_objs(items: Iterable) -> list:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def private_reason(url: str) -> str:
    """Why this URL points somewhere off the public internet, or "" if it does not.

    Loopback is deliberately allowed: pmhunter's own PoC harness, the test lab and
    a developer's local build all live there. What is refused by default is the
    rest of the private space - RFC1918/CGNAT/unique-local ranges and, above all,
    the 169.254.169.254 cloud metadata service, which is where a redirect or a
    crawled link can quietly drag a scan that was aimed at a public target.
    """
    host = host_of(url).split(":")[0].strip("[]")
    if not host:
        return ""
    if _INTERNAL_NAME_RE.search(host) and not host.lower().endswith(".localhost"):
        return f"{host} is an internal-only name"
    ips = resolved_ips(host)
    if not ips:
        return ""  # unresolvable: the request will fail on its own
    for ip in ips:
        if ip.is_loopback:
            continue
        if ip.is_link_local:
            return (f"{host} resolves to link-local {ip}"
                    + (" (cloud metadata service)" if str(ip).startswith("169.254.169.254")
                       else ""))
        if ip.is_private or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return f"{host} resolves to non-public address {ip}"
        if ip.version == 4 and ipaddress.ip_address("100.64.0.0") <= ip <= \
                ipaddress.ip_address("100.127.255.255"):
            return f"{host} resolves to carrier-grade NAT address {ip}"
    return ""


def absolutise(base: str, ref: str) -> str:
    try:
        return urljoin(base, ref)
    except Exception:
        return ref


def sha1(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha1(data).hexdigest()


# --------------------------------------------------------------------------
# misc
# --------------------------------------------------------------------------

def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def write_file(path: str, content: str) -> str:
    ensure_dir(os.path.dirname(os.path.abspath(path)))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return path


def read_lines(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]


def json_default(obj: Any):
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, set):
        return sorted(obj)
    return str(obj)


def dump_json(obj: Any, indent: int = 2) -> str:
    return json.dumps(obj, indent=indent, default=json_default, ensure_ascii=False)


def js_inline_json(text: str) -> str:
    """Make a JSON document safe to paste inside an inline <script> block.

    Only the string values of a JSON document can contain these characters, and
    inside a JS string literal the escapes mean exactly the same thing - so the
    result still parses as the same JSON and the same object literal.
    """
    return (text.replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("&", "\\u0026")
                .replace(" ", "\\u2028")
                .replace(" ", "\\u2029"))


def js_str(value: Any) -> str:
    """JSON safe to paste inside an inline <script> block.

    json.dumps on its own is not: every string a PoC page embeds - the target URL,
    a handler label, an allow-listed origin, the payload itself - is copied out of
    the target's own markup or built from a payload, and one containing
    "</script>" would close the block and run as the PoC's origin, which is the
    collector's origin too. Escaping the three markup characters and the two JS
    line terminators makes the value inert wherever it lands.
    """
    return js_inline_json(json.dumps(value, default=json_default))


_UNSAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9:_.\-/]")


def safe_label(label: str) -> str:
    """A payload label reduced to the form it can survive in a canary.

    The label travels three ways - inside a single-quoted JS string in the
    canary, as a `label=` query parameter on the beacon URL, and in a file name -
    and evidence is credited back to a payload by matching the form that came
    back against the form that was sent. That only works while *every* producer
    uses this one transform: `confirm` used to delete the unsafe characters while
    `poc` replaced them, so the same payload was called two different things in
    hits.jsonl depending on whether the run or the hunter fired it.

    Substitution rather than deletion, so `type=a&b` and `type=ab` cannot reduce
    to the same label and steal each other's evidence.
    """
    return _UNSAFE_LABEL_RE.sub("_", label or "")[:60]


def dedupe(items: Iterable[str]) -> list[str]:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def snippet(text: str, start: int, end: int, pad: int = 0) -> str:
    a = max(0, start - pad)
    b = min(len(text), end + pad)
    return text[a:b]


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, max(0, index)) + 1


def clamp(text: str, n: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 3] + "..."
