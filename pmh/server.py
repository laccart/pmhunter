"""
Local attacker origin + callback collector.

Two jobs:
  * serve the generated PoC directory over http://127.0.0.1:<port> so the PoCs run
    from a real, cross-origin document (file:// origins are opaque and break
    window.open / receiver flows),
  * record canary callbacks on /hit so blind execution is still provable.

Hits are appended to hits.jsonl next to the PoCs and printed live.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import utils as U

HITS: list = []
_SEEN: set = set()
_LOCK = threading.Lock()

MAX_BODY = 512 * 1024      # a callback is a few hundred bytes; anything else is noise
MAX_VALUE = 8 * 1024       # per captured field
MAX_FIELDS = 40
# the only Host values a browser can legitimately produce for this server; any
# other means a page resolved some name of its own to 127.0.0.1 (DNS rebinding)
# to read the PoC directory and the recorded hits out of the loopback origin
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}

# the beacon response: a 1x1 GIF. Its Content-Length used to be hard-coded to 43
# against a 42-byte body, so every beacon left the browser waiting for a byte
# that never came - measure it instead.
_PIXEL = bytes.fromhex("47494638396101000100800000ffffff00000021f90401000000002c"
                       "000000000100010000020144003b")


class _Handler(SimpleHTTPRequestHandler):
    directory_root = "."
    hits_path = "hits.jsonl"
    quiet = False
    ping_token = ""

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=self.directory_root, **kw)

    def log_message(self, fmt, *args):  # noqa: D401 - silence stock logging
        if not self.quiet:
            U.dbg("http %s" % (fmt % args))

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    # ------------------------------------------------------------------
    def _host_ok(self) -> bool:
        """Reject anything that did not address the server as loopback."""
        host = (self.headers.get("Host") or "").strip().lower()
        if host.startswith("["):
            # IPv6 literal, with or without a port: keep the bracketed address
            close = host.find("]")
            host = host[:close + 1] if close > 0 else host
        elif ":" in host:
            host = host.rsplit(":", 1)[0]
        if host in _LOCAL_HOSTS:
            return True
        self.send_error(421, "Misdirected Request")
        U.warn(f"blocked request for Host {host!r} - the collector only answers to "
               f"127.0.0.1 (possible DNS rebinding)")
        return False

    def list_directory(self, path):
        # the PoC directory holds target evidence and the hit log; a browsable
        # index invites anything running on the machine to enumerate it
        self.send_error(404, "No listing")
        return None

    def do_GET(self):
        if not self._host_ok():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/__pmh_ping":
            body = self.ping_token.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path in ("/hit", "/hit/"):
            self._record(parse_qs(parsed.query))
            self.send_response(200)
            self.send_header("Content-Type", "image/gif")
            self.send_header("Content-Length", str(len(_PIXEL)))
            # the canary beacons from the victim origin, so this one endpoint has
            # to answer cross-origin; nothing it returns is readable data
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.end_headers()
            self.wfile.write(_PIXEL)
            return
        if parsed.path in ("/hits", "/hits.json"):
            # readback of captured evidence: same-origin only, no ACAO
            body = U.dump_json(HITS).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return super().do_GET()

    def do_HEAD(self):
        if not self._host_ok():
            return
        return super().do_HEAD()

    def do_POST(self):
        if not self._host_ok():
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY:
            self.send_error(413, "Payload too large")
            return
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw": raw}
        if not isinstance(data, dict):
            data = {"raw": data}
        self._record({k: [v] for k, v in data.items()})
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def do_OPTIONS(self):
        """Answer the Local/Private Network Access preflight for /hit.

        A public https victim calling into loopback is a local-network request.
        Under the header-based model Chrome first sends a preflight carrying
        `Access-Control-Request-Private-Network: true` and drops the callback
        unless the answer grants it - which is how a canary that fired perfectly
        well leaves hits.jsonl empty and a hand-run PoC looks like a dud.

        Only /hit is granted, and only the write side: `Host` is still held to
        loopback, `/hits` still has no ACAO, and the directory still has no
        listing, so this widens what a page may *send* here and nothing it may
        read back. Chrome's newer permission-based LNA cannot be satisfied from
        the server side at all; pmhunter's own browser handles that with a launch
        flag instead (see `Confirmer.__enter__`).
        """
        if not self._host_ok():
            return
        path = urlparse(self.path).path
        if path not in ("/hit", "/hit/"):
            self.send_error(404, "No preflight here")
            return
        requested = self.headers.get("Access-Control-Request-Headers", "")
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        if requested:
            self.send_header("Access-Control-Allow-Headers", requested[:MAX_VALUE])
        if self.headers.get("Access-Control-Request-Private-Network", "").lower() == "true":
            self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _record(self, params: dict):
        hit = {}
        for k, v in list(params.items())[:MAX_FIELDS]:
            val = v[0] if isinstance(v, list) and v else v
            if isinstance(val, str) and len(val) > MAX_VALUE:
                val = val[:MAX_VALUE] + f"...[truncated, {len(val)} bytes]"
            hit[str(k)[:120]] = val
        hit["_time"] = U.now_iso()
        hit["_ua"] = (self.headers.get("User-Agent", "") or "")[:MAX_VALUE]
        hit["_referer"] = (self.headers.get("Referer", "") or "")[:MAX_VALUE]
        key = (hit.get("fid"), hit.get("label"))
        with _LOCK:
            HITS.append(hit)
            first = key not in _SEEN
            _SEEN.add(key)
            try:
                with open(self.hits_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(hit, ensure_ascii=False) + "\n")
            except Exception:
                pass
        # a sink like `innerHTML +=` re-renders every earlier payload, so the same
        # canary calls back repeatedly - log each one, announce each one once
        if first:
            U.good(f"CALLBACK {hit.get('fid', '?')} [{hit.get('label', '?')}] "
                   f"from {hit.get('d') or hit.get('o') or self.client_address[0]}")


class _Collector(ThreadingHTTPServer):
    # SO_REUSEADDR on Windows lets a second process bind a port another process
    # already owns; the bind then succeeds and the requests go to whoever answers
    # first. That is how a collector silently ends up serving nothing and every
    # confirmation comes back "no signal" against a target that was exploitable.
    allow_reuse_address = False
    daemon_threads = True


def _owns_port(base: str, token: str, timeout: float = 3.0) -> bool:
    """Is the server answering on this port actually ours?"""
    import urllib.request
    try:
        with urllib.request.urlopen(f"{base}/__pmh_ping", timeout=timeout) as r:
            return r.read().decode("utf-8", "replace").strip() == token
    except Exception:
        return False


def serve(directory: str, port: int = 8899, background: bool = True,
          quiet: bool = True, tries: int = 12):
    """Start the collector on a port we provably own. Returns (base_url, httpd).

    The requested port is tried first, then the next few, then an ephemeral one.
    Every candidate is proved by asking it for a token only this process knows -
    a bind that "succeeded" but landed on someone else's listener is rejected.
    """
    import secrets

    token = secrets.token_hex(16)
    candidates = [port + i for i in range(tries)] + [0]
    last_exc = None
    for cand in candidates:
        try:
            handler = type("_H", (_Handler,), {
                "directory_root": directory,
                "hits_path": f"{directory.rstrip('/')}/hits.jsonl",
                "quiet": quiet,
                "ping_token": token,
            })
            httpd = _Collector(("127.0.0.1", cand), handler)
        except OSError as exc:
            last_exc = exc
            continue
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        if _owns_port(base, token):
            if cand not in (port, 0):
                U.warn(f"port {port} was taken - the collector is on {base} instead")
            if not background:
                thread.join()
            return base, httpd
        U.dbg(f"port {cand} answered but is not ours - another server owns it")
        httpd.shutdown()
        httpd.server_close()
    raise OSError(f"no usable collector port near {port}"
                  + (f": {last_exc}" if last_exc else ""))


def wait_forever(httpd) -> None:
    """Block the caller while the collector keeps serving, until Ctrl-C.

    `serve()` already runs the accept loop in its own thread. Calling
    `handle_request()` here as well put a second accept loop on the same socket,
    with two threads racing for each connection - so this waits instead of
    serving. KeyboardInterrupt is left to the caller.
    """
    while True:
        time.sleep(0.5)


def hits_for(fid: str):
    with _LOCK:
        return [h for h in HITS if h.get("fid") == fid]
