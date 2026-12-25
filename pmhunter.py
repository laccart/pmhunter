#!/usr/bin/env python3
"""
pmhunter - postMessage vulnerability hunter.

  discover  every message listener reachable from a target (static + runtime)
  analyse   origin/source validation, message shape, tainted sinks
  weaponise generate delivery-correct PoC pages per finding
  confirm   fire the matrix in real Chromium and record what actually executed
  report    JSON + Markdown, with paste-ready submission drafts

Input shapes:
  -u https://target.com              a page: crawl it for inline + external JS
  -u https://cdn.target.com/app.js   a single JavaScript file
  -l list.txt                        a list of either (auto-detected per line)
  -f ./bundle.js | -f ./dir          local file or directory (offline triage)
  --stdin                            read the list from stdin

Authorised testing only: run this against assets you own or that are in scope of
a bug bounty / pentest engagement.
"""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pmh import __version__, BANNER
from pmh import analyzer as A
from pmh import confirm as CF
from pmh import fetcher as F
from pmh import jsparse as J
from pmh import payloads as P
from pmh import poc as POC
from pmh import report as R
from pmh import server as SRV
from pmh import tracker as TR
from pmh import utils as U

SEV_LEVELS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


# --------------------------------------------------------------------------
# argument parsing
# --------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="pmhunter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="postMessage vulnerability discovery, exploitation and confirmation.",
        epilog="""examples:
  pmhunter.py -u https://target.com --confirm
  pmhunter.py -u https://static.target.com/js/app.min.js --page https://app.target.com/
  pmhunter.py -l js-urls.txt -o out --min-severity MEDIUM
  pmhunter.py -l targets.txt --crawl 2 --sourcemaps --confirm --headful
  cat urls.txt | pmhunter.py --stdin --confirm --serve
  pmhunter.py --tracker            # print the DevTools instrumentation snippet
""")
    src = p.add_argument_group("input")
    src.add_argument("-u", "--url", action="append", default=[],
                     help="target page or JavaScript URL (repeatable)")
    src.add_argument("-l", "--list", help="file with one target per line (pages and/or JS URLs)")
    src.add_argument("-f", "--file", action="append", default=[],
                     help="local .js/.html file or directory to analyse")
    src.add_argument("--stdin", action="store_true", help="read targets from stdin")
    src.add_argument("--page", default="",
                     help="page to attack when the input is a bare JS URL "
                          "(defaults to that host's root)")

    disc = p.add_argument_group("discovery")
    disc.add_argument("--crawl", type=int, default=0, metavar="DEPTH",
                      help="follow same-host links to this depth to find more scripts")
    disc.add_argument("--max-pages", type=int, default=10, help="crawl page cap (default 10)")
    disc.add_argument("--max-scripts", type=int, default=60,
                      help="external scripts per page (default 60)")
    disc.add_argument("--sourcemaps", action="store_true",
                      help="fetch sourceMappingURL and analyse original sources")
    disc.add_argument("--no-third-party", action="store_true",
                      help="skip scripts hosted off the target's registrable domain")
    disc.add_argument("--dynamic", action="store_true",
                      help="runtime listener discovery in Chromium (finds handlers that "
                           "static analysis of files cannot see)")

    net = p.add_argument_group("http")
    net.add_argument("--proxy", default="", help="proxy, e.g. http://127.0.0.1:8080 (Burp)")
    net.add_argument("-H", "--header", action="append", default=[],
                     help="extra header 'Name: value' (repeatable)")
    net.add_argument("-b", "--cookie", default="", help="Cookie header value")
    net.add_argument("--timeout", type=int, default=20, help="HTTP timeout seconds")
    net.add_argument("--delay", type=float, default=0.0, help="delay between requests")
    net.add_argument("--threads", type=int, default=6, help="parallel targets (default 6)")
    net.add_argument("--verify-tls", action="store_true", help="verify TLS certificates")
    net.add_argument("--allow-private", action="store_true",
                     help="allow requests to private/link-local addresses and internal "
                          "names (refused by default so a redirect or a crawled link "
                          "cannot pull the scan into an internal network or the cloud "
                          "metadata service)")

    ex = p.add_argument_group("exploitation")
    ex.add_argument("--confirm", action="store_true",
                    help="confirm findings in real Chromium (Playwright)")
    ex.add_argument("--headful", action="store_true", help="show the browser during --confirm")
    ex.add_argument("--slowmo", type=int, default=0, help="slow the browser down (ms)")
    ex.add_argument("--settle", type=int, default=350,
                    help="ms to wait for effects after each message (default 350)")
    ex.add_argument("--max-messages", type=int, default=40,
                    help="payloads per finding (default 40)")
    ex.add_argument("--reuse-browser", action="store_true",
                    help="keep one browser window, HTTP cache and session for the whole "
                         "confirmation run (default: one window at a time, closed "
                         "between findings)")
    ex.add_argument("--browser-restart-every", type=int, default=40, metavar="N",
                    help="retire and relaunch Chromium every N findings (default 40, "
                         "0 to never). A long queue outlives one browser: past a few "
                         "hundred findings the driver dies mid-run, and replacing it "
                         "on a schedule is cheaper than recovering from that. Ignored "
                         "with --reuse-browser, which asks for one continuous session")
    ex.add_argument("--browser-restarts", type=int, default=5, metavar="N",
                    help="how many times a dead browser may be relaunched during a run "
                         "(default 5). When the budget is spent the remaining findings "
                         "are reported NOT TESTED instead of retried forever")
    ex.add_argument("--confirm-severity", default="MEDIUM", choices=SEV_LEVELS,
                    help="only confirm findings at or above this severity (default MEDIUM). "
                         "A reachable handler whose sink the static pass could not see is "
                         "confirmed regardless - its severity is not a measurement, and "
                         "the browser is what settles it (--no-blind-confirm to opt out)")
    ex.add_argument("--no-blind-confirm", action="store_true",
                    help="apply --confirm-severity to every finding, including the ones "
                         "the static pass could not grade (faster on a wide sweep, and "
                         "the way a handler whose sink lives in a helper goes unnoticed)")
    ex.add_argument("--storage-state", default="",
                    help="Playwright storage_state JSON for authenticated targets")
    ex.add_argument("--no-poc", action="store_true", help="skip PoC generation")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--out", default="pmhunter-out", help="output directory")
    out.add_argument("--min-severity", default="LOW", choices=SEV_LEVELS,
                     help="minimum severity to report (default LOW)")
    out.add_argument("--all-senders", action="store_true",
                     help="report every wildcard postMessage, not only sensitive ones")
    out.add_argument("--serve", nargs="?", const=8899, type=int, metavar="PORT",
                     help="serve the PoC directory + callback collector and stay up")
    out.add_argument("--collector", default="",
                     help="external collector base URL for canary callbacks")
    out.add_argument("--fail-on", default="", choices=[""] + SEV_LEVELS,
                     help="exit 2 when a finding at or above this severity exists (CI)")
    out.add_argument("--baseline", default="",
                     help="previous findings.json - tag handlers as NEW/known "
                          "(continuous monitoring of a target's JavaScript)")
    out.add_argument("--only-new", action="store_true",
                     help="with --baseline: report only handlers that were not in it")
    out.add_argument("--tracker", action="store_true",
                     help="write/print the DevTools instrumentation snippet and exit")
    out.add_argument("--show-all", action="store_true",
                     help="print every finding on the console; by default only "
                          "findings confirmed in the browser are printed "
                          "(report.md and findings.json always contain all of them)")
    out.add_argument("-q", "--quiet", action="store_true")
    out.add_argument("-v", "--verbose", action="store_true")
    out.add_argument("--version", action="version", version=f"pmhunter {__version__}")
    return p.parse_args(argv)


def collect_targets(args) -> list:
    raw = list(args.url)
    if args.list:
        raw += U.read_lines(args.list)
    if args.stdin and not sys.stdin.isatty():
        raw += [ln.strip() for ln in sys.stdin if ln.strip()]
    targets = []
    for r in raw:
        n = U.normalise_url(r)
        if n:
            targets.append(n)
        else:
            U.warn(f"skipping unparseable target: {r}")
    targets += list(args.file)
    return U.dedupe(targets)


# --------------------------------------------------------------------------
# scanning
# --------------------------------------------------------------------------

def build_fetcher(args, scope=()) -> F.Fetcher:
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return F.Fetcher(timeout=args.timeout, proxy=args.proxy, insecure=not args.verify_tls,
                     headers=headers, cookie=args.cookie, delay=args.delay,
                     scope=scope, allow_private=args.allow_private)


def split_browser_headers(args) -> tuple:
    """(headers for every request, credentials for in-scope requests only).

    The same split `Fetcher` makes for the HTTP layer, applied to the browser
    phase: a program's identification header belongs on every request, a session
    header belongs only on the target's own domain.

    `-b/--cookie` is deliberately *not* in here. Chromium serves `Cookie` from
    its own jar and ignores one set on an intercepted request, so carrying it
    this way would look like an authenticated confirmation and silently not be
    one. `--storage-state` is the browser's session path.
    """
    headers, creds = {}, {}
    for h in args.header:
        if ":" not in h:
            continue
        k, v = h.split(":", 1)
        k, v = k.strip(), v.strip()
        (creds if F.CREDENTIAL_HEADER_RE.search(k) else headers)[k] = v
    return headers, creds


def scan_target(target: str, args) -> R.ScanResult:
    # the cookie and any auth header the hunter passed belong to this target's
    # domain (plus --page, when a bare JS URL is being attacked against another
    # host); nothing else on the way sees them
    scope = [U.host_of(u) for u in (target, args.page) if u.lower().startswith("http")]
    fetch = build_fetcher(args, scope=scope)
    kind = F.classify_input(target)
    res = R.ScanResult(target=target, input_kind=kind)

    if kind == "local":
        res.assets = F.local_assets(target)
        if os.path.isfile(target) and target.lower().endswith((".html", ".htm")):
            try:
                with open(target, "r", encoding="utf-8", errors="replace") as fh:
                    res.ctx = F.local_page_context(target, fh.read())
            except Exception as exc:
                U.dbg(f"local page context failed for {target}: {exc}")
    elif kind == "js":
        res.assets = fetch.fetch_js(target, sourcemaps=args.sourcemaps)
        res.target = args.page or U.origin_of(target) + "/"
        res.ctx = fetch.page_context(res.target)
    elif kind == "page":
        pages = ([target] if not args.crawl
                 else fetch.crawl_pages(target, depth=args.crawl, max_pages=args.max_pages))
        for i, page in enumerate(pages):
            ctx, assets = fetch.assets_from_page(
                page, include_third_party=not args.no_third_party,
                max_scripts=args.max_scripts, sourcemaps=args.sourcemaps)
            if i == 0:
                res.ctx = ctx
            res.assets.extend(assets)
        seen, uniq = set(), []
        for a in res.assets:
            if a.sha1 in seen:
                continue
            seen.add(a.sha1)
            uniq.append(a)
        res.assets = uniq
    else:
        res.errors.append(f"unrecognised input: {target}")
        return res

    if res.ctx is not None and res.ctx.error:
        res.errors.append(f"page fetch: {res.ctx.error}")

    framable = res.ctx.framable if res.ctx is not None else True
    for asset in res.assets:
        try:
            # beautify once and hand the same text to both passes
            pretty = J.beautify(asset.source)
            for lis in A.find_listeners(asset, beautified=pretty):
                A.analyse_listener(lis)
                A.apply_page_context(lis, res.ctx)
                A.choose_exploit_paths(lis, framable)
                res.listeners.append(lis)
            for issue in A.find_sender_issues(asset, beautified=pretty):
                if issue.sensitive_hints or args.all_senders:
                    res.senders.append(issue)
        except Exception as exc:
            res.errors.append(f"analysis failed for {asset.url}: {U.clamp(str(exc), 160)}")
            U.dbg(f"analysis error on {asset.url}: {exc}")

    # de-duplicate identical handlers found in several bundles
    seen, uniq = set(), []
    for lis in sorted(res.listeners, key=lambda l: -l.score):
        key = A.body_key(lis)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(lis)
    res.listeners = uniq
    return res


def apply_min_severity(res: R.ScanResult, minimum: str, keep_unsettled: bool = False) -> None:
    """Drop everything under the floor - except what the browser has yet to settle.

    A severity floor filters on the *static* grade, and a handler whose sink sits
    in a helper the static pass does not follow is capped at LOW by the no-sink
    ceiling. `--confirm-severity` learned that (a reachable, ungraded handler is
    confirmed whatever its score), but this filter runs before the browser does
    and deleted the same findings a step earlier: `--min-severity MEDIUM
    --confirm` threw away precisely the shape confirmation exists to resolve -
    and it is the shape that comes back CRITICAL once the browser has seen it.

    So they are held back through the browser phase, and the floor is applied
    again afterwards, against the grade the confirmation produced.
    """
    floor = SEV_LEVELS.index(minimum)

    def keep(l) -> bool:
        if SEV_LEVELS.index(l.severity) >= floor:
            return True
        return keep_unsettled and A.needs_runtime_proof(l)

    res.listeners = [l for l in res.listeners if keep(l)]
    res.senders = [s for s in res.senders if SEV_LEVELS.index(s.severity) >= floor]


# --------------------------------------------------------------------------
# runtime discovery + confirmation
# --------------------------------------------------------------------------

def dynamic_phase(scans, args, confirmer):
    """Runtime listener discovery: grade handlers registered at execution time."""
    for res in scans:
        page_url = res.ctx.final_url if res.ctx is not None and res.ctx.final_url else res.target
        if not page_url.lower().startswith("http"):
            continue
        if getattr(confirmer, "dead", False):
            # discovery is what the confirmation queue is built from, so a dead
            # browser here is said out loud rather than leaving each page with a
            # quiet "no runtime listeners"
            res.errors.append(f"runtime discovery not attempted: {confirmer.dead_reason}")
            U.err(f"runtime discovery skipped for {page_url}: {confirmer.dead_reason}")
            continue
        U.info(f"runtime listener discovery: {page_url}")
        try:
            found = confirmer.discover(page_url)
        except Exception as exc:
            res.errors.append(f"runtime discovery failed: {U.clamp(str(exc), 160)}")
            U.warn(f"runtime discovery failed for {page_url}: {U.clamp(str(exc), 160)}")
            continue
        res.runtime_listeners = found
        if not found:
            U.dbg("no runtime listeners observed")
            continue
        U.good(f"{len(found)} runtime message handler(s) observed")
        known = {A.body_key(l) for l in res.listeners}
        framable = res.ctx.framable if res.ctx is not None else True
        for asset in CF.runtime_listeners_as_assets(page_url, found):
            for lis in A.find_listeners(asset):
                A.analyse_listener(lis)
                if A.body_key(lis) in known:
                    continue
                known.add(A.body_key(lis))
                # CSP was measured on the scanned page; only apply it to handlers
                # that live in that same document
                if (lis.page_url or "").split("#")[0] == page_url:
                    A.apply_page_context(lis, res.ctx)
                A.choose_exploit_paths(lis, framable)
                lis.notes.append("discovered at runtime via browser instrumentation")
                res.listeners.append(lis)


def load_baseline(path: str):
    """Handler keys from a previous findings.json, for continuous monitoring."""
    import json
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        U.err(f"cannot read baseline {path}: {exc}")
        return None
    keys, seen_at = set(), {}
    for scan in data if isinstance(data, list) else []:
        for f in scan.get("findings", []):
            k = f.get("handler_key")
            if k:
                keys.add(k)
                seen_at[k] = f.get("first_seen") or scan.get("started", "")
        for s in scan.get("sender_issues", []):
            ev = s.get("evidence")
            if ev:
                keys.add(U.sha1(" ".join(ev.split())))
    return keys, seen_at


def apply_baseline(scans, baseline) -> tuple:
    """Tag findings as new/known against the baseline. Returns (new, known, gone)."""
    keys, seen_at = baseline
    live, new_count, known_count = set(), 0, 0
    for res in scans:
        for lis in res.listeners:
            k = A.body_key(lis)
            live.add(k)
            lis.is_new = k not in keys
            lis.first_seen = seen_at.get(k, res.started)
            if lis.is_new:
                new_count += 1
                lis.notes.append("NEW since the baseline scan")
            else:
                known_count += 1
        for s in res.senders:
            k = U.sha1(" ".join(s.evidence.split()))
            live.add(k)
            s.is_new = k not in keys
            if s.is_new:
                new_count += 1
            else:
                known_count += 1
    gone = len(keys - live)
    return new_count, known_count, gone


def poc_target(lis, res) -> str:
    """The document that must receive the message.

    Usually the scanned page, but a handler discovered inside a nested frame
    lives in that frame's document - framing the top page and posting to it would
    never reach it.
    """
    page = (lis.page_url or "").split("#")[0]
    fallback = res.ctx.final_url if res.ctx is not None and res.ctx.final_url else res.target
    if page.lower().startswith(("http://", "https://")):
        return page
    return fallback


def explain_no_signal(lis, res) -> str:
    """Say why a candidate did not fire - a silent 'no' is worthless in triage."""
    reasons = []
    if lis.origin_verdict == "STRICT":
        allowed = U.dedupe([a for c in lis.origin_checks for a in c.allowed])
        reasons.append("the handler only accepts messages from "
                       + (", ".join(allowed) if allowed else "an allow-listed origin")
                       + ", which the harness origin is not. Exploitation needs a foothold "
                         "there (XSS or a postMessage relay on that origin).")
    elif lis.origin_verdict == "WEAK":
        reasons.append("the origin check is bypassable in principle, but the bypass needs an "
                       "attacker origin that satisfies it (e.g. a registered domain that is a "
                       "prefix/suffix/substring of the trusted origin). The local harness "
                       "origin does not, so a negative here is expected - retry from a "
                       "matching origin.")
    if lis.opener_gated:
        reasons.append("the handler registers only when window.opener is set - the popup "
                       "delivery was used, confirm manually if the flow needs a login.")
    if res.ctx is not None and not res.ctx.framable:
        reasons.append(f"framing is blocked ({res.ctx.framable_reason}); the popup delivery "
                       "was used instead.")
    elif res.ctx is not None and F.samesite_blocks_cross_site(res.ctx.cookies_samesite):
        # a cross-site frame carries no Lax/Strict cookie, so the victim loads
        # logged out - and a handler a logged-in bundle registers is simply not
        # there to answer
        reasons.append(f"the page sets SameSite={res.ctx.cookies_samesite} cookies, which a "
                       "browser does not send to a cross-site frame: the victim loaded "
                       "logged out, so any handler that only registers for a signed-in "
                       "session was never present. Re-test with --storage-state, or on a "
                       "page that does not need the session.")
    if lis.source_checks:
        # naming the message shape here was wrong: the shape is usually right and
        # the delivery is what the handler rejected
        reasons.append(
            "the handler compares event.source, and every payload was sent from a live "
            "window as well as from one detached immediately afterwards. Measured in "
            "this Chromium, detaching the sender delivers a *detached* window "
            "(event.source.closed === true), not `event.source === null` - so the "
            "null-source bypass this check is vulnerable to cannot be reproduced by the "
            "automated run. Test it by hand (or in a browser that still nulls it) before "
            "writing the handler off.")
    sink = lis.primary_sink
    if sink and not sink.tainted:
        reasons.append("the sink was not statically proven to receive message data - the "
                       "matrix may simply not match the expected message shape.")
    if not reasons:
        reasons.append("no payload in the matrix matched the handler's expected message "
                       "shape; widen it with --max-messages or read the handler and craft "
                       "the message by hand.")
    return " ".join(reasons)


def confirm_phase(scans, args, confirmer, harness_url: str, collector: str,
                  collector_is_ours: bool = False) -> int:
    """Confirm every qualifying finding in the browser. Returns how many were tried."""
    floor = SEV_LEVELS.index(args.confirm_severity)
    blind_ok = not args.no_blind_confirm
    # progress and negative results name findings that were not proven; with the
    # confirmed-only console they are demoted to the verbose stream
    say = U.info if (args.show_all or args.verbose) else U.dbg
    meh = U.warn if (args.show_all or args.verbose) else U.dbg

    # The queue is built first so the run can be announced and counted. Findings
    # are then confirmed strictly one at a time - the browser window for one is
    # gone before the next opens, which is what keeps a headful run from burying
    # the desktop under stacked Chromium windows.
    queue = []
    for res in scans:
        target = res.ctx.final_url if res.ctx is not None and res.ctx.final_url else res.target
        if not target.lower().startswith("http"):
            U.warn(f"cannot confirm a local input ({res.target}) - skipping")
            continue
        for lis in res.sorted_listeners():
            # A severity floor filters on the *static* grade, and a handler whose
            # sink sits in a helper the static pass does not follow is capped at
            # LOW by the no-sink ceiling - so the default floor skipped exactly
            # the findings the browser exists to settle. That is why a real
            # target with eight reachable handlers confirms nothing.
            if SEV_LEVELS.index(lis.severity) < floor \
                    and not (blind_ok and A.needs_runtime_proof(lis)):
                continue
            if lis.reachable is False:
                say(f"skipping {lis.fid}: registered on a {lis.receiver_kind}, "
                    f"not reachable from another origin")
                continue
            if lis.delivery_blocked:
                say(f"skipping {lis.fid}: {lis.delivery_blocked} - no delivery this "
                    f"page allows registers the handler")
                continue
            queue.append((res, target, lis))

    if not queue:
        return 0
    U.info(f"confirming {len(queue)} finding(s) one at a time"
           + ("" if args.reuse_browser else " - the browser closes between findings"))
    # A long queue is a silent queue: the per-finding line is debug-level, so a
    # 208-finding run printed one line at the start and nothing again until it
    # was over - or until it died, with no way to tell how far it had got. One
    # heartbeat every twenty findings is enough to see it moving and to see
    # where it stopped.
    beat = 20 if len(queue) > 40 else 0
    proven = 0

    for i, (res, target, lis) in enumerate(queue, 1):
        if beat and i > 1 and (i - 1) % beat == 0:
            U.info(f"[{i - 1}/{len(queue)}] confirmed so far: {proven}"
                   + (f" (browser restarts: {confirmer.restarts})"
                      if getattr(confirmer, "restarts", 0) else ""))
        victim = poc_target(lis, res)
        # framing headers were measured on the scanned page; a nested-frame
        # document is assumed framable unless it is that same page
        blocked = (res.ctx is not None and not res.ctx.framable and victim == target)
        # one rule for the delivery, shared with the PoC pages: picking it here
        # on framing headers alone ignored the framing *guard* the handler sits
        # behind, so a `top`-gated listener was tested inside an iframe that
        # never registers it - the whole matrix posted into a document with no
        # handler, reported as "no signal"
        delivery = A.delivery_for(lis, framable=not blocked)
        msgs = P.build_messages(lis, max_messages=args.max_messages) \
            or P.build_generic_messages()
        say(f"[{i}/{len(queue)}] confirming {lis.fid} ({lis.severity}, {delivery}) "
            f"with {len(msgs)} messages"
            + (f" against {U.clamp(victim, 60)}" if victim != target else ""))
        try:
            rep = confirmer.confirm(victim, msgs, fid=lis.fid, delivery=delivery,
                                    harness_url=harness_url,
                                    source_null=bool(lis.source_checks))
        except Exception as exc:
            # The confirmer supervises its own browser and hands back a NOT
            # TESTED report rather than raising; this is the backstop for
            # anything it did not see coming. It costs this finding and nothing
            # else - a raise here used to unwind the whole browser phase and
            # throw away every answer the run had already paid for.
            rep = CF.ConfirmReport(target=victim, delivery=delivery, listener_fid=lis.fid,
                                   error=U.clamp(str(exc), 300), harness_ok=False)
        if rep.verdict == "NOT-CONFIRMED":
            rep.note = explain_no_signal(lis, res)
        res.confirmations[lis.fid] = rep
        # runtime evidence outranks the static guess: a handler the static pass
        # could not grade was being written up as LOW / CVSS 3.1 / CWE-346 after
        # the browser had watched the canary execute in the target origin
        A.apply_confirmation(lis, rep)
        if rep.verdict in PROVEN:
            proven += 1
        if rep.verdict == "CONFIRMED":
            best = rep.confirmed[0]
            U.good(f"CONFIRMED {lis.fid}: payload '{best.label}' -> " +
                   ", ".join(s.kind for s in best.signals))
        elif rep.verdict == "CONFIRMED-INJECTION":
            best = rep.injections[0]
            U.good(f"INJECTION CONFIRMED {lis.fid}: payload '{best.label}' loaded an "
                   f"attacker resource from the target origin - markup injection is "
                   f"proven, script execution is not (CSP)")
        elif rep.verdict == "CONFIRMED-REDIRECT":
            best = rep.redirects[0]
            U.good(f"REDIRECT CONFIRMED {lis.fid}: payload '{best.label}' navigated the "
                   f"target away from its own origin to an attacker-supplied URL - "
                   f"script execution is not proven")
        elif rep.verdict == "CONFIRMED-REQUEST":
            best = rep.requests[0]
            U.good(f"REQUEST CONFIRMED {lis.fid}: payload '{best.label}' made the target "
                   f"origin request a URL the message carried - no markup was injected "
                   f"and no script ran")
        elif rep.verdict == "REACHED-SINK":
            meh(f"{lis.fid}: payload reached a sink but execution was not observed "
                f"({len(rep.reached)} message(s))")
        elif rep.verdict == "ERROR":
            # never filtered: nothing was tested, and a silent run here would
            # read as a clean target
            U.err(f"{lis.fid}: NOT TESTED - {rep.error}")
        elif args.show_all or args.verbose:
            U.log(f"    {U.C.GREY}no signal for {lis.fid}"
                  f"{' - ' + rep.error if rep.error else ''}{U.C.RESET}")

        if getattr(confirmer, "dead", False):
            # The browser cannot be brought back. Every finding left in the
            # queue is untested, and each one is recorded as such by name -
            # walking the rest to fail them one at a time would take minutes
            # and say nothing new, and dropping them silently would let a dead
            # browser pass for a clean target.
            rest = queue[i:]
            U.err(f"the confirmation browser is gone after {i}/{len(queue)} finding(s): "
                  f"{confirmer.dead_reason}")
            if rest:
                U.err(f"{len(rest)} finding(s) left in the queue were NOT TESTED")
            for res2, _t2, lis2 in rest:
                res2.confirmations[lis2.fid] = CF.ConfirmReport(
                    target=poc_target(lis2, res2), listener_fid=lis2.fid,
                    error=f"not tested: {U.clamp(confirmer.dead_reason, 200)}",
                    harness_ok=False)
            break

    if getattr(confirmer, "restarts", 0):
        U.warn(f"the browser was restarted {confirmer.restarts} time(s) during "
               f"confirmation - findings confirmed either side of a restart are "
               f"unaffected, but any that report NOT TESTED were lost to it")
    report_callback_state(confirmer, collector, collector_is_ours)
    return len(queue)


def report_callback_state(confirmer, collector: str, collector_is_ours: bool) -> None:
    """Say what happened to the canary callbacks - measured, not assumed.

    This used to be a warning printed before the run on nothing more than "the
    victim is https and the collector is loopback", on the theory that Local
    Network Access blocks that callback. Measured on the Chromium Playwright
    ships (151.0.7922.34), it does not: an https victim framed by the loopback
    harness beacons through and the hit lands in hits.jsonl, headless and
    headful alike. So the warning fired on every https run and told the hunter
    their evidence was gone while it was being written to disk - and it fired
    just as loudly on runs where nothing ever executed, where there was no
    callback to lose in the first place.

    The honest signal is the one the run itself produces: callbacks the browser
    tried to send, against hits the collector actually recorded. Only a fired
    callback that failed to arrive is worth a word.
    """
    attempts = getattr(confirmer, "beacon_attempts", 0)
    if not attempts or not collector_is_ours:
        # nothing fired, or the hits are landing on someone else's server and
        # this process cannot see them either way
        return
    landed = len(SRV.HITS)
    if landed:
        U.dbg(f"{landed} canary callback(s) recorded from {attempts} attempt(s)")
        return
    loopback = any(collector.startswith(p) for p in
                   ("http://127.0.0.1", "http://localhost", "http://[::1]"))
    hint = (" - a public https victim calling into loopback is a local-network "
            "request, which newer Chrome builds gate behind Local Network Access; "
            "pass --collector https://<your-host> for callback evidence"
            if loopback else "")
    U.warn(f"{attempts} canary callback(s) fired and none reached the collector"
           f"{hint}. The verdicts stand - they are taken from the browser's own "
           f"request event - but hits.jsonl is empty and a hand-run PoC will "
           f"record nothing")


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

NO_SINK_NOTE = ("no PoC generated: the handler has no data sink, so there is nothing "
                "for a PoC to demonstrate - find a gadget or a chain first")


def write_pocs(scans, args, outdir: str, collector: str, only_fids=None):
    """Generate the PoC pages and the index.

    only_fids limits the pass to a set of listener ids (used after confirmation,
    when the browser proved a sink the static pass did not see); the index is
    rebuilt either way so it carries the confirmation column.
    """
    poc_dir = U.ensure_dir(os.path.join(outdir, "poc"))
    for res in scans:
        target = res.ctx.final_url if res.ctx is not None and res.ctx.final_url else res.target
        for lis in res.listeners:
            if only_fids is not None and lis.fid not in only_fids:
                continue
            if lis.reachable is False:
                # no cross-origin sender exists for this receiver - a PoC page
                # here would be a document that cannot work
                continue
            conf = res.confirmations.get(lis.fid)
            if not lis.demonstrable and not (conf is not None and conf.evidence):
                # reachability only: no sink, no origin reuse, and confirmation
                # found nothing at runtime either. A PoC would deliver a payload
                # and prove nothing - the report explains the gap instead.
                if NO_SINK_NOTE not in lis.notes:
                    lis.notes.append(NO_SINK_NOTE)
                continue
            if NO_SINK_NOTE in lis.notes:
                lis.notes.remove(NO_SINK_NOTE)   # confirmation overtook the static pass
            try:
                victim = poc_target(lis, res)
                nested_note = (f"handler observed in a nested document ({victim}) of "
                               f"{target} - the PoC targets that document directly")
                if victim != target and "runtime-listener" in lis.asset_url:
                    # write_pocs runs more than once (the post-confirmation pass,
                    # and again for the confirmed-only output), so the note is
                    # added once rather than once per pass
                    if nested_note not in lis.notes:
                        lis.notes.append(nested_note)
                    # framing headers were measured on the scanned page, not on this
                    # document, so re-pick the delivery for it
                    A.choose_exploit_paths(lis, framable=True)
                files = POC.generate_for_listener(lis, victim, poc_dir, collector=collector,
                                                  ctx=res.ctx if victim == target else None,
                                                  max_messages=args.max_messages)
                res.poc_files[lis.fid] = files
            except Exception as exc:
                res.errors.append(f"PoC generation failed for {lis.fid}: {U.clamp(str(exc), 160)}")
        for issue in res.senders:
            if only_fids is not None:
                continue
            try:
                res.poc_files[issue.fid] = POC.generate_for_sender(
                    issue, target, poc_dir, collector=collector, ctx=res.ctx)
            except Exception as exc:
                res.errors.append(f"PoC generation failed for {issue.fid}: {U.clamp(str(exc), 160)}")
    U.write_file(os.path.join(outdir, "index.html"), POC.build_index_multi(scans))


# files this tool writes, with a fingerprint that proves the file is one of ours.
# A run that proves nothing writes none of them - but a *previous* run's copies
# sitting in the same output directory would still be read as this run's result,
# which is the same false "clean" the whole confirmed-only rule exists to prevent.
_OWN_OUTPUT = {
    "report.md": "# pmhunter - postMessage security assessment",
    "index.html": "<title>pmhunter findings</title>",
    "findings.json": '"handler_key"',
}
_POC_MARK = '<meta name="robots" content="noindex,nofollow">'


def clear_stale_output(outdir: str) -> int:
    """Remove this tool's own leftovers from an earlier run. Returns the count.

    Only files whose content identifies them as pmhunter output are touched -
    never anything else the hunter keeps in that directory.
    """
    removed = 0
    for name, fingerprint in _OWN_OUTPUT.items():
        path = os.path.join(outdir, name)
        try:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                head = fh.read(4096)
            if fingerprint not in head:
                U.dbg(f"leaving {name} alone - it is not pmhunter output")
                continue
            os.remove(path)
            removed += 1
        except OSError as exc:
            U.dbg(f"could not remove stale {name}: {exc}")
    poc_dir = os.path.join(outdir, "poc")
    if os.path.isdir(poc_dir):
        for name in os.listdir(poc_dir):
            path = os.path.join(poc_dir, name)
            if not name.endswith(".html") or not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    head = fh.read(8192)
                # every page POC builds carries the robots meta; the receiver page
                # names the tool in its title
                if _POC_MARK not in head and "pmhunter" not in head:
                    U.dbg(f"leaving poc/{name} alone - it is not pmhunter output")
                    continue
                os.remove(path)
                removed += 1
            except OSError as exc:
                U.dbg(f"could not remove stale PoC {name}: {exc}")
    return removed


# verdicts that mean the browser actually saw the bug happen - one definition,
# shared with the re-grading in analyzer so the two cannot drift apart
PROVEN = A.PROVEN_VERDICTS


def keep_confirmed_only(scans) -> tuple:
    """Drop everything the browser did not prove, everywhere.

    Not a console filter: the unproven findings never reach report.md,
    findings.json, the index or a PoC page. A candidate nobody demonstrated is
    triage work, and the run is supposed to hand over bugs, not homework.
    `--show-all` keeps the full output for the runs that want it (a --baseline
    diff, for one, needs every handler).

    Returns (dropped, not_tested) - counts only, for the one status line the
    caller prints. A harness error is not a finding, but it does mean nothing
    was tested, so it is never allowed to pass as a clean result.
    """
    dropped = not_tested = 0
    for res in scans:
        keep = []
        for lis in res.listeners:
            conf = res.confirmations.get(lis.fid)
            if conf is not None and conf.verdict in PROVEN:
                keep.append(lis)
                continue
            if conf is not None and conf.verdict == "ERROR":
                not_tested += 1
            dropped += 1
        dropped += len(res.senders)
        res.listeners = keep
        res.senders = []
        res.confirmations = {k: v for k, v in res.confirmations.items()
                             if any(l.fid == k for l in keep)}
        res.poc_files = {k: v for k, v in res.poc_files.items()
                         if any(l.fid == k for l in keep)}
    return dropped, not_tested


def print_summary(scans, show_all: bool = False):
    """Print the run summary. Unless show_all, only confirmed findings are printed.

    The counts, the report and the JSON are unaffected - this is a console filter,
    not a filter on the results. Confirmation ERRORs are always printed: they mean
    nothing was tested, which must never look like a quiet, clean run.
    """
    total = 0
    for res in scans:
        header = f"{U.C.BOLD}{res.target}{U.C.RESET}"
        ctx = res.ctx
        extra = ""
        if ctx is not None:
            extra = (f"  [{'framable' if ctx.framable else 'not framable'}: "
                     f"{ctx.framable_reason}]")
            if not ctx.inline_js:
                extra += f"  [CSP: {ctx.csp_note}]"
        U.log(f"\n{header}{U.C.GREY}{extra}{U.C.RESET}")
        U.log(f"{U.C.GREY}  assets: {len(res.assets)}   listeners: {len(res.listeners)}"
              f"   sender issues: {len(res.senders)}{U.C.RESET}")
        hidden = 0
        for lis in res.sorted_listeners():
            total += 1
            sink = lis.primary_sink
            conf = res.confirmations.get(lis.fid)
            if not show_all and not (conf and conf.verdict in PROVEN + ("ERROR",)):
                hidden += 1
                continue
            tag = ""
            if conf:
                tag = {
                    "CONFIRMED": f" {U.C.GREEN}[CONFIRMED]{U.C.RESET}",
                    "CONFIRMED-INJECTION": f" {U.C.GREEN}[INJECTION CONFIRMED]{U.C.RESET}",
                    "CONFIRMED-REDIRECT": f" {U.C.GREEN}[REDIRECT CONFIRMED]{U.C.RESET}",
                    "CONFIRMED-REQUEST": f" {U.C.GREEN}[REQUEST CONFIRMED]{U.C.RESET}",
                    "REACHED-SINK": f" {U.C.YELLOW}[REACHED SINK]{U.C.RESET}",
                    "NOT-CONFIRMED": f" {U.C.GREY}[no signal]{U.C.RESET}",
                    "ERROR": f" {U.C.RED}[NOT TESTED]{U.C.RESET}",
                }.get(conf.verdict, "")
            new = f" {U.C.MAGENTA}[NEW]{U.C.RESET}" if lis.is_new else ""
            U.log(f"  {U.sev(lis.severity):<22} {lis.fid}  origin={lis.origin_verdict:<11} "
                  f"sink={sink.name if sink else '-'}{tag}{new}")
            U.log(f"      {U.C.GREY}{U.clamp(lis.asset_url, 96)}:{lis.line}"
                  f"  cvss {lis.cvss_score}  paths: {', '.join(lis.exploit_paths)}{U.C.RESET}")
        for s in res.senders:
            total += 1
            if not show_all:
                # a sender issue is never browser-confirmed, so it never survives
                # the confirmed-only filter
                hidden += 1
                continue
            U.log(f"  {U.sev(s.severity):<22} {s.fid}  wildcard targetOrigin "
                  f"{'(' + ', '.join(s.sensitive_hints[:3]) + ')' if s.sensitive_hints else ''}")
            U.log(f"      {U.C.GREY}{U.clamp(s.asset_url, 96)}:{s.line}{U.C.RESET}")
        if hidden:
            U.log(f"  {U.C.GREY}{hidden} unconfirmed finding(s) hidden - they are in "
                  f"report.md and findings.json (--show-all to print them here)"
                  f"{U.C.RESET}")
        for e in res.errors:
            U.log(f"  {U.C.GREY}! {e}{U.C.RESET}")
    return total


# --------------------------------------------------------------------------

def main(argv=None) -> int:
    args = parse_args(argv)
    U.set_verbosity(args.verbose, args.quiet)
    if not args.quiet:
        print(U.C.CYAN + BANNER.format(ver=__version__) + U.C.RESET)

    outdir = U.ensure_dir(args.out)

    if args.tracker:
        js = U.write_file(os.path.join(outdir, "pm-tracker.js"), TR.TRACKER_JS)
        bm = U.write_file(os.path.join(outdir, "pm-tracker.bookmarklet.txt"), TR.bookmarklet())
        U.good(f"instrumentation snippet: {js}")
        U.good(f"bookmarklet: {bm}")
        U.info("paste pm-tracker.js into the DevTools console of the target page, then use "
               "__pm.listeners() / __pm.hints(0) / __pm.fuzz()")
        return 0

    targets = collect_targets(args)
    if not targets:
        U.err("no targets. Use -u, -l, -f or --stdin (see --help).")
        return 1
    U.info(f"targets: {len(targets)}   output: {os.path.abspath(outdir)}")

    scans = []
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(scan_target, t, args): t for t in targets}
        for fut in as_completed(futures):
            t = futures[fut]
            try:
                res = fut.result()
            except Exception as exc:
                U.err(f"scan failed for {t}: {exc}")
                continue
            apply_min_severity(res, args.min_severity,
                               keep_unsettled=args.confirm and not args.no_blind_confirm)
            scans.append(res)
            counted = (f", {len(res.listeners)} listener findings"
                       if args.show_all or args.verbose else "")
            U.log(f"{U.C.GREY}  scanned {U.clamp(t, 70)}: "
                  f"{len(res.assets)} assets{counted}{U.C.RESET}")
    scans.sort(key=lambda r: r.target)

    if args.baseline and not args.show_all:
        U.warn("--baseline diffs handlers, and a confirmed-only run records only the "
               "proven ones - add --show-all for a monitoring baseline")
    if args.baseline:
        baseline = load_baseline(args.baseline)
        if baseline is not None:
            new_count, known_count, gone = apply_baseline(scans, baseline)
            U.info(f"baseline diff: {new_count} new handler(s), {known_count} unchanged, "
                   f"{gone} gone since {os.path.basename(args.baseline)}")
            if args.only_new:
                for res in scans:
                    res.listeners = [l for l in res.listeners if l.is_new]
                    res.senders = [s for s in res.senders if s.is_new]
                if not any(r.listeners or r.senders for r in scans):
                    U.good("no new message handlers since the baseline")

    # collector / attacker origin -------------------------------------------
    collector = args.collector.rstrip("/")
    httpd = None
    harness_url = ""
    collector_is_ours = False
    # `--serve 0` asks for an ephemeral port, which is a request to serve, not an
    # absence of one - test for None rather than truthiness
    need_server = args.serve is not None or (args.confirm and not collector)
    if need_server:
        port = args.serve if isinstance(args.serve, int) else 8899
        try:
            base, httpd = SRV.serve(os.path.abspath(outdir), port=port, quiet=not args.verbose)
            # whether the hits this run produces land on a server this process
            # can read back - an external --collector records them elsewhere
            collector_is_ours = not collector
            collector = collector or base
            harness_url = f"{base}/_harness.html"
            U.write_file(os.path.join(outdir, "_harness.html"), CF.HARNESS)
            U.good(f"collector + attacker origin: {base}  (callbacks -> {outdir}/hits.jsonl)")
        except Exception as exc:
            U.warn(f"could not start the local server: {exc}")

    if not args.no_poc and args.show_all:
        # without --show-all the PoCs are written after confirmation, for the
        # findings that survive it - an unproven candidate gets no page at all
        write_pocs(scans, args, outdir, collector)
        U.write_file(os.path.join(outdir, "pm-tracker.js"), TR.TRACKER_JS)

    # browser phases ---------------------------------------------------------
    # a confirmation that never ran is not a clean result - the final status line
    # has to be able to tell the two apart (rule: a silent run must never read as
    # a clean target)
    confirm_error = ""
    interrupted = False
    if args.dynamic or args.confirm:
        if not CF.available():
            confirm_error = ("playwright is not installed - run: pip install playwright "
                             "&& playwright install chromium")
            U.err(confirm_error)
        else:
            browser_headers, browser_creds = split_browser_headers(args)
            # the hosts the credentials belong to - every target plus --page, the
            # same set scan_target builds for the HTTP layer
            cred_scope = [U.host_of(t) for t in targets
                          if t.lower().startswith("http")]
            if args.page.lower().startswith("http"):
                cred_scope.append(U.host_of(args.page))
            if browser_creds and not cred_scope:
                U.warn("credential headers were passed but no http(s) target names a "
                       "domain for them - the browser will send none of them")
            try:
                with CF.Confirmer(collector=collector, headless=not args.headful,
                                  slowmo=args.slowmo, settle_ms=args.settle,
                                  proxy=args.proxy, timeout=args.timeout * 1000,
                                  storage_state=args.storage_state,
                                  recycle=not args.reuse_browser,
                                  extra_headers=browser_headers,
                                  credentials=browser_creds, scope=cred_scope,
                                  max_restarts=args.browser_restarts,
                                  restart_every=(0 if args.reuse_browser
                                                 else args.browser_restart_every)) as c:
                    if args.dynamic:
                        dynamic_phase(scans, args, c)
                        if not args.no_poc and args.show_all:
                            write_pocs(scans, args, outdir, collector)
                    elif args.confirm:
                        # A page whose handlers are all registered by a bundle at
                        # runtime leaves the static pass with nothing, and
                        # --confirm then confirms nothing - a clean-looking run on
                        # a target that was never actually tested. The browser is
                        # already open here, so those pages get the discovery pass
                        # they need.
                        blind = [r for r in scans if not r.listeners]
                        if blind:
                            U.info(f"{len(blind)} target(s) yielded no handler statically "
                                   f"- running runtime discovery before confirmation")
                            dynamic_phase(blind, args, c)
                    if args.confirm:
                        tried = confirm_phase(scans, args, c, harness_url, collector,
                                              collector_is_ours)
                        if not tried and any(r.listeners for r in scans):
                            U.warn(f"no finding qualified for confirmation: none reached "
                                   f"{args.confirm_severity} with a delivery this page "
                                   f"allows (lower --confirm-severity to widen it)")
            except KeyboardInterrupt:
                # Ctrl-C during a long confirmation run used to unwind straight
                # past every output step: a queue of two hundred findings could
                # print CONFIRMED five times and then, on the interrupt, write no
                # report, no findings.json and no PoC page - the evidence was on
                # screen and nowhere else. An interrupt stops the queue; it does
                # not retract what the browser already proved, so the run falls
                # through to its ordinary output with the answers it has.
                interrupted = True
                U.err("interrupted - stopping the confirmation queue")
                done = sum(len(r.confirmations) for r in scans)
                U.warn(f"writing the {done} finding(s) confirmed before the interrupt"
                       if done else "nothing had been confirmed yet")
            except Exception as exc:
                # The confirmer restarts its own browser and reports the
                # findings it could not reach, so this is now the backstop for a
                # failure outside a single finding - the first launch, or the
                # teardown. Whatever was already confirmed is on `scans` and is
                # still written: a late failure must not erase earlier answers.
                confirm_error = f"browser phase failed: {U.clamp(str(exc), 300)}"
                U.err(confirm_error)
                done = sum(len(r.confirmations) for r in scans)
                if done:
                    U.warn(f"{done} finding(s) were already confirmed before the failure "
                           f"and their results are kept")
        if not args.no_poc and args.show_all:
            # confirmation can prove a sink the static pass never saw; those
            # findings get their PoC now, and the index picks up the verdicts
            late = {l.fid for res in scans for l in res.listeners
                    if not res.poc_files.get(l.fid)
                    and (res.confirmations.get(l.fid) is not None
                         and res.confirmations[l.fid].evidence)}
            write_pocs(scans, args, outdir, collector, only_fids=late)
        # the floor again, now that the browser has settled the findings it was
        # held back for: a blind candidate nobody proved goes under it as it
        # always did, and one the confirmation raised is over it on merit
        if args.confirm and not args.no_blind_confirm:
            for res in scans:
                apply_min_severity(res, args.min_severity)

    # confirmed-only output --------------------------------------------------
    not_tested = 0
    if not args.show_all:
        dropped, not_tested = keep_confirmed_only(scans)
        U.dbg(f"{dropped} unproven finding(s) discarded")
        if not args.no_poc and any(r.listeners for r in scans):
            write_pocs(scans, args, outdir, collector)
            U.write_file(os.path.join(outdir, "pm-tracker.js"), TR.TRACKER_JS)

    total = sum(len(r.listeners) + len(r.senders) for r in scans)
    if not total and not args.show_all:
        # nothing was proven: no report, no JSON, no PoC page, nothing to read -
        # and no leftovers from an earlier run either, which would read as this
        # run's result
        stale = clear_stale_output(outdir)
        if interrupted:
            # the same rule as a dead browser: a run that was stopped is not a
            # clean target, and must not be printed as one
            U.err("the run was interrupted before the queue finished - the findings "
                  "it had not reached are untested, not clean")
        if not_tested:
            U.err(f"{not_tested} finding(s) NOT TESTED - the confirmation harness failed, "
                  f"so this run proves nothing either way")
        elif confirm_error:
            U.err(f"nothing was tested: {confirm_error}. This run proves nothing either "
                  f"way - it is not a clean result")
        elif not args.confirm:
            U.info("no confirmation was run (--confirm), so nothing could be proven")
        if stale:
            U.warn(f"removed {stale} file(s) from an earlier run in {outdir} so they "
                   f"cannot be read as this run's result")
        U.good("no confirmed findings")
        json_path = md_path = ""
    else:
        json_path = U.write_file(os.path.join(outdir, "findings.json"), R.to_json(scans))
        md_path = U.write_file(os.path.join(outdir, "report.md"),
                               R.to_markdown(scans, __version__))
        print_summary(scans, show_all=args.show_all)
        U.log("")
        if not_tested:
            U.err(f"{not_tested} further finding(s) NOT TESTED - harness failure")
        U.good(f"findings: {total}")
        U.good(f"report:   {md_path}")
        U.good(f"json:     {json_path}")
        if not args.no_poc:
            U.good(f"pocs:     {os.path.join(outdir, 'poc')}  "
                   f"(open {os.path.join(outdir, 'index.html')})")

    if httpd is not None and args.serve is not None and not interrupted:
        U.info(f"collector running on {collector} - Ctrl-C to stop")
        try:
            SRV.wait_forever(httpd)
        except KeyboardInterrupt:
            U.log("")
    if httpd is not None:
        try:
            httpd.shutdown()
        except Exception:
            pass

    if args.fail_on:
        floor = SEV_LEVELS.index(args.fail_on)
        for res in scans:
            for l in res.listeners:
                if SEV_LEVELS.index(l.severity) >= floor:
                    return 2
            for s in res.senders:
                if SEV_LEVELS.index(s.severity) >= floor:
                    return 2
    # the output is written either way; the exit status still says the run was
    # cut short, so a script around it does not read it as a complete scan
    return 130 if interrupted else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        U.err("interrupted")
        sys.exit(130)
