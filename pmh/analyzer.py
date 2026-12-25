"""
Static analysis engine.

For every `message` listener it answers the four questions that decide whether a
postMessage bug is real and reportable:

  1. Can I speak to this handler?      -> origin / source / isTrusted validation
  2. What must my message look like?   -> message-shape reconstruction
  3. Where does my data land?          -> tainted sink discovery
  4. How do I deliver it?              -> framing, opener gating, null-origin needs

Everything downstream (PoC generation, browser confirmation, reporting) is driven
by the `Listener` objects produced here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import jsparse as J
from . import utils as U

IDENT = r"[A-Za-z_$][\w$]*"

_NON_ALIAS = {
    "if", "for", "while", "return", "typeof", "function", "var", "let", "const",
    "new", "in", "of", "do", "else", "case", "switch", "try", "catch", "this",
    "window", "document", "self", "top", "parent", "location", "console",
}

# --------------------------------------------------------------------------
# listener registration patterns
# --------------------------------------------------------------------------

REGISTRATIONS = [
    # (kind, regex, group index whose end() is where the handler expression starts)
    ("addEventListener",
     re.compile(r"(?:\.|\b)addEventListener\s*\(\s*[\"']message[\"']\s*,\s*"), 0),
    ("onmessage",
     re.compile(r"(?:window|self|top|parent|globalThis|document)?\s*\.?\s*onmessage\s*=\s*"), 0),
    ("jquery",
     re.compile(r"\$\s*\([^)]*\)\s*\.\s*(?:on|bind)\s*\(\s*[\"']message[\"']\s*,\s*"), 0),
    ("attachEvent",
     re.compile(r"attachEvent\s*\(\s*[\"']onmessage[\"']\s*,\s*"), 0),
    ("addEventListener-var",
     re.compile(r"addEventListener\s*\(\s*(%s)\s*,\s*" % IDENT), 0),
]

# --------------------------------------------------------------------------
# listener receivers - can a cross-origin page reach this handler at all?
# --------------------------------------------------------------------------
# `message` is not a postMessage-only event name. A WebSocket frame, a service
# worker's client.postMessage, a MessagePort, a BroadcastChannel and a Worker
# all deliver `message` events too, and none of them can be driven from another
# origin. Reporting those as "missing origin validation" is a false positive:
# there is no origin to validate, because there is no cross-origin sender.

_WINDOW_RECEIVER_RX = re.compile(
    r"^(?:window|self|top|parent|globalThis|document|opener)"
    r"(?:\.(?:window|self|top|parent|opener|document|defaultView))*$"
    r"|(?:^|\.)contentWindow$"
    r"|(?:^|\.)(?:opener|defaultView)$"
    r"|^(?:window\.)?frames\[",
    re.I)

# (kind, receiver regex, why a cross-origin page cannot reach it)
_NON_WINDOW_RECEIVERS = [
    ("service-worker", re.compile(r"(?:^|\.)serviceWorker(?:\.controller)?$", re.I),
     "navigator.serviceWorker only delivers messages from this origin's own "
     "registered service worker (client.postMessage) - a cross-origin page has "
     "no handle to post to it"),
    ("websocket", re.compile(r"^new\s+WebSocket\(", re.I),
     "a WebSocket 'message' event carries a server frame, not a postMessage - "
     "event.origin here is the socket's own origin and is not attacker-set"),
    ("worker", re.compile(r"^new\s+(?:Shared)?Worker\(", re.I),
     "a Worker's 'message' event comes from that worker, which runs in this "
     "origin and is loaded from a same-origin script URL"),
    ("message-port", re.compile(r"(?:^|\.)port[12]?$", re.I),
     "a MessagePort is only reachable by whoever was handed the port through "
     "an existing channel - it cannot be addressed from an unrelated origin"),
    ("broadcast-channel", re.compile(r"^new\s+BroadcastChannel\(", re.I),
     "BroadcastChannel is scoped to the same origin by specification"),
    ("event-source", re.compile(r"^new\s+EventSource\(", re.I),
     "an EventSource 'message' event is a server-sent event, not a postMessage"),
    ("rtc-datachannel", re.compile(r"createDataChannel\(", re.I),
     "an RTCDataChannel message comes from the negotiated peer"),
    ("extension-runtime", re.compile(r"^(?:chrome|browser)\.runtime", re.I),
     "extension runtime messaging is gated by the extension's own manifest, "
     "not by web origins"),
    ("node-ipc", re.compile(r"^process$"),
     "process 'message' events are Node IPC from the parent process"),
]

_RECEIVER_VALUE_LIMIT = 160


def _receiver_value(scan: str, ident: str, pos: int, stripped: str | None = None) -> str:
    """The nearest in-scope value assigned to a bare receiver identifier."""
    if not re.match(r"^%s$" % IDENT, ident):
        return ""
    esc = re.escape(ident)
    rx = re.compile(r"(?:(?:var|let|const)\s+)?(?<![=!<>+\-*/&|^])%s\s*=(?!=)\s*"
                    r"([^;,\n]{1,%d})" % (esc, _RECEIVER_VALUE_LIMIT))
    cands = [(m.start(), m.group(1).strip()) for m in rx.finditer(scan)]
    if not cands:
        return ""
    scopes = J.enclosing_blocks(scan, pos, stripped=stripped) + [(0, len(scan))]
    for lo, hi in scopes:
        inner = [c for c in cands if lo <= c[0] < hi]
        if not inner:
            continue
        before = [c for c in inner if c[0] < pos]
        return (before[-1] if before else inner[0])[1]
    return ""


def classify_receiver(expr: str, scan: str = "", pos: int = 0,
                      stripped: str | None = None) -> tuple:
    """(kind, reachable, note) for the object a `message` listener sits on.

    reachable is True (a window - a cross-origin page can post to it), False
    (a same-origin-only channel) or None (could not be proven either way).
    """
    expr = (expr or "").strip()
    if not expr or _WINDOW_RECEIVER_RX.search(expr):
        return "window", True, ""
    for kind, rx, note in _NON_WINDOW_RECEIVERS:
        if rx.search(expr):
            return kind, False, note
    # a bare identifier - follow it to what it was assigned, once
    if re.match(r"^(?:this\.)?%s$" % IDENT, expr) and scan:
        value = _receiver_value(scan, expr.split(".")[-1], pos, stripped)
        if value:
            for kind, rx, note in _NON_WINDOW_RECEIVERS:
                if rx.search(value):
                    return kind, False, (f"{note} (`{U.clamp(expr, 40)}` = "
                                         f"`{U.clamp(value, 60)}`)")
            if _WINDOW_RECEIVER_RX.search(value):
                return "window", True, ""
    return "unknown", None, (
        f"the listener is registered on `{U.clamp(expr, 60)}`, which could not be "
        f"proven to be a window - if it is a worker, socket, port or channel "
        f"object, no cross-origin page can post to it and there is nothing to report")

# --------------------------------------------------------------------------
# sinks
# --------------------------------------------------------------------------
# kind: call   -> arguments are taint-checked
#       assign -> right hand side is taint-checked
#       index  -> computed member call, the property expression is taint-checked

SINKS = [
    # --- direct script execution -------------------------------------------------
    ("eval",                  "js-exec",        "call",   r"(?<![.\w$])eval\s*\("),
    ("Function",              "js-exec",        "call",   r"(?<![.\w$])(?:new\s+)?Function\s*\("),
    ("setTimeout(string)",    "js-exec",        "call",   r"(?<![.\w$])setTimeout\s*\("),
    ("setInterval(string)",   "js-exec",        "call",   r"(?<![.\w$])setInterval\s*\("),
    ("execScript",            "js-exec",        "call",   r"(?<![.\w$])execScript\s*\("),
    ("importScripts",         "js-exec",        "call",   r"(?<![.\w$])importScripts\s*\("),
    ("dynamic import()",      "js-exec",        "call",   r"(?<![.\w$])import\s*\("),
    ("Worker(blob)",          "js-exec",        "call",   r"new\s+(?:Worker|SharedWorker)\s*\("),
    ("script.text",           "js-exec",        "assign", r"\.\s*text\s*\+?=(?!=)"),
    ("script.src",            "js-exec",        "assign", r"\.\s*src\s*\+?=(?!=)"),
    ("setAttribute(src/href)","js-exec",        "call",   r"\.setAttribute\s*\("),
    # --- HTML injection ----------------------------------------------------------
    ("innerHTML",             "html-injection", "assign", r"\.\s*innerHTML\s*\+?=(?!=)"),
    ("outerHTML",             "html-injection", "assign", r"\.\s*outerHTML\s*\+?=(?!=)"),
    ("srcdoc",                "html-injection", "assign", r"\.\s*srcdoc\s*\+?=(?!=)"),
    ("document.write",        "html-injection", "call",   r"document\s*\.\s*write(?:ln)?\s*\("),
    ("insertAdjacentHTML",    "html-injection", "call",   r"\.insertAdjacentHTML\s*\("),
    ("createContextualFragment", "html-injection", "call", r"\.createContextualFragment\s*\("),
    ("DOMParser.parseFromString", "html-injection", "call", r"\.parseFromString\s*\("),
    ("jQuery.html()",         "html-injection", "call",   r"\.\s*(?:html|append|prepend|after|before|replaceWith|wrap|wrapInner)\s*\("),
    ("jQuery($tainted)",      "html-injection", "call",   r"(?<![\w$.])\$\s*\("),
    ("Vue/Angular template",  "html-injection", "assign", r"\.\s*(?:template|v-html|innerHtml)\s*\+?=(?!=)"),
    # --- navigation / javascript: URI --------------------------------------------
    ("location assignment",   "navigation",     "assign",
     r"(?:^|[^\w$.])(?:(?:window|self|top|parent|document)\s*\.\s*)?location(?:\s*\.\s*href)?\s*\+?=(?!=)"),
    ("location.assign",       "navigation",     "call",   r"location\s*\.\s*(?:assign|replace)\s*\("),
    # a bare `open(` only counts when it is not a method call: `xhr.open(...)` is
    # not a navigation, and grading it as one mislabels the sink in the report
    ("window.open",           "navigation",     "call",
     r"(?:(?:window|self|top|parent)\s*\.\s*open|(?<![.\w$])open)\s*\("),
    ("anchor.href",           "navigation",     "assign", r"\.\s*href\s*\+?=(?!=)"),
    ("form.action",           "navigation",     "assign", r"\.\s*action\s*\+?=(?!=)"),
    ("iframe.src",            "navigation",     "assign", r"\.\s*src\s*\+?=(?!=)"),
    # fallback for a tainted `.src =` whose element nothing identified - see
    # _src_element_matches: better a graded navigation sink than a guessed script load
    ("element.src",           "navigation",     "assign", r"\.\s*src\s*\+?=(?!=)"),
    # --- prototype pollution -----------------------------------------------------
    ("jQuery.extend(deep)",   "proto-pollution","call",   r"\$\s*\.\s*extend\s*\(\s*(?:true|!0)"),
    ("merge/deepMerge",       "proto-pollution","call",   r"(?<![.\w$])(?:deep(?:ly)?)?[Mm]erge(?:With|Deep|Options|Config)?\s*\("),
    ("lodash merge/set",      "proto-pollution","call",   r"_\s*\.\s*(?:merge|mergeWith|set|setWith|defaultsDeep|assignIn)\s*\("),
    ("Object.assign",         "proto-pollution","call",   r"Object\s*\.\s*assign\s*\("),
    ("extend()",              "proto-pollution","call",   r"(?<![.\w$])extend\s*\("),
    ("computed write obj[k]", "proto-pollution","index",  r"%s\s*\[\s*([^\]]{1,80}?)\s*\]\s*\+?=(?!=)" % IDENT),
    # --- dynamic dispatch --------------------------------------------------------
    # obj[k](a) / obj[k].apply(…) / obj[k]?.(a) - the optional-call form is what
    # a TypeScript codebase compiles `handlers[method]?.(arg)` down to
    ("dynamic method call",   "dynamic-dispatch","index",
     r"(?:%s(?:\s*\.\s*%s)*)\s*\[\s*([^\]]{1,80}?)\s*\]"
     r"\s*(?:\.\s*)?(?:(?:apply|call|bind)\s*)?\("
     % (IDENT, IDENT)),
    ("typeof obj[data.x]",    "dynamic-dispatch","index",
     r"typeof\s+%s\s*\[\s*([^\]]{1,80}?)\s*\]" % IDENT),
    # --- state / storage ---------------------------------------------------------
    ("localStorage.setItem",  "storage",        "call",   r"(?:local|session)Storage\s*\.\s*setItem\s*\("),
    ("localStorage[x]=",      "storage",        "assign", r"(?:local|session)Storage\s*\[[^\]]+\]\s*\+?=(?!=)"),
    ("document.cookie",       "storage",        "assign", r"document\s*\.\s*cookie\s*\+?=(?!=)"),
    # --- outbound requests -------------------------------------------------------
    ("fetch()",               "network",        "call",   r"(?<![.\w$])fetch\s*\("),
    ("XHR.open",              "network",        "call",   r"\.\s*open\s*\(\s*[\"'](?:GET|POST|PUT|DELETE|PATCH)"),
    ("WebSocket",             "network",        "call",   r"new\s+WebSocket\s*\("),
    ("sendBeacon",            "network",        "call",   r"\.sendBeacon\s*\("),
    ("new Image().src",       "network",        "assign", r"\.\s*src\s*\+?=(?!=)"),
    # --- message relay -----------------------------------------------------------
    ("postMessage relay",     "relay",          "call",   r"\.?postMessage\s*\("),
]

SINK_WEIGHT = {
    "js-exec": 45,
    "html-injection": 42,
    "proto-pollution": 38,
    "dynamic-dispatch": 36,
    "navigation": 30,
    "origin-derived-load": 40,
    "network": 20,
    "storage": 18,
    "relay": 14,
}

SINK_CWE = {
    "js-exec": ("CWE-79", "DOM-based XSS via postMessage"),
    "html-injection": ("CWE-79", "DOM-based XSS via postMessage"),
    "proto-pollution": ("CWE-1321", "Client-side prototype pollution via postMessage"),
    "dynamic-dispatch": ("CWE-470", "Unsafe reflection / arbitrary method invocation"),
    "navigation": ("CWE-601", "Open redirect / javascript: URI navigation"),
    "origin-derived-load": ("CWE-829", "Script loaded from attacker-controlled origin"),
    "network": ("CWE-918", "Attacker-steered client-side request"),
    "storage": ("CWE-565", "Attacker-controlled client-side state"),
    "relay": ("CWE-346", "Message relay / origin laundering gadget"),
}

# HTML-ish sinks that only matter when the value is a string we control
STRING_SINKS = {"html-injection", "js-exec", "navigation"}


# --------------------------------------------------------------------------
# data classes
# --------------------------------------------------------------------------

@dataclass
class OriginCheck:
    method: str
    evidence: str
    allowed: list = field(default_factory=list)
    weakness: str = ""
    bypass: str = ""
    weight: int = 0
    enforced: bool = True


@dataclass
class Sink:
    name: str
    category: str
    evidence: str
    tainted: bool = False
    taint_via: str = ""
    offset: int = 0
    confidence: str = "medium"
    # dynamic dispatch only: the keys of the object being indexed, when it is a
    # literal this file defines. Known keys mean the call surface is those
    # methods and nothing else - not "any method".
    dispatch_keys: list = field(default_factory=list)


@dataclass
class MessageShape:
    data_kind: str = "object"            # object | json-string | delimited | string | unknown
    delimiter: str = ""
    required: dict = field(default_factory=dict)   # key -> constant that must match
    alternatives: dict = field(default_factory=dict)  # key -> every constant seen
    properties: list = field(default_factory=list)  # keys read off the data
    sink_keys: list = field(default_factory=list)   # keys that reach a sink
    # dotted paths from the message root to a sink value ("payload.html"). A
    # handler that reads `d.payload.html` is not satisfied by `{payload: "<img>"}`
    # - the flat key lands on the container and the leaf stays undefined, which
    # is a confirmed-looking candidate that silently never fires.
    sink_paths: list = field(default_factory=list)
    switch_values: list = field(default_factory=list)
    constants: list = field(default_factory=list)   # string literals - trigger candidates
    notes: list = field(default_factory=list)


@dataclass
class Listener:
    asset_url: str = ""
    page_url: str = ""
    kind: str = "addEventListener"
    evar: str = "e"
    # the handler's first parameter as written - kept because a destructured one
    # (`({data, origin}) => …`) binds the message to bare names the body then uses
    param: str = ""
    body: str = ""
    body_pretty: str = ""
    text: str = ""
    offset: int = 0
    line: int = 0
    third_party: bool = False

    receiver: str = "window"             # object the listener is registered on
    receiver_kind: str = "window"        # window | service-worker | websocket | ...
    reachable: object = True             # True | False | None (unproven)
    reach_note: str = ""                 # why the receiver is / is not reachable
    body_resolved: bool = False          # body came from a by-reference lookup
    body_confident: bool = True          # the body really looks like a handler

    origin_checks: list = field(default_factory=list)
    source_checks: list = field(default_factory=list)
    uses_istrusted: bool = False
    opener_gated: bool = False
    # "framed"  - the registration only runs when the page is inside a frame
    # "top"     - only when it is the top-level window
    frame_gate: str = ""
    # set when no cross-origin sender can reach the handler on this page after
    # all (currently: frame-gated registration + framing refused)
    delivery_blocked: str = ""
    origin_reused: str = ""              # evidence of event.origin used as data
    random_tokens: str = ""
    aliases: list = field(default_factory=list)
    shape: MessageShape = field(default_factory=MessageShape)
    sinks: list = field(default_factory=list)

    origin_verdict: str = "NONE"         # NONE | WEAK | NULL-ORIGIN | SOURCE-ONLY | STRICT
    score: int = 0
    severity: str = "INFO"
    confidence: str = "low"
    cwe: str = "CWE-346"
    cwe_title: str = "Origin Validation Error"
    cvss: str = ""
    cvss_score: float = 0.0
    exploit_paths: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    csp_blocks_inline: bool = False
    csp_blocks_eval: bool = False
    csp_note: str = ""
    # the verdict the browser came back with, written by `apply_confirmation`.
    # Every wording surface reads it, because what was *observed* is the ceiling
    # on what a report may claim: a finding the browser proved as markup
    # injection must not be titled DOM XSS and must not have an impact section
    # promising script execution, whatever the static pass thought of the sink.
    proven_verdict: str = ""
    fid: str = ""
    is_new: object = None          # set by --baseline: True/False/None (not compared)
    first_seen: str = ""
    # the file the handler came from, kept so later passes can resolve names the
    # handler body alone does not define (a dispatch map, for one)
    scan_src: str = field(default="", repr=False)
    scan_stripped: str = field(default="", repr=False)

    @property
    def primary_sink(self):
        tainted = [s for s in self.sinks if s.tainted]
        pool = tainted or self.sinks
        if not pool:
            return None
        return sorted(pool, key=lambda s: SINK_WEIGHT.get(s.category, 0), reverse=True)[0]

    @property
    def dispatch_keys(self) -> list:
        s = self.primary_sink
        return list(s.dispatch_keys) if s is not None else []

    @property
    def demonstrable(self) -> bool:
        """True when a PoC page could actually show something happening.

        Two ways to fail it: the handler is not reachable from another origin at
        all, or it is reachable but the message data lands nowhere - no sink and
        no reuse of event.origin. In the second case a generated PoC is a page
        that delivers a payload and then has nothing to report; it reads as an
        exploit while proving nothing, which is exactly how a LOW turns into an
        N/A. Runtime confirmation may still find a sink the static pass missed,
        so the caller may override this once it has evidence.
        """
        if self.reachable is False or self.delivery_blocked:
            return False
        return bool(self.sinks or self.origin_reused)


@dataclass
class SenderIssue:
    asset_url: str = ""
    page_url: str = ""
    evidence: str = ""
    target_origin: str = "*"
    sensitive_hints: list = field(default_factory=list)
    line: int = 0
    severity: str = "LOW"
    score: int = 0
    cvss: str = ""
    cvss_score: float = 0.0
    fid: str = ""
    is_new: object = None
    notes: list = field(default_factory=list)


# --------------------------------------------------------------------------
# CVSS 3.1
# --------------------------------------------------------------------------

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PRC": {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss31(vector: str):
    """Return (score, vector) for a CVSS:3.1 base vector string."""
    parts = dict(p.split(":") for p in vector.split("/") if ":" in p and not p.startswith("CVSS"))
    scope_changed = parts.get("S", "U") == "C"
    iss = 1 - ((1 - _W["CIA"][parts["C"]]) * (1 - _W["CIA"][parts["I"]]) *
               (1 - _W["CIA"][parts["A"]]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    pr = _W["PRC" if scope_changed else "PR"][parts["PR"]]
    expl = 8.22 * _W["AV"][parts["AV"]] * _W["AC"][parts["AC"]] * pr * _W["UI"][parts["UI"]]
    if impact <= 0:
        return 0.0, vector
    raw = min((1.08 if scope_changed else 1.0) * (impact + expl), 10.0)
    score = (int(raw * 10) + (0 if abs(raw * 10 - int(raw * 10)) < 1e-9 else 1)) / 10.0
    return round(min(score, 10.0), 1), vector


# --------------------------------------------------------------------------
# analysis helpers
# --------------------------------------------------------------------------

SENSITIVE_RE = re.compile(
    r"\b(token|jwt|secret|passwo?rd|passwd|session|auth|bearer|api[_-]?key|apikey|"
    r"access[_-]?token|id[_-]?token|refresh[_-]?token|csrf|xsrf|nonce|otp|code|"
    r"credential|cookie|email|phone|ssn|card|iban|address|user(?:name|id)?|account)\b", re.I)


def _statement_rhs(body: str, eq_index: int, limit: int = 260) -> str:
    """Text of an assignment right-hand side starting just after `=`."""
    i, n, depth = eq_index + 1, len(body), 0
    start = i
    while i < n and i - start < limit:
        j = J._skip_token(body, i)
        if j != i:
            i = j + 1
            continue
        c = body[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c in ";\n" and depth == 0:
            break
        elif c == "," and depth == 0:
            break
        i += 1
    return body[start:i].strip()


def _call_args(body: str, call_end: int, limit: int = 400) -> str:
    paren = body.rfind("(", 0, call_end + 1)
    if paren < 0:
        return ""
    close = J.find_matching(body, paren)
    if close < 0:
        close = min(len(body), paren + limit)
    return body[paren + 1:close]


def _alias_alt(aliases: list) -> str:
    """Regex alternation over aliases with identifier boundaries on both sides."""
    parts = [re.escape(a) for a in sorted(aliases, key=len, reverse=True) if a]
    if not parts:
        return ""
    return r"(?<![\w$.])(?:%s)(?![\w$])" % "|".join(parts)


# properties of the event that an attacker controls or sets; a handler that
# destructures the event in its parameter list binds these to bare names
_TAINTED_EVENT_PROPS = {"data", "origin", "source", "ports"}


def event_var(param: str) -> str:
    """The handler's event identifier, or "event" when the parameter is a pattern.

    The parameter comes out of the *beautified* source, so a destructured one is
    several lines long. `re.sub(r"^\\{.*", ...)` does not match across a newline,
    which used to leave a multi-line fragment as the event variable name - every
    regex built from it then matched nothing at all.
    """
    param = (param or "").strip()
    if not param or param[0] in "{[":
        return "event"
    name = param.split("=")[0].strip()
    return name if re.match(r"^%s$" % IDENT, name) else "event"


def destructured_aliases(param: str) -> list:
    """Bare names a destructured handler parameter binds to attacker data.

    `({data}) => ...` and `({data: payload, origin}) => ...` are ordinary modern
    handlers, and the names they bind are the message itself. Without this the
    body reads `data.html` with no alias for `data`, every sink came out
    untainted, and a real DOM XSS was graded MEDIUM "untainted sink".
    """
    param = (param or "").strip()
    if not param.startswith("{"):
        return []
    close = J.find_matching(param, 0)       # `({data} = {})` has a default after it
    if close < 0:
        return []
    out: list = []
    for piece in J.split_args(param[1:close]):
        piece = re.sub(r"\s+", " ", piece).split("=")[0].strip()   # drop defaults
        if not piece:
            continue
        key, _, alias = piece.partition(":")
        key, alias = key.strip(), alias.strip()
        if key not in _TAINTED_EVENT_PROPS:
            continue
        if not alias:
            out.append(key)                          # ({data}) -> `data`
        elif re.match(r"^%s$" % IDENT, alias):
            out.append(alias)                        # ({data: payload}) -> `payload`
        elif alias.startswith("{") and alias.endswith("}"):
            # one level deeper: ({data: {html, url}}) binds both to message data
            for inner in J.split_args(alias[1:-1]):
                inner = inner.split("=")[0].split(":")[-1].strip()
                if re.match(r"^%s$" % IDENT, inner):
                    out.append(inner)
    return U.dedupe(out)


def collect_aliases(body: str, evar: str, param: str = "") -> list:
    """Identifiers that hold attacker-controlled message data."""
    aliases = {f"{evar}.data", evar}
    aliases.update(destructured_aliases(param))
    stripped = body
    for _round in range(3):
        found = set()
        alias_alt = _alias_alt(sorted(aliases))
        # var d = <alias>...   /  d = JSON.parse(<alias>)  /  d = <alias>.foo
        for m in re.finditer(
                r"(?:var|let|const\s+)?(?<![.\w$])(%s)\s*=(?!=)\s*[^=;\n]{0,120}?%s"
                % (IDENT, alias_alt), stripped):
            name = m.group(1)
            if name not in _NON_ALIAS:
                found.add(name)
        # destructuring: const {a,b} = e.data   /  const [t,h] = e.data.split('|')
        for m in re.finditer(r"(?:var|let|const)\s*[{\[]([^}\]]{1,160})[}\]]\s*=\s*[^=;]{0,80}?%s"
                             % alias_alt, stripped):
            for piece in m.group(1).split(","):
                piece = piece.split(":")[-1].split("=")[0].strip()
                if re.match(r"^%s$" % IDENT, piece):
                    found.add(piece)
        # function param forwarding:  handle(e.data)  -> ignored (kept simple)
        new = found - aliases
        aliases |= found
        if not new:
            break
    aliases.discard("")
    return sorted(aliases)


# Segments that are method calls or DOM plumbing rather than message fields. A
# path is cut at the first one of these: `d.payload.html.replace(...)` carries the
# value at `payload.html`, not at `payload.html.replace`.
_PATH_SEGMENT_SKIP = {
    "origin", "source", "ports", "length", "indexOf", "split", "toString",
    "hasOwnProperty", "forEach", "map", "match", "replace", "then", "isTrusted",
    "target", "currentTarget", "timeStamp", "lastEventId", "bubbles", "cancelable",
    "composed", "defaultPrevented", "eventPhase", "srcElement", "preventDefault",
    "stopPropagation", "stopImmediatePropagation", "returnValue", "constructor",
    "prototype", "trim", "slice", "substring", "toLowerCase", "toUpperCase",
    "charAt", "concat", "join", "push", "filter", "reduce", "postMessage",
    "contentWindow", "parent", "top", "self", "closed", "call", "apply", "bind",
}


def _expr_prefixes(rhs: str, known: dict) -> list:
    """Where inside the message an assignment's right-hand side points.

    `var d = e.data` points at the root (""), `var p = d.payload` at "payload".
    A ternary or a guard mentions the same alias twice (`typeof d === "string" ?
    JSON.parse(d) : d`) and both mentions are the root, so every distinct deepest
    path is kept rather than guessing one.
    """
    rhs = rhs.strip()
    best, depth = [], -1
    for alias, prefs in known.items():
        for m in re.finditer(r"(?<![\w$.])%s((?:\s*\.\s*%s)*)"
                             % (re.escape(alias), IDENT), rhs):
            segs = _segments(m.group(1))
            for pref in prefs:
                path = ".".join([x for x in (pref, ".".join(segs)) if x])
                d = len(path.split(".")) if path else 0
                if d > depth:
                    best, depth = [path], d
                elif d == depth and path not in best:
                    best.append(path)
    return best


def _segments(tail: str) -> list:
    """The property names in a `.a.b.c` tail, cut at the first non-field segment."""
    out = []
    for raw in tail.split("."):
        seg = raw.strip()
        if not seg:
            continue
        if seg in _PATH_SEGMENT_SKIP or not re.match(r"^%s$" % IDENT, seg):
            break
        out.append(seg)
    return out[:4]


def alias_prefixes(body: str, evar: str, aliases: list) -> dict:
    """alias -> the message paths it stands for, so a sink read through an alias
    can be written back as a path from the message root."""
    known = {f"{evar}.data": [""]}
    for _round in range(3):
        grew = False
        for m in re.finditer(r"(?:var|let|const)?\s*(?<![.\w$])(%s)\s*=(?!=)\s*([^;\n]{0,200})"
                             % IDENT, body):
            name, rhs = m.group(1), m.group(2)
            if name in _NON_ALIAS or name in known or name == evar:
                continue
            if name not in aliases:
                continue
            prefs = _expr_prefixes(rhs, known)
            if prefs:
                known[name] = prefs
                grew = True
        # `const { type, detail } = e.data` binds each name one level below the
        # right-hand side - the modern spelling of `var detail = d.detail`
        for m in re.finditer(r"(?:var|let|const)\s*\{([^}]{1,200})\}\s*=(?!=)\s*([^;\n]{0,200})",
                             body):
            base = _expr_prefixes(m.group(2), known)
            if not base:
                continue
            for piece in m.group(1).split(","):
                piece = re.sub(r"\s+", " ", piece).split("=")[0].strip()
                key, _, alias = piece.partition(":")
                key, alias = key.strip(), (alias.strip() or key.strip())
                if not re.match(r"^%s$" % IDENT, key) or not re.match(r"^%s$" % IDENT, alias):
                    continue
                if alias in known or alias in _NON_ALIAS or alias == evar:
                    continue
                known[alias] = U.dedupe([".".join([x for x in (b, key) if x]) for b in base])
                grew = True
        if not grew:
            break
    return known


def sink_paths_from(evidence: str, known: dict) -> list:
    """Dotted paths from the message root that the sink expression reads."""
    out = []
    for alias, prefs in known.items():
        for m in re.finditer(r"(?<![\w$.])%s((?:\s*\.\s*%s)+)"
                             % (re.escape(alias), IDENT), evidence):
            segs = _segments(m.group(1))
            if not segs:
                continue
            for pref in prefs:
                path = ".".join([x for x in (pref, ".".join(segs)) if x])
                if path:
                    out.append(path)
        # `document.write(h)` where `h` was bound to `e.data.content`: the value
        # the handler renders sits at the alias's own path, with no tail to read
        if re.search(r"(?<![\w$.])%s(?![\w$.])" % re.escape(alias), evidence):
            out.extend([p for p in prefs if p])
    return U.dedupe(out)


def is_tainted(expr: str, aliases: list, evar: str) -> tuple:
    if not expr:
        return False, ""
    # `\b` does not exclude a preceding dot, so `widget.e.data` counted as this
    # handler's event and marked an unrelated sink tainted. Every other alias
    # test in this module already uses the member-access-aware boundary.
    if re.search(r"(?<![\w$.])%s\s*\.\s*(?:data|origin|source|ports)(?![\w$])"
                 % re.escape(evar), expr):
        return True, f"{evar}.data"
    for a in aliases:
        if a == evar:
            continue
        if re.search(r"(?<![\w$.])%s(?![\w$])" % re.escape(a), expr):
            return True, a
    return False, ""


def origin_expression(body: str, evar: str) -> str:
    """Regex alternation matching every expression that carries the sender origin.

    `e.origin` and a destructured bare `origin`, plus any name the handler binds
    to something derived from them - `var h = new URL(e.origin).hostname`,
    `const o = e.origin`. Reading only the literal `e.origin` was wrong in both
    directions at once:

      * `var h = e.origin; if (!h.startsWith(TRUSTED)) return;` matched no check
        pattern, so a handler with a real (if weak) origin check was graded
        `NONE` - "the handler accepts messages from any origin" - and scored the
        full 45 points for it. That is the loudest possible false positive;
      * the hostname pattern had no tie to the origin at all, so an unrelated
        `location.hostname.includes("staging")` next to a strict `===` check
        dragged the verdict down to WEAK - the same defect rule 19 fixed for
        `new RegExp`.
    """
    base = r"(?:%s\s*\.\s*origin|(?<![.\w$])origin\b)" % re.escape(evar)
    return _event_prop_expression(body, evar, "origin", base)


def _event_prop_expression(body: str, evar: str, prop: str, base: str) -> str:
    """Alternation matching `event.<prop>` and every name bound to it.

    Shared by the origin and the source analysis: both grade a guard that is
    written on a name (`var s = e.source; if (s !== frame) return;`) and both
    used to see nothing there at all.
    """
    names: set = set()
    alt = base
    for _round in range(2):
        found = set()
        # var h = <anything mentioning the property>   (one statement, one line)
        for m in re.finditer(r"(?:var|let|const)?\s*(?<![.\w$])(%s)\s*=(?!=)\s*([^;\n]{0,200})"
                             % IDENT, body):
            name, rhs = m.group(1), m.group(2)
            if name in _NON_ALIAS or name == evar or name in names:
                continue
            if re.search(alt, rhs):
                found.add(name)
        # const { origin: o } = event / const { source } = event
        for m in re.finditer(r"(?:var|let|const)\s*\{([^}]{1,200})\}\s*=(?!=)\s*"
                             r"(?<![.\w$])%s(?![\w$.])" % re.escape(evar), body):
            for piece in m.group(1).split(","):
                key, _, alias = piece.split("=")[0].strip().partition(":")
                key, alias = key.strip(), (alias.strip() or key.strip())
                if key == prop and re.match(r"^%s$" % IDENT, alias) \
                        and alias not in _NON_ALIAS:
                    found.add(alias)
        new = found - names
        names |= found
        parts = [base] + [r"(?<![\w$.])%s(?![\w$])" % re.escape(n) for n in sorted(names)]
        alt = "(?:%s)" % "|".join(parts)
        if not new:
            break
    return alt


def source_expression(body: str, evar: str) -> str:
    """Every expression carrying `event.source`, including names bound to it.

    Rule 35 taught the origin analysis to follow a check written on a name; the
    source analysis was left matching the literal `e.source` only. A handler
    written `const { source } = e; if (source !== frame.contentWindow) return;`
    therefore recorded no source check, so the `source-null` exploit path was
    never chosen and `--confirm` posted with the ordinary sender - which that
    handler rejects. Forty payloads, no signal, and the one delivery that would
    have worked was never tried.

    Unlike `origin`, a bare `source` is an ordinary variable name in plenty of
    unrelated code, so it counts only once this handler has bound it to the
    event - which the destructuring pass above establishes.
    """
    return _event_prop_expression(body, evar, "source",
                                  r"(?:%s\s*\.\s*source)" % re.escape(evar))


def analyse_origin(body: str, evar: str) -> tuple:
    """Return (checks, verdict)."""
    checks: list = []
    o = origin_expression(body, evar)
    has_origin_ref = bool(re.search(o, body))

    def add(method, ev, weakness, bypass, weight, allowed=None, enforced=True):
        checks.append(OriginCheck(method=method, evidence=U.clamp(ev, 180),
                                  weakness=weakness, bypass=bypass, weight=weight,
                                  allowed=allowed or [], enforced=enforced))

    # strict equality against a literal
    for m in re.finditer(r"%s\s*(===|!==|==|!=)\s*[\"']([^\"']+)[\"']" % o, body):
        op, val = m.group(1), m.group(2)
        loose = op in ("==", "!=")
        add("equality" + ("(loose)" if loose else "(strict)"),
            m.group(0),
            "loose comparison, type coercion possible" if loose else "",
            "none for the string comparison itself - pivot to XSS on the trusted origin, "
            "or to a relay/echo gadget hosted on it",
            8 if loose else 0, allowed=[val])
    for m in re.finditer(r"[\"']([^\"']+)[\"']\s*(===|!==|==|!=)\s*%s" % o, body):
        add("equality(reversed)", m.group(0), "", "same as equality", 0, allowed=[m.group(1)])

    # comparison against window.origin / location.origin
    for m in re.finditer(r"%s\s*(?:===|!==|==|!=)\s*(?:window|self|document\.location|location)"
                         r"\s*\.\s*origin" % o, body):
        add("window.origin", m.group(0),
            "both sides become the string \"null\" inside a sandboxed (opaque-origin) iframe "
            "or a popup opened from one",
            "sandbox=\"allow-scripts allow-popups\" iframe -> window.open(target) -> "
            "e.origin == window.origin is \"null\" == \"null\"", 30)

    # substring / prefix / suffix / regex style checks
    weak_patterns = [
        ("indexOf", r"[\"'][^\"']*[\"']\s*\.\s*indexOf\s*\(\s*%s" % o,
         "indexOf() tests containment, not equality",
         "register a domain that is a prefix/substring of the trusted origin "
         "(e.g. https://app-sj17.ma... for https://app-sj17.marketo.com)", 34),
        ("indexOf(reversed)", r"%s\s*\.\s*indexOf\s*\(" % o,
         "indexOf() on the origin tests containment anywhere in the string",
         "https://evil.com/?x=https://trusted.com or https://trusted.com.evil.com", 34),
        ("search", r"%s\s*\.\s*search\s*\(" % o,
         "String.prototype.search() coerces its argument to a RegExp - unescaped dots "
         "become wildcards",
         "www.s.fedomain.com style domain matching www.safedomain.com", 34),
        ("match", r"%s\s*\.\s*match\s*\(" % o,
         "match() runs a RegExp; without ^...$ anchors it matches anywhere",
         "https://evil.com/#https://trusted.com or trusted.com.evil.com", 32),
        ("startsWith", r"%s\s*\.\s*startsWith\s*\(" % o,
         "prefix-only check",
         "https://trusted.com.evil.com (and https://trusted.com@evil.com in older parsers)", 32),
        ("endsWith", r"%s\s*\.\s*endsWith\s*\(" % o,
         "suffix-only check without a dot boundary",
         "https://eviltrusted.com when the check is endsWith(\"trusted.com\")", 32),
        ("includes", r"%s\s*\.\s*includes\s*\(" % o,
         "substring containment",
         "https://evil.com/?trusted.com or https://trusted.com.evil.com", 34),
        # the regex has to be tested *against the origin*: a bare `new RegExp`
        # anywhere in the body used to match, which turned a handler with a strict
        # `===` check and an unrelated regex into a WEAK verdict
        ("regex.test", r"(?:\.\s*test\s*\(\s*%s|new\s+RegExp\([^)]{0,200}\)\s*\.\s*test"
                       r"\s*\(\s*%s)" % (o, o),
         "regex origin check - verify anchors and escaped dots",
         "unanchored or unescaped-dot regexes match attacker domains "
         "(trusted.com -> trustedXcom / evil.com/trusted.com)", 30),
        ("array allowlist", r"\[[^\]]{0,300}\]\s*\.\s*(?:indexOf|includes)\s*\(\s*%s" % o,
         "allowlist membership - only as strong as the weakest listed origin",
         "any XSS or open relay on a listed partner origin becomes a bridge into this handler", 12),
        # the hostname has to be *the sender's*: a bare `hostname.includes(...)`
        # matched `location.hostname.includes("staging")` sitting next to a strict
        # `===` check and turned the verdict WEAK on a handler that validates
        # properly (rule 19's defect, one pattern over)
        ("hostname suffix",
         # `new URL(e.origin).hostname.endsWith(...)` - the `)` between the origin
         # and the property is why this cannot be a plain `origin.hostname`
         r"%s[^;\n]{0,40}?\.\s*(?:hostname|host)\s*\.\s*"
         r"(?:endsWith|indexOf|includes|startsWith)\s*\(" % o,
         "hostname suffix check on the sender origin",
         "sub.trusted.com.evil.com / eviltrusted.com depending on the boundary", 30),
        # …and the referrer only counts when it is being *compared*, not merely
        # mentioned: a handler that logs document.referrer still validates origin
        ("referrer",
         r"document\s*\.\s*referrer\s*(?:===|!==|==|!=)"
         r"|(?:===|!==|==|!=)\s*document\s*\.\s*referrer"
         r"|document\s*\.\s*referrer\s*\.\s*(?:indexOf|includes|startsWith|endsWith|"
         r"match|search)\s*\(",
         "document.referrer used instead of event.origin",
         "referrer is suppressible/spoofable in navigations and absent in many flows", 30),
    ]
    for name, pat, weakness, bypass, weight in weak_patterns:
        m = re.search(pat, body)
        if m:
            allowed = re.findall(r"[\"'](https?://[^\"']+|[\w.-]+\.[a-z]{2,})[\"']",
                                 body[max(0, m.start() - 160):m.end() + 160])
            add(name, m.group(0), weakness, bypass, weight, allowed=U.dedupe(allowed))

    # A handler that gates on document.referrer never touches event.origin, so the
    # "no event.origin reference" branch below used to file it as NONE - "accepts
    # messages from any origin". It does not: it rejects a sender whose referrer
    # does not match. The check is bad, which is what WEAK means.
    if any(c.method == "referrer" for c in checks):
        has_origin_ref = True

    # Enforcement shape matters: a negative guard (`if (origin !== X) return;`) must
    # bail out, while a positive guard (`if (origin === X) { ... }`) wraps the
    # sensitive path and needs no return.
    if checks:
        first = re.search(o, body)
        if first:
            before = body[max(0, first.start() - 40):first.start()]
            after = body[first.start():first.start() + 240]
            negative = bool(re.search(r"!==|!=|!\s*$|!\s*\(\s*$", before + after[:40]))
            guarded_if = bool(re.search(r"\bif\s*\([^)]{0,40}$", before))
            bails = bool(re.search(r"\b(?:return|throw|abort|reject|continue)\b", after))
            if negative and not bails:
                checks.append(OriginCheck(
                    method="unenforced", evidence=U.clamp(after, 140),
                    weakness="origin is compared but no return/throw guards the failure path",
                    bypass="the handler keeps running after a failed comparison - "
                           "confirm at runtime that the sink is still reached",
                    weight=25, enforced=False))
            elif not guarded_if and not bails and not negative:
                checks.append(OriginCheck(
                    method="unenforced", evidence=U.clamp(after, 140),
                    weakness="the origin comparison does not obviously gate anything",
                    bypass="verify at runtime whether the comparison controls the sink",
                    weight=12, enforced=False))

    if not has_origin_ref:
        checks.insert(0, OriginCheck(
            method="none", evidence="no event.origin reference in handler body",
            weakness="the handler accepts messages from any origin",
            bypass="postMessage directly from an attacker page (iframe or popup)",
            weight=45))
        return checks, "NONE"

    if any(c.method == "none" for c in checks):
        return checks, "NONE"
    if any(c.method == "window.origin" for c in checks):
        return checks, "NULL-ORIGIN"
    if any(c.weight >= 25 for c in checks):
        return checks, "WEAK"
    if checks:
        return checks, "STRICT"
    return checks, "NONE"


def analyse_source(body: str, evar: str) -> list:
    out = []
    src_expr = source_expression(body, evar)
    seen: set = set()
    # `frame.contentWindow !== e.source` is the same check written the other way
    # round, and the origin analysis has matched both directions since it was
    # written - this one only ever looked at the left-hand form
    patterns = [r"%s\s*(===|!==|==|!=)\s*[^)\s;&|]+" % src_expr,
                r"[\w$.\[\]]+\s*(===|!==|==|!=)\s*%s(?![\w$])" % src_expr]
    for pat in patterns:
        for m in re.finditer(pat, body):
            if m.start() in seen:
                continue
            seen.add(m.start())
            loose = m.group(1) in ("==", "!=")
            out.append(OriginCheck(
                method="source" + ("(loose)" if loose else "(strict)"),
                evidence=U.clamp(m.group(0), 160),
                weakness="event.source can be forced to null" + (
                    "; loose comparison also makes null == undefined true" if loose else ""),
                bypass="send the message from an iframe and remove that iframe immediately - "
                       "the receiver observes event.source === null "
                       "(pair with DOM clobbering to make the compared window undefined)",
                weight=22 if loose else 18))
    return out


def analyse_shape(body: str, evar: str, aliases: list) -> MessageShape:
    shape = MessageShape()
    alias_alt = _alias_alt(aliases) or _alias_alt([evar])

    if re.search(r"JSON\s*\.\s*parse\s*\(\s*%s" % alias_alt, body):
        shape.data_kind = "json-string"
        shape.notes.append("handler JSON.parse()s the message - send a JSON string, not an object")

    m = re.search(r"(?:%s)\s*\.\s*split\s*\(\s*[\"']([^\"']{1,4})[\"']" % alias_alt, body)
    if m:
        shape.data_kind = "delimited"
        shape.delimiter = m.group(1)
        shape.notes.append(f"handler splits the message on {m.group(1)!r} - "
                           "send a delimited string")

    if re.search(r"(?:%s)\s*(?:===|==)\s*[\"']" % re.escape(evar + ".data"), body) and \
            shape.data_kind == "object":
        shape.data_kind = "string"

    # required constants:  X.type === "FOO"  /  X.type == "FOO"
    def _remember(key, val, at=None):
        # `typeof d.data === "string"` constrains the type, not the value
        if at is not None and "typeof" in body[max(0, at - 12):at]:
            return
        shape.required.setdefault(key, val)
        shape.alternatives.setdefault(key, [])
        if val not in shape.alternatives[key]:
            shape.alternatives[key].append(val)

    for m in re.finditer(r"(?:%s)\s*\.\s*(%s)\s*(?:===|==)\s*[\"']([^\"']{1,80})[\"']"
                         % (alias_alt, IDENT), body):
        _remember(m.group(1), m.group(2), m.start())
    for m in re.finditer(r"[\"']([^\"']{1,80})[\"']\s*(?:===|==)\s*(?:%s)\s*\.\s*(%s)"
                         % (alias_alt, IDENT), body):
        _remember(m.group(2), m.group(1), m.start())
    # negative guards mean the same thing: `if (d.type !== "render") return;` still
    # tells us the value the handler wants to see.
    for m in re.finditer(r"(?:%s)\s*\.\s*(%s)\s*(?:!==|!=)\s*[\"']([^\"']{1,80})[\"']"
                         % (alias_alt, IDENT), body):
        _remember(m.group(1), m.group(2), m.start())
    for m in re.finditer(r"[\"']([^\"']{1,80})[\"']\s*(?:!==|!=)\s*(?:%s)\s*\.\s*(%s)"
                         % (alias_alt, IDENT), body):
        _remember(m.group(2), m.group(1), m.start())
    # A guard is just as often written on a name the message was unpacked into:
    #   const { type, detail } = e.data;  if (type !== "notify") return;
    # Without this the constant is never learned, the matrix omits it, and the
    # handler returns at its first line for all forty payloads - a live bug that
    # reports "no payload matched the handler's expected message shape".
    prefixes = alias_prefixes(body, evar, aliases)
    for alias, paths in prefixes.items():
        path = next((p for p in paths if p), "")
        if not path or "." in path:      # nested guards are left to the sink paths
            continue
        pat = r"(?<![\w$.])%s\s*(?:===|==|!==|!=)\s*[\"']([^\"']{1,80})[\"']" % re.escape(alias)
        for m in re.finditer(pat, body):
            _remember(path, m.group(1), m.start())
        pat = r"[\"']([^\"']{1,80})[\"']\s*(?:===|==|!==|!=)\s*(?<![\w$.])%s(?![\w$])" \
              % re.escape(alias)
        for m in re.finditer(pat, body):
            _remember(path, m.group(1), m.start())

    # bare string constants compared anywhere in the handler make good trigger values
    shape.constants = U.dedupe(re.findall(r"[\"']([A-Za-z][\w.:-]{2,40})[\"']", body))[:12]

    # switch (data.type) { case "A": ... }
    for m in re.finditer(r"switch\s*\(\s*(?:%s)\s*\.\s*(%s)\s*\)\s*\{" % (alias_alt, IDENT), body):
        key = m.group(1)
        brace = body.find("{", m.end() - 1)
        if brace < 0:
            continue
        end = J.find_matching(body, brace)
        block = body[brace:end if end > 0 else min(len(body), brace + 1200)]
        vals = re.findall(r"case\s+[\"']([^\"']{1,60})[\"']", block)
        if vals:
            shape.switch_values = U.dedupe(vals)
            shape.required.setdefault(key, vals[0])

    # every property read off the message
    props = re.findall(r"(?:%s)\s*\.\s*(%s)" % (alias_alt, IDENT), body)
    props += re.findall(r"(?:%s)\s*\[\s*[\"'](%s)[\"']\s*\]" % (alias_alt, IDENT), body)
    skip = {"data", "origin", "source", "ports", "length", "indexOf", "split",
            "toString", "hasOwnProperty", "forEach", "map", "match", "replace", "then",
            "isTrusted", "target", "currentTarget", "timeStamp", "lastEventId", "bubbles",
            "cancelable", "composed", "defaultPrevented", "eventPhase", "srcElement",
            "preventDefault", "stopPropagation", "stopImmediatePropagation", "returnValue",
            "constructor", "prototype", "trim", "slice", "substring", "toLowerCase",
            "toUpperCase", "charAt", "concat", "join", "push", "filter", "reduce",
            "postMessage", "contentWindow", "parent", "top", "self", "closed"}
    shape.properties = [p for p in U.dedupe(props) if p not in skip][:25]
    return shape


# `?.` is everywhere in modern bundles (`el?.innerHTML`, `handlers[m]?.(arg)`).
# Every sink pattern is written against `.`, so the optional-chaining `?` is
# blanked out for matching only - offsets stay identical, evidence still comes
# out of the original body.
_OPTIONAL_CHAIN = re.compile(r"\?(\s*[.\[(])")


def _match_view(body: str) -> str:
    return _OPTIONAL_CHAIN.sub(lambda m: " " + m.group(1), body)


# `.src =` is one regex but several very different bugs. Grading every tainted
# `.src` assignment as a script load turns `img.src = e.data.url` - a tracking
# pixel - into a CRITICAL DOM XSS. The element the assignment is made on decides
# the category, and when nothing identifies it the generic navigation grading is
# the honest one.
_SRC_ELEMENT_HINTS = [
    ("script.src", re.compile(r"(?<![\w$])script", re.I)),
    ("iframe.src", re.compile(r"(?<![\w$])i?frame", re.I)),
    ("new Image().src", re.compile(r"(?<![\w$])(?:img|image)", re.I)),
]
_SRC_SINK_NAMES = {name for name, _ in _SRC_ELEMENT_HINTS} | {"element.src"}

# setAttribute() is only a script-execution sink for attributes that load or run
# something. `el.setAttribute('title', e.data.x)` is not one, and grading it as
# js-exec was worth 45 points and a CRITICAL on its own.
_DANGEROUS_ATTR_RE = re.compile(
    r"^[\"'](?:src|srcdoc|href|xlink:href|data|action|formaction|poster|background|"
    r"codebase|style|on\w+)[\"']$", re.I)
_LITERAL_ARG_RE = re.compile(r"^[\"'][^\"']*[\"']$")


def _src_element_matches(name: str, context: str) -> bool:
    """Does this `.src =` assignment belong to the element `name` describes?"""
    hits = [n for n, rx in _SRC_ELEMENT_HINTS if rx.search(context)]
    if name == "element.src":
        return not hits
    return name in hits


def analyse_sinks(body: str, evar: str, aliases: list) -> list:
    out: list = []
    seen = set()
    scan = _match_view(body)
    for name, category, kind, pattern in SINKS:
        for m in re.finditer(pattern, scan):
            key = (name, m.start())
            if key in seen:
                continue
            seen.add(key)
            hit = body[m.start():m.end()]      # original text, `?.` intact
            if kind == "assign":
                eq = body.find("=", m.start())
                if eq < 0:
                    continue
                expr = _statement_rhs(body, eq)
                evidence = U.clamp(hit + " " + expr, 200)
            elif kind == "call":
                expr = _call_args(body, m.end() - 1)
                evidence = U.clamp(hit + expr + ")", 200)
            else:  # index
                expr = m.group(1) if m.groups() else hit
                evidence = U.clamp(hit, 200)
            tainted, via = is_tainted(expr, aliases, evar)
            if kind == "index" and tainted:
                pass  # attacker controls the property name - always interesting
            conf = "high" if tainted else "low"
            # timers only matter when handed a string
            if name.startswith("setTimeout") or name.startswith("setInterval"):
                if not tainted:
                    continue
                if re.match(r"^\s*(?:function|\(|%s\s*=>)" % IDENT, expr):
                    continue
            if name == "jQuery($tainted)" and not tainted:
                continue
            context = body[max(0, m.start() - 140):m.end()]
            if name == "script.text" and not re.search(
                    r"(?<![\w$])script|createElement", context, re.I):
                continue
            if name in _SRC_SINK_NAMES and not _src_element_matches(name, context):
                continue
            if name in ("anchor.href", "script.text") or name in _SRC_SINK_NAMES:
                if not tainted:
                    continue
            if name == "setAttribute(src/href)":
                first = (J.split_args(expr) or [""])[0].strip()
                if _LITERAL_ARG_RE.match(first) and not _DANGEROUS_ATTR_RE.match(first):
                    continue    # a fixed, harmless attribute name
                if not tainted:
                    continue
            if not tainted and category in ("storage", "network", "relay", "proto-pollution"):
                continue
            out.append(Sink(name=name, category=category, evidence=evidence,
                            tainted=tainted, taint_via=via, offset=m.start(),
                            confidence=conf))
    # de-duplicate overlapping generic matches at the same offset
    best = {}
    for s in out:
        k = (s.offset, s.category)
        if k not in best or SINK_WEIGHT.get(s.category, 0) > SINK_WEIGHT.get(best[k].category, 0):
            best[k] = s
    return sorted(best.values(), key=lambda s: (not s.tainted, -SINK_WEIGHT.get(s.category, 0)))


# method names worth keeping a dispatch finding loud for, even when the map is a
# known fixed set - one of these in the surface is a bug on its own
_LOUD_METHOD = re.compile(
    r"eval|exec|render|write|html|inject|script|navigate|redirect|location|"
    r"origin|token|auth|login|session|credential|storage|cookie|upload|"
    r"fetch|request|proxy|import|require|template", re.I)

_DISPATCH_OBJECT = re.compile(r"^((?:%s)(?:\s*\.\s*%s)*)\s*\[" % (IDENT, IDENT))


def resolve_dispatch_maps(lis: Listener) -> None:
    """Name the methods a dynamic dispatch can actually reach.

    `obj[data.method](arg)` is only "arbitrary method invocation" while nobody
    knows what `obj` is. When the file defines it as a literal - an embed SDK's
    map of four exported callbacks, say - the call surface is those keys and the
    finding has to say so instead of implying the whole prototype chain.
    """
    if not lis.scan_src:
        return
    for s in lis.sinks:
        if s.category != "dynamic-dispatch":
            continue
        m = _DISPATCH_OBJECT.match(s.evidence.strip())
        if not m or "." in m.group(1):
            continue
        keys = J.object_literal_keys(lis.scan_src, m.group(1).strip(), pos=lis.offset,
                                     stripped=lis.scan_stripped or None)
        if keys:
            s.dispatch_keys = keys


def analyse_origin_reuse(body: str, evar: str) -> str:
    """event.origin flowing into a URL, script src or persisted config (CAPIG pattern)."""
    o = r"%s\s*\.\s*origin" % re.escape(evar)
    pats = [
        (r"(?:host|url|endpoint|base|src|domain|origin)\s*[:=]\s*%s" % o,
         "event.origin stored as a host/base URL"),
        (r"%s\s*\+\s*[\"']" % o, "event.origin concatenated into a string"),
        (r"[\"'][^\"']*[\"']\s*\+\s*%s" % o, "event.origin concatenated into a string"),
        (r"setItem\s*\([^)]*%s" % o, "event.origin persisted to web storage"),
        (r"`[^`]*\$\{\s*%s" % o, "event.origin interpolated into a template literal"),
    ]
    for pat, desc in pats:
        m = re.search(pat, body)
        if m:
            return f"{desc}: {U.clamp(m.group(0), 140)}"
    return ""


# --------------------------------------------------------------------------
# listener discovery
# --------------------------------------------------------------------------

def find_listeners(asset, beautified: str | None = None) -> list:
    src = asset.source
    pretty = beautified if beautified is not None else J.beautify(src)
    scan = pretty
    stripped = J.strip_literals(scan)
    out: list = []
    seen_bodies = set()

    for kind, rx, _gi in REGISTRATIONS:
        for m in rx.finditer(scan):
            if kind == "addEventListener-var":
                var = m.group(1)
                if not re.search(r"%s\s*=\s*[\"']message[\"']" % re.escape(var), scan):
                    continue
            recv = ""
            method = ("addEventListener" if "addEventListener" in kind
                      else "attachEvent" if kind == "attachEvent"
                      else "onmessage" if kind == "onmessage" else "")
            if method:
                at = scan.find(method, m.start())
                # walk back over whitespace: `navigator . serviceWorker . addEventListener`
                j = at - 1
                while j >= 0 and scan[j].isspace():
                    j -= 1
                if j >= 0 and scan[j] == ".":
                    recv = J.receiver_expr(scan, j, stripped=stripped)
            fn = J.extract_function(scan, m.end())
            if fn is None:
                continue
            resolved_by_ref = False
            if fn.kind == "reference":
                resolved = J.resolve_reference(scan, fn.text, pos=fn.start,
                                               stripped=stripped)
                if resolved is None:
                    out.append(_mk_listener(asset, kind, fn, scan, m.start(),
                                            receiver=recv, stripped=stripped,
                                            note=f"handler passed by reference "
                                                 f"({fn.text}) - no definition for it in an "
                                                 f"enclosing scope of this file, check "
                                                 f"bundled/imported code"))
                    continue
                fn = resolved
                resolved_by_ref = True
            body = fn.body
            if len(body.strip()) < 5:
                continue
            sig = U.sha1(body[:4000])
            if sig in seen_bodies:
                continue
            seen_bodies.add(sig)
            out.append(_mk_listener(asset, kind, fn, scan, m.start(), receiver=recv,
                                    stripped=stripped, resolved_by_ref=resolved_by_ref))
    return out


# a handler body that never touches the event argument is almost certainly a
# mis-resolved reference (a different `e` in a minified bundle), not a handler.
_EVENT_USE_RX = r"\.\s*(?:data|origin|source|ports|isTrusted|target|currentTarget)\b"


def _looks_like_handler(fn) -> bool:
    body = fn.body
    if not fn.params:
        return bool(re.search(r"(?<![.\w$])event\s*\.", body))
    param = fn.params[0].strip()
    if param[:1] in ("{", "["):       # destructured param: ({data}) => ...
        return bool(destructured_aliases(param))
    return bool(re.search(r"%s\s*%s" % (re.escape(event_var(param)), _EVENT_USE_RX), body))


def _mk_listener(asset, kind, fn, scan, reg_offset, note: str = "", receiver: str = "",
                 stripped: str | None = None, resolved_by_ref: bool = False) -> Listener:
    param = fn.params[0].strip() if fn.params else ""
    evar = event_var(param)
    lis = Listener(
        asset_url=asset.url, page_url=asset.page_url, kind=kind, evar=evar, param=param,
        body=fn.body, body_pretty=J.beautify(fn.body) if len(fn.body) < 200000 else fn.body,
        text=U.clamp(fn.text, 400), offset=reg_offset,
        line=U.line_of(scan, reg_offset), third_party=getattr(asset, "third_party", False))
    if note:
        lis.notes.append(note)

    lis.receiver = receiver or "window"
    lis.receiver_kind, lis.reachable, lis.reach_note = classify_receiver(
        receiver, scan, reg_offset, stripped)
    if lis.reach_note:
        lis.notes.append(lis.reach_note)

    lis.body_resolved = resolved_by_ref
    if resolved_by_ref and not _looks_like_handler(fn):
        lis.body_confident = False
        lis.notes.append(
            "the handler was passed by reference and the definition found for it never "
            "reads .data/.origin/.source - it may be a different binding of the same "
            "name; confirm the body in DevTools before trusting this finding")
    lis.scan_src = scan
    lis.scan_stripped = stripped or ""
    ctx_before = scan[max(0, reg_offset - 500):reg_offset]
    lis.opener_gated = bool(re.search(r"window\s*\.\s*opener|\bopener\b", ctx_before))
    lis.frame_gate = J.frame_gate(scan, reg_offset, stripped=stripped)
    if lis.frame_gate == "framed":
        lis.notes.append("the listener is only registered when the page runs inside a "
                         "frame (a `top === window` guard returns before the "
                         "registration) - in a top-level window, including a popup, this "
                         "handler does not exist")
    elif lis.frame_gate == "top":
        lis.notes.append("the listener is only registered in a top-level window (a "
                         "framing guard returns before the registration) - iframe "
                         "delivery never reaches it, use a popup")
    if re.search(r"Math\s*\.\s*random", scan):
        m = re.search(r"(?:guid|token|cb|callback|nonce|id)\s*[:=][^;\n]{0,80}Math\s*\.\s*random"
                      r"|Math\s*\.\s*random[^;\n]{0,60}toString\s*\(\s*16", scan)
        if m:
            lis.random_tokens = U.clamp(m.group(0), 140)
    return lis


def body_key(lis) -> str:
    """Whitespace-insensitive identity for a handler body (bundle de-duplication)."""
    return U.sha1(re.sub(r"\s+", "", lis.body)[:4000])


def analyse_listener(lis: Listener) -> Listener:
    body = lis.body
    evar = lis.evar
    lis.aliases = collect_aliases(body, evar, lis.param)
    lis.origin_checks, lis.origin_verdict = analyse_origin(body, evar)
    lis.source_checks = analyse_source(body, evar)
    lis.uses_istrusted = bool(re.search(r"%s\s*\.\s*isTrusted" % re.escape(evar), body))
    lis.shape = analyse_shape(body, evar, lis.aliases)
    lis.sinks = analyse_sinks(body, evar, lis.aliases)
    resolve_dispatch_maps(lis)
    lis.origin_reused = analyse_origin_reuse(body, evar)

    # which message keys reach a sink?
    sink_keys = []
    for s in lis.sinks:
        if not s.tainted:
            continue
        for k in re.findall(r"\.\s*(%s)" % IDENT, s.evidence):
            if k in lis.shape.properties:
                sink_keys.append(k)
    lis.shape.sink_keys = U.dedupe(sink_keys)

    # ... and at which path. `{payload: "<img>"}` never satisfies a handler that
    # reads `d.payload.html`, so the matrix needs the nested shape, not just the
    # container key.
    prefixes = alias_prefixes(body, evar, lis.aliases)
    paths = []
    for s in lis.sinks:
        if not s.tainted:
            continue
        paths += sink_paths_from(s.evidence, prefixes)
    lis.shape.sink_paths = [p for p in U.dedupe(paths) if p][:8]

    _score(lis)
    return lis


def _score(lis: Listener) -> None:
    score = 0
    reasons = []

    origin_weight = max([c.weight for c in lis.origin_checks], default=0)
    if lis.origin_verdict == "NONE":
        score += 45
        reasons.append("no origin validation")
    elif lis.origin_verdict == "NULL-ORIGIN":
        score += 30
        reasons.append("e.origin compared to window.origin (null-origin bypass)")
    elif lis.origin_verdict == "WEAK":
        score += min(origin_weight, 36)
        reasons.append("weak origin validation")
    else:
        score += 4
        reasons.append("origin validation looks strict - needs a foothold on a trusted origin")

    if lis.uses_istrusted and lis.origin_verdict in ("NONE", "WEAK"):
        score += 6
        reasons.append("event.isTrusted used as if it were an authorisation check "
                       "(MDN: it only means the browser dispatched the event)")

    if lis.source_checks and lis.origin_verdict == "NONE":
        score += min(max(c.weight for c in lis.source_checks), 22)
        reasons.append("event.source check only (nullable)")

    sink = lis.primary_sink
    if sink:
        w = SINK_WEIGHT.get(sink.category, 10)
        score += w if sink.tainted else int(w * 0.35)
        reasons.append(f"{'tainted' if sink.tainted else 'untainted'} {sink.category} sink "
                       f"({sink.name})")
        cwe, title = SINK_CWE.get(sink.category, ("CWE-346", "Origin Validation Error"))
        lis.cwe, lis.cwe_title = cwe, title
    else:
        reasons.append("no dangerous sink identified in the handler body")

    if lis.origin_reused:
        score += 12
        reasons.append("event.origin reused as data (script/config source)")
        if not sink:
            lis.cwe, lis.cwe_title = SINK_CWE["origin-derived-load"]

    if lis.random_tokens:
        score += 6
        reasons.append("message token generated with Math.random() (predictable)")

    if lis.third_party:
        score -= 6
        reasons.append("third-party script (confirm it is in scope before reporting)")

    # ---- ceilings ---------------------------------------------------------
    # Nothing above this line knows whether the handler can be reached at all,
    # or whether the body being scored is really the handler's. A finding that
    # fails either test is not a bug however loud its sink is.
    tainted_now = any(s.tainted for s in lis.sinks)
    if lis.reachable is False:
        score = min(score, 8)
        reasons.append(f"NOT cross-origin reachable: the listener is on a "
                       f"{lis.receiver_kind}, not a window - reported for completeness only")
    elif lis.reachable is None:
        score = min(score, 55 if tainted_now else 30)
        reasons.append("receiver could not be proven to be a window - verify in DevTools "
                       "that a cross-origin postMessage actually reaches this handler")
    if not lis.body_confident:
        score = min(score, 30)
        reasons.append("handler body resolved by name and not verified - severity held down")
    if not lis.sinks and not lis.origin_reused:
        score = min(score, 30)
        reasons.append("reachability only, no data sink: on its own this is not a "
                       "reportable bug - it needs a sink or a chain")
    keys = sink.dispatch_keys if sink is not None else []
    if keys and not any(_LOUD_METHOD.search(k) for k in keys):
        # the index is attacker-controlled, but the object is a literal this file
        # defines: the call surface is these methods, not the prototype chain
        score = min(score, 59)
        reasons.append(f"dispatch target is a fixed map of {len(keys)} method(s) "
                       f"({', '.join(keys[:8])}{', …' if len(keys) > 8 else ''}) - not "
                       f"arbitrary invocation; read those methods to decide whether any "
                       f"of them is worth a report")
    elif keys:
        reasons.append(f"dispatch map exposes {len(keys)} method(s): "
                       f"{', '.join(keys[:8])}{', …' if len(keys) > 8 else ''}")

    lis.score = max(0, min(100, score))
    lis.notes.extend(reasons)

    if lis.score >= 78:
        lis.severity = "CRITICAL"
    elif lis.score >= 60:
        lis.severity = "HIGH"
    elif lis.score >= 40:
        lis.severity = "MEDIUM"
    elif lis.score >= 22:
        lis.severity = "LOW"
    else:
        lis.severity = "INFO"

    tainted_sink = bool(sink and sink.tainted)
    if tainted_sink and lis.origin_verdict in ("NONE", "NULL-ORIGIN"):
        lis.confidence = "high"
    elif tainted_sink or lis.origin_verdict == "NONE":
        lis.confidence = "medium"
    else:
        lis.confidence = "low"

    # CVSS
    if sink and sink.category in ("js-exec", "html-injection") and tainted_sink:
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"
    elif (sink and sink.category == "dynamic-dispatch" and sink.dispatch_keys
            and not any(_LOUD_METHOD.search(k) for k in sink.dispatch_keys)):
        # a known, narrow call surface does not warrant a scope-change vector
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    elif sink and sink.category in ("proto-pollution", "dynamic-dispatch", "origin-derived-load"):
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
    elif sink and sink.category == "navigation":
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    elif sink and sink.category in ("storage", "network", "relay"):
        vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    else:
        vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
    if lis.origin_verdict == "STRICT":
        vec = vec.replace("AC:L", "AC:H")
    if lis.reachable is False:
        # no cross-origin sender exists - do not ship an attacker-facing vector
        vec = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"
        lis.confidence = "low"
    elif lis.reachable is None or not lis.body_confident:
        lis.confidence = "low"
    lis.cvss_score, lis.cvss = cvss31(vec)
    lis.fid = U.sha1(f"{lis.asset_url}|{lis.line}|{U.sha1(lis.body[:2000])}")[:12]


# --------------------------------------------------------------------------
# sender-side analysis (data leaving the page)
# --------------------------------------------------------------------------

def _sender_evidence(src: str, start: int, arglen: int) -> str:
    nl = src.rfind("\n", 0, start)
    begin = max(nl + 1, start - 80)
    return src[begin:start + arglen + 20]


def find_sender_issues(asset, beautified: str | None = None) -> list:
    # the caller passes the beautified source it already has: pretty-printing a
    # multi-megabyte bundle is the single most expensive step of a scan, and doing
    # it once per asset instead of once per pass halves it
    src = beautified if beautified is not None else J.beautify(asset.source)
    out = []
    for m in re.finditer(r"\.postMessage\s*\(", src):
        args_text = _call_args(src, m.end() - 1, limit=600)
        args = J.split_args(args_text)
        if len(args) < 2:
            continue
        target = args[1].strip().strip("'\"")
        if target not in ("*",):
            continue
        payload = args[0]
        hints = U.dedupe(SENSITIVE_RE.findall(payload))
        line = U.line_of(src, m.start())
        issue = SenderIssue(asset_url=asset.url, page_url=asset.page_url,
                            evidence=U.clamp(_sender_evidence(src, m.start(),
                                                              len(args_text)), 220),
                            target_origin="*", sensitive_hints=hints, line=line)
        if hints:
            issue.score = 55
            issue.severity = "MEDIUM"
            issue.cvss_score, issue.cvss = cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N")
            issue.notes.append("sensitive-looking fields sent with a wildcard targetOrigin - "
                               "if the receiving frame/window can be navigated to an attacker "
                               "origin, the message is delivered to the attacker")
        else:
            issue.score = 22
            issue.severity = "LOW"
            issue.cvss_score, issue.cvss = cvss31("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N")
            issue.notes.append("wildcard targetOrigin - review what this message carries "
                               "at runtime before reporting")
        issue.fid = U.sha1(f"{asset.url}|{line}|{issue.evidence}")[:12]
        out.append(issue)
    return out


# --------------------------------------------------------------------------
# exploit path selection
# --------------------------------------------------------------------------

_SEV_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# verdicts that mean the browser actually saw the bug happen; `pmhunter.PROVEN`
# is this tuple, so the confirmed-only filter and the re-grading cannot drift
PROVEN_VERDICTS = ("CONFIRMED", "CONFIRMED-INJECTION", "CONFIRMED-REDIRECT",
                   "CONFIRMED-REQUEST")
_PROVEN_VERDICTS = PROVEN_VERDICTS

# What the browser actually observed, and the grade that observation supports -
# never more than was observed. A beacon from markup that was merely parsed stays
# markup injection, a navigation of the victim stays a redirect, and a URL the
# target origin merely requested stays a request: the distinction the payload
# label sets (`confirm.MARKUP_PAYLOAD_LABELS` / `URL_PAYLOAD_LABELS`) and the
# reason there is more than one CONFIRMED-* verdict.
_PROVEN_GRADE = {
    "js-exec":         ("CRITICAL", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"),
    "proto-pollution": ("HIGH",     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"),
    "html-injection":  ("MEDIUM",   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "navigation":      ("MEDIUM",   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    # the target origin fetched a URL the message chose, and the response is not
    # readable across the origin boundary - integrity only, and no more
    "network":         ("MEDIUM",   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N"),
}


# The payload family each label segment comes from. The grade a confirmation
# supports and the payloads that reproduce it are two different questions: an
# `img-onerror` payload that ends in `exec` proves script execution (CRITICAL),
# but it is HTML injection that carries it, so the PoC has to ship HTML. Writing
# the signal's category onto the recorded sink made `build_messages` pick
# JS_PAYLOADS, and a PoC that pastes raw JavaScript into innerHTML runs nothing -
# a page that reads like an exploit for a bug the tool had just proven.
_LABEL_FAMILY = {
    "img-onerror": "html-injection", "unquoted-img": "html-injection",
    "svg-onload": "html-injection", "breakout-img": "html-injection",
    "iframe-srcdoc": "html-injection", "details-ontoggle": "html-injection",
    "img-load": "html-injection", "dangling-markup": "html-injection",
    "form-hijack": "html-injection", "base-hijack": "html-injection",
    "generic": "html-injection",
    "raw-js": "js-exec", "string-timer": "js-exec",
    "javascript-uri": "navigation", "data-uri": "navigation",
    "external-redirect": "navigation",
    "proto-marker": "proto-pollution", "proto-xss-gadget": "proto-pollution",
    "constructor-proto": "proto-pollution",
    "dispatch": "dynamic-dispatch",
    # a bare collector URL: whatever sink took it, what it proves is a request
    "marker": "network",
}


def payload_family(label: str, default: str) -> str:
    """The sink category the payload that won belongs to.

    Labels nest (`string:img-onerror`, `delim:render:img-onerror`,
    `img-onerror:payload.html`), so every segment is considered.
    """
    for seg in (label or "").split(":"):
        if seg in _LABEL_FAMILY:
            return _LABEL_FAMILY[seg]
    return default


def needs_runtime_proof(lis: Listener) -> bool:
    """True when only the browser can settle what this handler does.

    A reachable handler whose body shows no sink is not a low-value finding, it
    is an *ungraded* one: in almost every real bundle the handler unpacks the
    message and hands it to a helper, and the sink is in the helper. `_score`
    caps that at 30 - LOW - so a severity floor (`--confirm-severity`, MEDIUM by
    default) skipped precisely the findings confirmation exists to resolve.

    Measured on a handler that passes `e.data` to a helper that writes
    `innerHTML`: skipped entirely at the default floor ("no finding qualified
    for confirmation"), CONFIRMED with exec + beacon one severity step lower.
    The same shape accounts for all eight reachable handlers in the recorded
    15.acronis.com scan, every one of them `sinks=0` and never confirmed.
    """
    if lis.reachable is False or lis.delivery_blocked:
        return False
    return not lis.sinks


def apply_confirmation(lis: Listener, rep) -> Listener:
    """Re-grade a finding the browser proved, using only what it observed.

    Runtime evidence outranks a static guess. Without this, a handler whose sink
    the static pass could not see kept that pass's verdict after the browser had
    watched the canary execute in the target origin: LOW, CVSS 3.1 with
    `AC:H/C:L/I:N`, CWE-346 "accepts cross-origin messages" - a proven DOM XSS
    written up as an informational. It only ever raises, and only to the grade
    the observed signal supports.
    """
    if rep is None or getattr(rep, "verdict", "") not in _PROVEN_VERDICTS:
        return lis
    kinds = {s.kind for r in rep.evidence for s in r.signals}
    if rep.verdict == "CONFIRMED-REDIRECT":
        category = "navigation"
    elif rep.verdict == "CONFIRMED-INJECTION":
        category = "html-injection"
    elif rep.verdict == "CONFIRMED-REQUEST":
        # a URL the message carried was requested by the target origin: not
        # markup, not execution, not a redirect of the victim itself
        category = "network"
    elif kinds & {"exec", "dialog", "beacon"}:
        category = "js-exec"          # the canary itself ran in the target origin
    elif "pollution" in kinds:
        category = "proto-pollution"
    else:
        return lis
    severity, vector = _PROVEN_GRADE[category]
    # what the browser actually saw, kept on the finding so no wording surface
    # can promise more than that - the grade below only ever raises, and a
    # raised grade used to drag the title and the impact section up with it
    lis.proven_verdict = rep.verdict

    # the static pass saw no data flow at all: record the one the browser saw, so
    # the report, the title and the PoC pass stop saying there is no sink
    if not any(s.tainted for s in lis.sinks):
        best = rep.evidence[0]
        detail = next((s.detail for s in best.signals if s.kind in ("sink", "exec")), "")
        # the recorded sink takes the *payload's* category, so the PoC reproduces
        # the bug with the payloads that actually proved it; the severity below
        # still comes from the signal
        family = payload_family(best.label, category)
        lis.sinks.insert(0, Sink(
            name=f"{family} (proven in the browser)", category=family,
            evidence=U.clamp(f"payload '{best.label}' -> "
                             + ", ".join(s.kind for s in best.signals)
                             + (f": {detail}" if detail else ""), 200),
            tainted=True, taint_via="confirmed payload", confidence="high"))
        lis.cwe, lis.cwe_title = SINK_CWE.get(family, (lis.cwe, lis.cwe_title))
        lis.notes.append(
            "the static pass found no sink in the handler body - the sink is reached "
            "through a helper it does not follow. The browser observed it: this grade "
            "comes from the confirmation, not from the static analysis")

    if _SEV_ORDER.index(severity) > _SEV_ORDER.index(lis.severity):
        lis.severity = severity
    score, vec = cvss31(vector)
    if score > lis.cvss_score:
        lis.cvss_score, lis.cvss = score, vec
    lis.confidence = "high"
    return lis


def apply_page_context(lis: Listener, ctx) -> Listener:
    """Temper a finding with what the page's CSP actually permits.

    An `<img onerror>` payload does not execute under a nonce-based CSP. The bug
    is still real - markup injection into another origin's DOM - but calling it
    DOM XSS without saying so gets a report closed as informative.
    """
    if ctx is not None and lis.frame_gate == "framed" and not getattr(ctx, "framable", True):
        # the handler exists only in a framed document, and this document refuses
        # to be framed: no window an attacker can open ever registers it
        lis.delivery_blocked = "frame-gated"
        lis.notes.append(
            f"NOT reachable on this page: the listener is registered only when the "
            f"document is framed, and the page refuses framing "
            f"({getattr(ctx, 'framable_reason', 'framing blocked')}). A popup runs the "
            f"top-level path, where the registration never happens. Re-test on a path "
            f"of this host that does allow framing before treating it as a finding")
        lis.exploit_paths = []
        lis.severity = "INFO"
        lis.score = min(lis.score, 8)
        lis.confidence = "low"
        lis.cvss_score, lis.cvss = cvss31("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N")
        return lis
    if ctx is None:
        return lis
    # The two permissions are independent: `script-src 'unsafe-inline'` allows an
    # injected onerror= and still blocks eval(), because eval needs
    # 'unsafe-eval'. Gating this whole block on inline_js meant that page's
    # eval() sink was never checked, and the report claimed execution the policy
    # stops - the inflation this function exists to prevent, one directive over.
    inline_ok = getattr(ctx, "inline_js", True)
    eval_ok = getattr(ctx, "eval_allowed", True)
    if inline_ok and eval_ok:
        return lis
    sink = lis.primary_sink
    if sink is None:
        # Nothing to grade - but whether the page runs injected script is a fact
        # about the *page*, and the payload matrix needs it either way. Returning
        # here left a sinkless handler (the helper-function shape) without
        # `csp_blocks_inline`, so `build_messages` never prepended the
        # markup-only payloads and the only payloads it sent were `onerror=`
        # handlers the policy refuses to run. The canary still reached innerHTML,
        # so the run came back REACHED-SINK: real markup injection into another
        # origin, provable with one `<img src=collector>`, reported as unproven.
        if not inline_ok:
            lis.csp_blocks_inline = True
            lis.csp_note = getattr(ctx, "csp_note", "")
        return lis
    lis.csp_note = getattr(ctx, "csp_note", "")
    penalty = 0
    if sink.category == "html-injection" and not inline_ok:
        lis.csp_blocks_inline = True
        penalty = 12
        lis.notes.append("CSP blocks injected inline handlers: prove impact with "
                         "markup-only primitives (dangling markup exfiltration, form "
                         "action hijack, CSS injection) or find a CSP bypass "
                         "(JSONP/callback endpoint or a script-src host you control)")
    elif sink.category == "js-exec":
        if "eval" in sink.name.lower() or "Function" in sink.name:
            if not eval_ok:
                lis.csp_blocks_eval = True
                penalty = 15
                lis.notes.append("CSP has no 'unsafe-eval': the eval/Function sink throws "
                                 "instead of executing - verify in the browser before "
                                 "reporting execution")
    elif sink.category == "navigation" and not inline_ok:
        penalty = 6
        lis.notes.append("CSP governs javascript: URIs too - the redirect primitive "
                         "survives, the javascript: payload may not")
    if penalty:
        lis.score = max(0, lis.score - penalty)
        lis.severity = ("CRITICAL" if lis.score >= 78 else "HIGH" if lis.score >= 60
                        else "MEDIUM" if lis.score >= 40 else "LOW" if lis.score >= 22
                        else "INFO")
        lis.confidence = {"high": "medium", "medium": "low"}.get(lis.confidence,
                                                                 lis.confidence)
    if lis.csp_blocks_inline:
        # markup injection across an origin boundary, not proven code execution
        lis.cvss_score, lis.cvss = cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
        lis.cwe_title = "Cross-origin HTML injection via postMessage (CSP blocks script)"
    elif lis.csp_blocks_eval:
        # the message still reaches eval(), the policy is what stops it running
        lis.cvss_score, lis.cvss = cvss31("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N")
        lis.cwe_title = ("Attacker-controlled data reaches eval() via postMessage "
                         "(CSP blocks execution)")
    if lis.csp_blocks_inline or lis.csp_blocks_eval:
        # keep the headline severity and the CVSS band telling the same story
        band = ("CRITICAL" if lis.cvss_score >= 9 else "HIGH" if lis.cvss_score >= 7
                else "MEDIUM" if lis.cvss_score >= 4 else "LOW")
        order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        if order.index(band) < order.index(lis.severity):
            lis.severity = band
    return lis


def delivery_for(lis: Listener, framable: bool) -> str:
    """The one delivery that can actually get this handler registered.

    `choose_exploit_paths` has read the framing guard since rule 12, but the
    browser phase picked its delivery on its own - `popup if not framable or
    opener_gated else iframe` - and so ignored the guard entirely. A handler
    behind `if (window !== top) return;` (`frame_gate == "top"`) was confirmed
    over an iframe, where the registration never runs: forty payloads posted at
    a document that has no listener, and a live bug written off as "no signal".
    Both callers share this function now, so the PoC page and the confirmation
    can never disagree about which window the handler lives in.
    """
    if lis.frame_gate == "framed":
        return "iframe"         # a popup is top-level: no registration there
    if lis.frame_gate == "top":
        return "popup"          # a framed document never registers this handler
    if lis.opener_gated:
        return "popup"          # registers only when window.opener is set
    return "iframe" if framable else "popup"


def choose_exploit_paths(lis: Listener, framable: bool) -> list:
    if lis.reachable is False or lis.delivery_blocked:
        lis.exploit_paths = []          # there is no cross-origin delivery to pick
        return lis.exploit_paths
    if lis.frame_gate == "framed" and not framable:
        lis.exploit_paths = []          # registration needs a frame the page refuses
        return lis.exploit_paths
    paths = []
    base = "iframe" if delivery_for(lis, framable) == "iframe" else "popup"
    if lis.opener_gated and lis.frame_gate not in ("framed", "top"):
        # the PoC set keeps both pages here: the opener gate is read from code
        # near the registration and is a weaker signal than a framing guard, so
        # the iframe page is still worth shipping alongside the popup one
        base = "iframe" if framable else "popup"
    paths.append(base)
    if lis.opener_gated and base == "iframe" and lis.frame_gate != "framed":
        paths.append("popup")          # handler only registers when window.opener exists
    # the null-origin PoC delivers from a sandboxed iframe, so it is still a
    # framed document - which a top-only handler never is
    if lis.origin_verdict == "NULL-ORIGIN" and lis.frame_gate != "top":
        paths.append("null-origin")
    if lis.source_checks:
        paths.append("source-null")
    sink = lis.primary_sink
    if sink and sink.category == "proto-pollution":
        paths.append("proto-pollution")
    if lis.origin_verdict == "STRICT" and lis.sinks:
        paths.append("relay")
    if lis.random_tokens:
        paths.append("random-token")
    lis.exploit_paths = U.dedupe(paths)
    return lis.exploit_paths
