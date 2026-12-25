"""
Minimal, dependency-free JavaScript scanning primitives.

Real-world listener code is minified, packed and full of strings that contain
braces. Naive regex extraction produces garbage handlers, so every scan here is
lexically aware: it skips string literals, template literals (with nested
`${}`), comments and regex literals before counting brackets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

try:  # optional, greatly improves readability of minified handlers
    import jsbeautifier  # type: ignore

    _BEAUTIFY_OPTS = jsbeautifier.default_options()
    _BEAUTIFY_OPTS.indent_size = 2
    _BEAUTIFY_OPTS.max_preserve_newlines = 2
    _HAS_BEAUTIFIER = True
except Exception:  # pragma: no cover
    _HAS_BEAUTIFIER = False


# a regex literal may follow these tokens; otherwise `/` is division
_REGEX_PREV_CHARS = set("(,=:[!&|?{};+-*%~^<>\n\r")
_REGEX_PREV_WORDS = {
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
    "case", "do", "else", "yield", "await", "throw",
}

OPEN_TO_CLOSE = {"{": "}", "(": ")", "[": "]"}

_QUOTES = ("\"", "'", "`")


def beautify(src: str, limit: int = 4000000) -> str:
    """Pretty-print JS when possible; never raise, never choke on huge files."""
    if not _HAS_BEAUTIFIER or len(src) > limit:
        return src
    try:
        return jsbeautifier.beautify(src, _BEAUTIFY_OPTS)
    except Exception:
        return src


# --------------------------------------------------------------------------
# lexical skipping
# --------------------------------------------------------------------------

def _prev_significant(src: str, i: int) -> str:
    j = i - 1
    while j >= 0 and src[j] in " \t":
        j -= 1
    return src[j] if j >= 0 else ""


def _prev_word(src: str, i: int) -> str:
    j = i - 1
    while j >= 0 and src[j].isspace():
        j -= 1
    end = j + 1
    while j >= 0 and (src[j].isalnum() or src[j] in "_$"):
        j -= 1
    return src[j + 1:end]


def _regex_allowed(src: str, i: int) -> bool:
    ch = _prev_significant(src, i)
    if ch == "" or ch in _REGEX_PREV_CHARS:
        return True
    if ch.isalnum() or ch in "_$":
        return _prev_word(src, i) in _REGEX_PREV_WORDS
    return False


def _skip_string(src: str, i: int) -> int:
    """i points at a quote char; return index just past the closing quote."""
    quote = src[i]
    i += 1
    n = len(src)
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if quote == "`" and c == "$" and i + 1 < n and src[i + 1] == "{":
            depth = 1
            i += 2
            while i < n and depth:
                j = _skip_token(src, i)
                if j != i:
                    i = j + 1
                    continue
                if src[i] == "{":
                    depth += 1
                elif src[i] == "}":
                    depth -= 1
                i += 1
            continue
        if c == quote:
            return i + 1
        i += 1
    return n


def _skip_comment(src: str, i: int) -> int:
    if src.startswith("//", i):
        nl = src.find("\n", i)
        return len(src) if nl < 0 else nl
    end = src.find("*/", i + 2)
    return len(src) if end < 0 else end + 2


def _skip_regex(src: str, i: int) -> int:
    i += 1
    n = len(src)
    in_class = False
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            i += 1
            while i < n and src[i].isalpha():
                i += 1
            return i
        elif c == "\n":
            return i
        i += 1
    return n


def _skip_token(src: str, i: int) -> int:
    """If a string/comment/regex starts at i, return the index of its last char.

    Otherwise return i unchanged, so callers can test `j != i`.
    """
    n = len(src)
    if i >= n:
        return i
    c = src[i]
    if c in _QUOTES:
        return _skip_string(src, i) - 1
    if c == "/" and i + 1 < n and src[i + 1] in "/*":
        return _skip_comment(src, i) - 1
    if c == "/" and _regex_allowed(src, i):
        return _skip_regex(src, i) - 1
    return i


def find_matching(src: str, start: int) -> int:
    """Index of the bracket matching the one at `start` (-1 if unbalanced)."""
    if start >= len(src) or src[start] not in OPEN_TO_CLOSE:
        return -1
    opener = src[start]
    closer = OPEN_TO_CLOSE[opener]
    depth = 0
    i = start
    n = len(src)
    while i < n:
        j = _skip_token(src, i)
        if j != i:
            i = j + 1
            continue
        c = src[i]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_args(argtext: str) -> list:
    """Split a call argument list on top-level commas."""
    args, depth, buf = [], 0, []
    i, n = 0, len(argtext)
    while i < n:
        j = _skip_token(argtext, i)
        if j != i:
            buf.append(argtext[i:j + 1])
            i = j + 1
            continue
        c = argtext[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def strip_literals(src: str) -> str:
    """Blank out strings/comments/regex, preserving offsets - for safe regex use."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in _QUOTES:
            end = _skip_string(src, i)
            for k in range(i + 1, max(i + 1, min(end, n) - 1)):
                out[k] = " "
            i = end
            continue
        if c == "/" and i + 1 < n and src[i + 1] in "/*":
            end = _skip_comment(src, i)
            for k in range(i, min(end, n)):
                out[k] = " "
            i = end
            continue
        if c == "/" and _regex_allowed(src, i):
            end = _skip_regex(src, i)
            for k in range(i + 1, min(end, n)):
                out[k] = " "
            i = end
            continue
        i += 1
    return "".join(out)


# --------------------------------------------------------------------------
# function extraction
# --------------------------------------------------------------------------

@dataclass
class JsFunction:
    params: list = field(default_factory=list)
    body: str = ""
    text: str = ""
    start: int = -1
    end: int = -1
    kind: str = "unknown"  # function | arrow | reference


_IDENT = r"[A-Za-z_$][\w$]*"


def _params_from(argtext: str) -> list:
    argtext = argtext.strip()
    if argtext.startswith("(") and argtext.endswith(")"):
        argtext = argtext[1:-1]
    return [p.strip() for p in split_args(argtext) if p.strip()]


def extract_function(src: str, pos: int):
    """Parse the function expression starting at/after `pos`.

    Handles `function (e){}`, `function name(e){}`, `(e)=>{}`, `e=>expr`,
    async variants, and bare identifiers (handler passed by reference).
    """
    n = len(src)
    i = pos
    while i < n and src[i].isspace():
        i += 1
    if i >= n:
        return None

    m = re.compile(r"(?:async\s+)?function\s*(?:%s)?\s*\(" % _IDENT).match(src, i)
    if m:
        paren = src.index("(", m.end() - 1)
        pclose = find_matching(src, paren)
        if pclose < 0:
            return None
        b = src.find("{", pclose)
        if b < 0:
            return None
        bclose = find_matching(src, b)
        if bclose < 0:
            return None
        return JsFunction(
            params=_params_from(src[paren:pclose + 1]),
            body=src[b + 1:bclose],
            text=src[i:bclose + 1],
            start=i,
            end=bclose + 1,
            kind="function",
        )

    # arrow with parenthesised params:  (e) => ...   /  async (e) => ...
    if re.compile(r"(?:async\s*)?\(").match(src, i):
        paren = src.index("(", i)
        pclose = find_matching(src, paren)
        if pclose > 0:
            am = re.match(r"\s*=>\s*", src[pclose + 1:pclose + 12])
            if am:
                return _arrow_body(src, i, _params_from(src[paren:pclose + 1]),
                                   pclose + 1 + am.end())

    # arrow with a single bare param:  e => ...
    m = re.compile(r"(?:async\s+)?(%s)\s*=>\s*" % _IDENT).match(src, i)
    if m:
        return _arrow_body(src, i, [m.group(1)], m.end())

    # handler reference:  addEventListener("message", handleIt)
    m = re.compile(r"(%s(?:\.%s)*)\s*[,)]" % (_IDENT, _IDENT)).match(src, i)
    if m:
        return JsFunction(params=[], body="", text=m.group(1), start=i,
                          end=i + len(m.group(1)), kind="reference")
    return None


def _arrow_body(src: str, start: int, params: list, bstart: int):
    n = len(src)
    while bstart < n and src[bstart].isspace():
        bstart += 1
    if bstart >= n:
        return None
    if src[bstart] == "{":
        bclose = find_matching(src, bstart)
        if bclose < 0:
            return None
        return JsFunction(params=params, body=src[bstart + 1:bclose],
                          text=src[start:bclose + 1], start=start,
                          end=bclose + 1, kind="arrow")
    # concise body: read to the first top-level , ; or closing bracket
    depth, i = 0, bstart
    while i < n:
        j = _skip_token(src, i)
        if j != i:
            i = j + 1
            continue
        c = src[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c in ",;" and depth == 0:
            break
        i += 1
    return JsFunction(params=params, body=src[bstart:i], text=src[start:i],
                      start=start, end=i, kind="arrow")


def enclosing_blocks(src: str, pos: int, max_levels: int = 10,
                     stripped: str | None = None) -> list:
    """`{ ... }` blocks that lexically enclose `pos`, innermost first.

    Returned as (body_start, body_end) offsets into `src`. Used to resolve an
    identifier the way the engine does - nearest scope wins - instead of taking
    the first definition in the file, which in a minified bundle where `e` is
    declared hundreds of times is almost never the right one.
    """
    s = stripped if stripped is not None else strip_literals(src)
    out: list = []
    depth = 0
    i = min(pos, len(s)) - 1
    while i >= 0 and len(out) < max_levels:
        c = s[i]
        if c in ")]}":
            depth += 1
        elif c in "([":
            if depth:
                depth -= 1
        elif c == "{":
            if depth:
                depth -= 1
            else:
                end = find_matching(src, i)
                out.append((i + 1, end if end > 0 else len(src)))
        i -= 1
    return out


def _definition_candidates(src: str, base: str) -> list:
    """Every place `base` is bound to a function, as (offset, JsFunction)."""
    esc = re.escape(base)
    found: list = []

    def add(off, fn, want_body_kinds=None):
        if not fn or not fn.body.strip():
            return
        if want_body_kinds and fn.kind not in want_body_kinds:
            return
        found.append((off, fn))

    for m in re.finditer(r"(?:async\s+)?function\s+%s\s*\(" % esc, src):
        add(m.start(), extract_function(src, m.start()))
    for m in re.finditer(r"(?:var|let|const)\s+%s\s*=\s*" % esc, src):
        add(m.start(), extract_function(src, m.end()), ("function", "arrow"))
    for m in re.finditer(r"(?<![\w$.])%s\s*[:=]\s*"
                         r"(?=(?:async\s*)?(?:function|\(|[A-Za-z_$][\w$]*\s*=>))" % esc, src):
        add(m.start(), extract_function(src, m.end()), ("function", "arrow"))
    # object / class method shorthand:  handleIt(e) { ... }
    for m in re.finditer(r"(?:^|[{,;}\s])%s\s*\(\s*(%s)?\s*\)\s*\{" % (esc, _IDENT), src):
        b = src.index("{", m.end() - 1)
        bclose = find_matching(src, b)
        if bclose > 0 and src[b + 1:bclose].strip():
            found.append((m.start(), JsFunction(
                params=[m.group(1)] if m.group(1) else [],
                body=src[b + 1:bclose], text=src[m.start():bclose + 1],
                start=m.start(), end=bclose + 1, kind="function")))
    found.sort(key=lambda p: p[0])
    return found


# a one- or two-character name in a minified bundle is not a unique identifier:
# resolving it file-wide picks an unrelated function and reports its body as the
# handler. Such a name is only resolved inside a scope that encloses the use.
_AMBIGUOUS_NAME_LEN = 3


def resolve_reference(src: str, name: str, pos: int | None = None,
                      stripped: str | None = None):
    """Find the definition of a named handler that was passed by reference.

    `pos` is where the reference was used. Given it, the search walks the
    enclosing scopes from the inside out and prefers the nearest binding that
    precedes the use - the same order the JS engine resolves in. Without a
    scope hit, a short (minified) name is left unresolved rather than guessed.
    """
    base = name.split(".")[-1]
    if not re.match(r"^%s$" % _IDENT, base):
        return None
    cands = _definition_candidates(src, base)
    if not cands:
        return None
    if pos is None:
        return cands[0][1]

    scopes = enclosing_blocks(src, pos, stripped=stripped)
    if len(base) >= _AMBIGUOUS_NAME_LEN or len(cands) == 1:
        scopes.append((0, len(src)))          # file scope
    for lo, hi in scopes:
        inner = [c for c in cands if lo <= c[0] < hi]
        if not inner:
            continue
        before = [c for c in inner if c[0] < pos]
        return (before[-1] if before else inner[0])[1]
    return None


_LITERAL_KEY = re.compile(r"(?:(?:get|set|async|static)\s+)*(\*\s*)?(%s)\s*[:(]" % _IDENT)


def _literal_keys(obj_text: str, max_keys: int) -> list:
    """Own keys of one object literal, ignoring anything nested inside it.

    `obj_text` starts at the opening brace. A key is only read where one can
    appear - right after the brace or a comma at depth 1 - so a `method: function
    (a, b)` parameter or a nested object's keys are never mistaken for one.
    """
    keys: list = []
    depth = 0
    expect = False          # at a position where a key may start
    i, n = 0, len(obj_text)
    while i < n and len(keys) < max_keys:
        c = obj_text[i]
        if c in "{[(":
            depth += 1
            expect = depth == 1 and c == "{"
            i += 1
        elif c in "}])":
            depth -= 1
            expect = False
            i += 1
        elif c in _QUOTES:
            j = _skip_string(obj_text, i)
            if expect and depth == 1 and re.match(r"\s*:", obj_text[j:]):
                keys.append(obj_text[i + 1:j - 1])
            expect = False
            i = j
        elif c == "," and depth == 1:
            expect = True
            i += 1
        elif c.isspace():
            i += 1
        elif expect and depth == 1:
            m = _LITERAL_KEY.match(obj_text, i)
            if m and not m.group(1):
                keys.append(m.group(2))
                i = m.end() - 1                  # leave the ':' / '(' unconsumed
            else:
                i += 1
            expect = False
        else:
            expect = False
            i += 1
    return keys


def object_literal_keys(src: str, name: str, pos: int | None = None,
                        stripped: str | None = None, max_keys: int = 40):
    """The keys of the object literal `name` is bound to, resolved in scope.

    Returns None when the name is not bound to a literal object an enclosing
    scope can see - the caller must not then assume anything about what the
    object holds. Same scope walk as resolve_reference: nearest binding that
    precedes the use, and a short minified name is never matched file-wide.
    """
    base = name.split(".")[-1]
    if not re.match(r"^%s$" % _IDENT, base):
        return None
    cands = []
    for m in re.finditer(r"(?:(?:var|let|const)\s+)?(?<![\w$.])%s\s*=\s*(?=\{)"
                         % re.escape(base), src):
        brace = src.index("{", m.end() - 1)
        end = find_matching(src, brace)
        if end > brace:
            cands.append((m.start(), brace, end))
    if not cands:
        return None
    pick = None
    if pos is None:
        pick = cands[0]
    else:
        scopes = enclosing_blocks(src, pos, stripped=stripped)
        if len(base) >= _AMBIGUOUS_NAME_LEN or len(cands) == 1:
            scopes.append((0, len(src)))
        for lo, hi in scopes:
            inner = [c for c in cands if lo <= c[0] < hi]
            if not inner:
                continue
            before = [c for c in inner if c[0] < pos]
            pick = before[-1] if before else inner[0]
            break
    if pick is None:
        return None
    return _literal_keys(src[pick[1]:pick[2] + 1], max_keys)


# window/frame relationship tests: `top === window`, `window.parent !== self`, …
# The truthy branch of an equality test is the top-level case; of an inequality
# test, the framed case.
_FRAME_TEST = re.compile(
    r"(?:window\s*\.\s*)?\b(top|parent|self|window)\s*(===|==|!==|!=)\s*"
    r"(?:window\s*\.\s*)?\b(top|parent|self|window)\b")


def frame_gate(src: str, pos: int, stripped: str | None = None,
               back: int = 8000) -> str:
    """Whether the code at `pos` runs only when the page is framed, or only in top.

    Returns "framed", "top" or "" (no framing guard decides it). An embed SDK
    that does `if (top === window) return;` before registering its message
    listener has no listener at all in a top-level window - and if the page also
    refuses to be framed, nothing an attacker can open will ever reach it.
    """
    s = stripped if stripped is not None else strip_literals(src)
    lo = max(0, pos - back)
    # only a guard in a block that also encloses `pos` can gate it; one in a
    # sibling function that has already closed says nothing about this code
    spans = [(a, b) for a, b in enclosing_blocks(src, pos, stripped=s) if a >= lo]
    if not spans:
        return ""
    hits = list(_FRAME_TEST.finditer(s, min(a for a, _ in spans), pos))
    for m in reversed(hits):
        left, op, right = m.group(1), m.group(2), m.group(3)
        pair = {left, right}
        # a real framing test compares this window against its parent/top
        if not (pair & {"top", "parent"}) or not (pair & {"window", "self"}):
            continue
        if left == right:
            continue
        # the `if (` that owns the test
        head = s.rfind("if", max(lo, m.start() - 300), m.start())
        if head < 0:
            continue
        if not any(a <= head < pos < b for a, b in spans):
            continue                            # guard is not in a scope enclosing pos
        paren = s.find("(", head)
        if paren < 0 or paren > m.start():
            continue
        close = find_matching(src, paren)
        if close < m.end():
            continue
        branch = close + 1
        while branch < len(s) and s[branch].isspace():
            branch += 1
        if branch >= len(s):
            continue
        if s[branch] == "{":
            b_start, b_end = branch + 1, find_matching(src, branch)
        else:                                   # if (…) return;
            b_start, b_end = branch, s.find(";", branch)
            if b_end < 0:
                b_end = branch
        if b_end <= b_start:
            continue
        top_branch = op in ("===", "==")        # truthy means "we are the top window"
        if b_start <= pos < b_end:
            runs_when_framed = not top_branch    # code sits inside the branch
        elif re.search(r"(?<![\w$.])(?:return|throw)\b", s[b_start:b_end]):
            runs_when_framed = top_branch        # the branch exits, so we ran past it
        else:
            continue
        return "framed" if runs_when_framed else "top"
    return ""


# --------------------------------------------------------------------------
# call receivers
# --------------------------------------------------------------------------

# an object expression immediately left of a `.method(` call: identifiers,
# member access, and simple call/index steps (navigator.serviceWorker,
# new WebSocket(u), frames[0], this.ws, el.contentWindow).
_RECEIVER_CHAIN = re.compile(
    r"(?:new\s+)?(?:[A-Za-z_$][\w$]*|this)"
    r"(?:\s*\.\s*[A-Za-z_$][\w$]*|\s*\(\s*[^()]{0,120}?\s*\)|\s*\[[^\[\]]{0,60}\])*\s*$")


def receiver_expr(src: str, dot: int, window: int = 220,
                  stripped: str | None = None) -> str:
    """The object a `.method(...)` call is made on, given the offset of its dot.

    Returns "" for a bare call (`addEventListener(...)`), i.e. the global.
    """
    s = stripped if stripped is not None else strip_literals(src)
    prefix = s[max(0, dot - window):dot]
    m = _RECEIVER_CHAIN.search(prefix)
    if not m:
        return ""
    start = max(0, dot - window) + m.start()
    # normalise spacing but keep token boundaries (`new WebSocket(u)` must not
    # collapse into `newWebSocket(u)`)
    txt = re.sub(r"\s+", " ", src[start:dot]).strip()
    return re.sub(r"\s*\.\s*", ".", txt)
