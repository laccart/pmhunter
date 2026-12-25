# pmhunter

**postMessage vulnerability hunter** — discovery, analysis, weaponisation, and
**live confirmation** of `window.postMessage` bugs, built for bug bounty work
where a report has to arrive with proof, not with "could potentially".

```
discover → analyse → weaponise → confirm → report
```

* **discover** — every `message` listener reachable from a target: inline scripts,
  external bundles, sourcemapped originals, and (with `--dynamic`) handlers that
  only exist at runtime.
* **analyse** — origin/source validation and how it breaks, the message *shape*
  the handler demands, and which message property reaches which sink.
* **weaponise** — a standalone HTML PoC per finding, using the delivery technique
  the target actually requires (iframe, popup, null-origin sandbox, source
  nulling, pollution+trigger, frame-navigation leak, blocking race, relay).
* **confirm** — fires the payload matrix in real Chromium and records what
  executed: canary execution, sink arrival, dialogs, prototype pollution,
  network callbacks.
* **report** — `findings.json`, `report.md` with paste-ready submission drafts,
  CVSS 3.1 vectors, CWE mapping and the escalation paths that decide severity
  (OAuth code theft, partner-origin bridges, pollution-to-XSS gadgets, CSP
  bypass hunting).

---

## Install

```bash
pip install -r requirements.txt
python -m playwright install chromium     # only needed for --confirm / --dynamic
```

Python 3.9+. `requests` is the only hard dependency; `jsbeautifier` (much better
handler extraction from minified bundles) and `playwright` (live confirmation)
are optional but strongly recommended.

## Input modes

| You have | Command |
|---|---|
| a single page | `pmhunter.py -u https://target.com` |
| a single JS file | `pmhunter.py -u https://static.target.com/app.min.js --page https://app.target.com/` |
| a list of pages and/or JS URLs | `pmhunter.py -l urls.txt` |
| a pipeline | `cat js-urls.txt \| pmhunter.py --stdin` |
| local files (offline triage) | `pmhunter.py -f ./bundle.js` / `-f ./dist/` |

Each line of a list is auto-classified: a `.js/.mjs/.cjs/.jsx/.ts` URL is fetched
as a script, anything else is fetched as a page and mined for inline + external
JavaScript. When the input is a bare JS URL, `--page` says which page the PoCs
should attack (default: that host's root).

## Typical runs

```bash
# full pass on one target, with browser confirmation
python pmhunter.py -u https://target.com --confirm

# JS URL list from your recon pipeline, only MEDIUM+ reported
python pmhunter.py -l js-urls.txt --page https://app.target.com/ --min-severity MEDIUM

# wide sweep: crawl two levels deep, pull sourcemaps, confirm, watch it happen
python pmhunter.py -l targets.txt --crawl 2 --sourcemaps --confirm --headful

# authenticated target through Burp
python pmhunter.py -u https://app.target.com --proxy http://127.0.0.1:8080 \
                   -b "session=..." --storage-state auth.json --confirm

# keep the collector up so the PoCs and their callbacks work from a browser
python pmhunter.py -u https://target.com --serve 8899

# DevTools instrumentation only (manual hunting)
python pmhunter.py --tracker
```

## What it detects

Detection follows the published body of work on postMessage bugs — HackTricks'
*PostMessage Vulnerabilities* chapter and the writeups it references.

**Receiver — can a cross-origin page reach the handler at all?**

`message` is not a postMessage-only event name. It is also how a WebSocket
delivers a server frame, how a service worker talks to its clients, and how
Workers, `MessagePort`s and `BroadcastChannel`s deliver same-origin traffic. None
of those can be driven from another origin, so a missing `event.origin` check on
one of them is not a boundary — reporting it is an N/A. The receiver of every
registration is resolved (through a variable, if the listener is registered on
one) and classified before anything is graded:

| Receiver | Verdict |
|---|---|
| `window` / `self` / `top` / `parent` / `globalThis` / `frames[…]` / `…contentWindow` / bare `addEventListener` | reachable — graded normally |
| `navigator.serviceWorker`, `new WebSocket(…)`, `new Worker(…)`, `…port1`/`port2`, `new BroadcastChannel(…)`, `new EventSource(…)`, `chrome.runtime`, `process` | **not reachable** — forced to INFO, CVSS 0.0, no exploit path, no PoC, skipped by `--confirm`, and the report says why instead of printing repro steps |
| anything else (an element, an unresolvable object) | **unproven** — capped at LOW (MEDIUM with a tainted sink) with a note to verify in DevTools |

**Origin validation**

| Verdict | Meaning | Bypass the tool prints |
|---|---|---|
| `NONE` | no `event.origin` reference in the handler | post directly from an iframe or popup |
| `WEAK` | `indexOf` / `search` / `match` / `startsWith` / `endsWith` / `includes` / loose regex / `document.referrer` | substring, prefix, suffix and regex-wildcard domains (e.g. `https://app-sj17.ma…` for `https://app-sj17.marketo.com`) |
| `NULL-ORIGIN` | `event.origin` compared to `window.origin` | sandboxed `allow-scripts allow-popups` iframe → both sides are the string `"null"` |
| `STRICT` | exact comparison against an allowlist | not a boundary: XSS or a postMessage relay on a listed origin reaches the handler |

It also flags: origin checks that are read but never enforced, `event.source`
comparisons (nullable by removing the sending iframe; `==` additionally makes
`null == undefined` true), `event.isTrusted` used as authorisation (per MDN it
only means the browser dispatched the event), `event.origin` *reused as data* to
build script URLs or persisted config (the CAPIG pattern), handlers gated on
`window.opener`, and callback tokens minted with `Math.random()`.

**Sinks** — `js-exec` (eval, Function, string timers, importScripts, dynamic
import, script text/src), `html-injection` (innerHTML, outerHTML, srcdoc,
document.write, insertAdjacentHTML, jQuery html/append, DOMParser),
`proto-pollution` (`$.extend(true, …)`, lodash merge/set, hand-rolled deep
merges, computed writes), `dynamic-dispatch` (`obj[data.method](…)` — the
reveal.js CVE-2020-8127 shape), `navigation` (location, `javascript:`/`data:`
URIs, window.open), `storage`, `network`, and message `relay`.

**Sender side** — `postMessage(data, '*')`, ranked by whether the payload carries
token/session/OAuth-looking fields, with a PoC that frames the target, navigates
the nested receiver frame to your origin and captures the message. The page's
framing headers decide which variant it ships, and it states the precondition it
depends on rather than failing silently.

**Message shape** — this is what makes the payloads land. The analyser recovers
the constants the handler requires (`type === "render"`, `msg_type`, `switch`
cases, and negative guards like `if (d.type !== "render") return`), whether the
data is an object, a JSON string, or a delimited string (`e.data.split("|")`),
and which properties reach the sink. Payloads are then built to that shape
instead of sprayed blindly.

## Confirmation signals

`--confirm` opens the target from a real cross-origin attacker page and reports
per payload:

| Signal | Meaning |
|---|---|
| `exec` | the injected canary executed inside the target origin |
| `beacon` | the canary reached the collector over the network |
| `dialog` | `alert`/`confirm`/`prompt` fired |
| `sink` | the canary string reached a hooked sink (innerHTML, write, eval, srcdoc, …) |
| `pollution` | `Object.prototype` was polluted in the target document |
| `navigation` | the handler sent the victim off its own origin to a URL the message carried |

Verdicts:

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | script executed, a dialog fired, or the prototype was polluted |
| `CONFIRMED-INJECTION` | the injected markup loaded an attacker resource, but no script ran — the honest verdict under a nonce/hash CSP |
| `CONFIRMED-REDIRECT` | the victim was navigated off its origin to an attacker-supplied URL; execution is not claimed |
| `CONFIRMED-REQUEST` | the target origin requested a URL the message carried (`fetch(d.url)`, `window.open(d.url)`) — nothing was injected as markup and nothing ran |
| `REACHED-SINK` | the payload reached the sink; execution was not observed |
| `NOT-CONFIRMED` | nothing fired — always accompanied by the reason |

**Callbacks from an https target into the loopback collector.** A public https
victim beaconing to `http://127.0.0.1:8899` is a local-network request, which
Chrome is in the process of putting behind Local Network Access. Three things
keep it working rather than assuming it is lost:

* the confirmation browser launches with the LNA/PNA checks off, so the tool's
  own evidence does not depend on a Chromium version,
* the collector answers the private-network preflight on `/hit`, which is what a
  PoC page opened by hand in your own browser needs,
* the run reports what actually happened — callbacks the browser fired against
  hits the collector recorded — instead of warning up front on a guess. Nothing
  fired means nothing is claimed; fired and none landed is the only case worth a
  warning.

Measured on the Chromium Playwright ships (151.0.7922.34), an https victim framed
by the loopback harness beacons through and the hit lands in `hits.jsonl`,
headless and headful alike. If your own browser does block a hand-run PoC —
Chrome's newer permission-based LNA cannot be granted from the server side —
pass `--collector https://<your-host>` for callback evidence. The verdict never
depended on it: the beacon is recorded from the browser's own request event,
which fires whether or not the request is allowed out.

Findings are confirmed **one at a time**, and each one's browser window is torn
down before the next opens — `-v` prints `[3/12]` per finding, and a queue over
forty prints a progress line every twenty so a long run stays readable. Popup-delivery victims, the sandboxed opener behind the null-origin
path and any window a payload opens are closed with it, so a headful run never
stacks Chromium windows and a late signal from one finding cannot land in the
next one's report.

Recycling costs about 40 ms per finding — nothing next to the seconds each
payload matrix takes — so this is not a speed trade. What a fresh context does
lose is warm state: an empty HTTP cache (a heavy SPA re-downloads its bundle per
finding) and a session that only comes from `--storage-state`, re-read from the
file each time, so a login the target hands out mid-run does not carry over.
`--reuse-browser` keeps one window, one cache and that session for the whole run.

A payload that navigates the victim (`location.href = data.url`) takes the
handler under test off the page with it, so the confirmer **puts the victim
back** and carries on with the rest of the matrix — otherwise the first
navigating payload silently ends the test and the run says "no signal" for a
handler it never finished exercising. Where the navigation went decides what it
proves: off-origin to a URL the message carried is a redirect
(`CONFIRMED-REDIRECT`), while a payload that resolves to a path on the target's
own origin is recorded as a sink that was reached, not as a redirect and not as
execution.

**A dead browser costs one finding, never the run.** Over a few hundred findings
Chromium or the Playwright driver behind it goes away — it crashes, it runs out
of handles, an antivirus takes it — and every call after that fails with
`Connection closed while reading from the driver`. That used to unwind the whole
browser phase: a death at finding 150 threw away 149 answers already paid for and
printed `no confirmed findings`, which reads exactly like a clean target. The
browser is supervised instead:

* a transport death is told apart from what the page did, and costs a restart
  plus at most the one finding in flight, which is retried once on the new
  browser,
* the browser is retired and relaunched every 40 findings while it is still
  healthy (`--browser-restart-every`), because replacing it on a schedule is
  cheaper than recovering from its death,
* restarts are budgeted (`--browser-restarts`, default 5). When the budget is
  spent every remaining finding is recorded `NOT TESTED` **by name** — a browser
  that could not be revived never passes for a clean result,
* a long queue prints a heartbeat every twenty findings, so a run that does stop
  shows where it stopped.

The confirmation browser runs with the **same origin policy on**. Site isolation
is relaxed (the harness has to reach into the frame it opened) and the
local-network checks are off (see above), but web security itself is not
disabled: a cross-origin read the target forbids has to fail here exactly as it
would in the hunter's browser, or `CONFIRMED` stops meaning anything.

A `NOT-CONFIRMED` always carries its reason, because "no signal" without an
explanation is useless in triage: a weak-origin finding that cannot be satisfied
from `127.0.0.1`, a strict allowlist that needs a foothold on a partner origin,
or a shape the matrix did not match are each reported as exactly that.

### CSP awareness

The page's `script-src`/`default-src` is parsed before payloads are built. Under
a nonce or hash policy an injected `onerror` cannot run, so the tool:

* switches the matrix to markup-only payloads (`<img src=collector>`, dangling
  markup, form-action and `<base>` hijack) that prove injection over the network,
* re-titles the finding as *cross-origin HTML injection (CSP blocks inline
  execution)* and rewrites the impact section accordingly,
* lowers the score and recomputes CVSS (typically 9.3 → 6.1),
* still reports it — with the escalation paths (a JSONP/callback endpoint on an
  allow-listed host, or a script-src source you control) spelled out.

This is the difference between a report that gets triaged and one that gets
closed as informative.

`--dynamic` loads the target and records handlers as they register, with source
and stack. Those are fed back through the same static analyser, so SPA and
lazily-injected SDK handlers get graded like any other. A `--confirm` run does
this by itself for any target the static pass found no handler on: the browser is
open anyway, and a page whose handlers all come from a bundle would otherwise be
confirmed as clean without a single payload ever being sent. Inline
`<script type="module">` blocks are analysed like any other inline script — they
are JavaScript, and skipping them lost every handler a modern bundle registers
from inline module code.

### Message shape: where the payload goes

A handler rarely reads the message flat. `d.payload.html`, `d.data.body`,
`d.params.markup` and `detail.text` are the ordinary shapes, and a payload placed
on the *container* (`{payload: "<img …>"}`) leaves the leaf the handler renders
`undefined` — the message is delivered, nothing happens, and the run reports "no
payload matched the handler's expected message shape" for a live bug.

So the analyser recovers the **dotted path** from the sink expression itself and
the matrix builds the nested object:

```
.innerHTML = d.payload.html   ->  {"type":"widget","payload":{"html":"<img src=x onerror=…>"}}
```

The path survives an alias (`var p = d.payload`), a destructured message
(`const { type, detail } = e.data`) and a JSON-string protocol, and a guard
written on an unpacked name (`if (type !== "notify") return`) is read as the
constant it is, so the payload carries it. `sink_paths` is in `findings.json`
next to `properties_reaching_sink`. Where no path can be proven — a sink behind a
helper function — one **nested sweep** message fills the common containers
(`payload`, `data`, `detail`, `params`, `options`, `message`, …) with the common
leaf names in a single send.

Measured on the handler-shape corpus in `tests/test_shapes.py`: 1 of 8 shapes
confirmed before, 8 of 8 after.

### Payload notes

The matrix carries an **unquoted-attribute** variant (`<img src=x onerror=…>`)
alongside the quoted ones, and the canary itself contains no double quotes and no
whitespace. That combination survives handlers that run the message through
`JSON.stringify()` before writing it into HTML — a case where every quoted
payload lands in the DOM but never executes, and a scanner without it reports
"reached sink" instead of a confirmed bug.

Payloads are handed to the page as JSON text and parsed there, never pasted in as
an object literal. In a literal a `"__proto__"` key sets the prototype instead of
becoming an own property, and `postMessage`'s structured clone then drops it — so
the whole prototype-pollution family arrived at the handler as `{}`. The same
rule keeps a payload containing `</script>` from closing the script block that
carries it. Reproduction snippets in `report.md` are built the same way and are
pasteable as-is.

## Continuous monitoring

```bash
python pmhunter.py -l targets.txt -o day1
python pmhunter.py -l targets.txt -o day2 --baseline day1/findings.json --only-new
```

Findings are diffed on a **handler key** — a whitespace-normalised hash of the
handler body — so it survives rebuilds that change bundle hashes, line numbers
and minified variable names. New handlers are tagged `NEW since the baseline
scan`; `--only-new` reports nothing at all when a deploy introduced no new
message handlers, which makes it usable from cron.

## Generated PoCs

One self-contained HTML file per finding and delivery technique, in `poc/`:

| File suffix | When it is generated | Technique |
|---|---|---|
| `_iframe` | target is framable | frame + post the matrix |
| `_popup` | `X-Frame-Options`/`frame-ancestors` blocks framing, or the handler needs `window.opener` | `window.open()` + post |
| `_null-origin` | handler compares `event.origin` to `window.origin` | sandboxed iframe opens the target; both origins are `"null"` |
| `_source-null` | handler checks `event.source` | post from a helper iframe removed in the same tick |
| `_proto-pollution` | pollution sink | pollution message + trigger message, with in-page verification instructions |
| `_wildcard-leak` | sender uses `'*'` | frame the target → navigate its nested receiver frame to your origin → capture the message. When framing is blocked the page says so and falls back to watching for messages the target posts to its opener (a browser only lets you navigate a window you are an ancestor of, the opener of, or same-origin with) |
| `_blocking-race` | sender uses `'*'` towards a frame the page itself creates, carrying something sensitive | open the target, stall its event loop inside a synchronous gadget, and navigate the child frame to your origin before the secret is posted into it — the popup counterpart of the wildcard leak, for targets that refuse framing |
| `_relay` | strict origin allowlist | prints the relay gadget to plant on the trusted origin |
| `_random-token` | `Math.random()` tokens | leak PRNG outputs through frame names, then forge the callback |

Every PoC states the finding, the evidence, the delivery reasoning, fires
automatically, and shows a live log plus a `PROOF:` banner. Serve them through
`--serve` (a real HTTP origin) so the receiver page and canary callbacks work.

## Output

**A run outputs confirmed findings and nothing else.** Only findings the browser
proved (`CONFIRMED`, `INJECTION CONFIRMED`) reach `report.md`, `findings.json`,
`index.html`, the PoC pages and the console. Unproven candidates are discarded,
not hidden: they are not written anywhere, and neither is per-finding progress
or a `no signal` line. When nothing is confirmed, no report, JSON or PoC is
written at all — the run says `no confirmed findings` and stops. Sender issues
(wildcard `targetOrigin`) are never browser-confirmed, so they too need
`--show-all`.

Two things are never suppressed: `NOT TESTED` (the confirmation harness failed,
so the run proves nothing either way — a silent finish there would read as a
clean target) and scan errors.

```bash
python pmhunter.py -u https://target.com --confirm      # confirmed findings only
python pmhunter.py -u https://target.com --show-all     # every candidate, full output
python pmhunter.py -u https://target.com --confirm -v   # add the progress stream back
```

`--baseline` monitoring diffs every handler, so pair it with `--show-all`; a
confirmed-only baseline records only what was proven that day.

```
out/
  index.html          dashboard across all targets, links to every PoC
  report.md           analyst report + paste-ready submission draft per finding
  findings.json       full machine-readable results
  poc/                the PoC pages + receiver.html
  pm-tracker.js       DevTools instrumentation snippet
  hits.jsonl          canary callbacks received by the collector
  _harness.html       attacker-origin harness used by --confirm
```

## Manual hunting: pm-tracker.js

`python pmhunter.py --tracker` writes `pm-tracker.js` and a bookmarklet. Paste it
into the target's DevTools console (before the app boots is best) and you get:

```js
__pm.listeners()     // every message listener with source and registration stack
__pm.hints(0)        // quick triage of listener 0 (missing checks, sinks)
__pm.received()      // messages received, with origin / source identity / isTrusted
__pm.sent()          // messages sent, wildcard targetOrigin highlighted
__pm.send(data[, frameIndex])
__pm.fuzz([payload][, frameIndex])   // spray common message shapes
__pm.pollute([frameIndex])           // prototype pollution probe + check
```

`__pm` is per frame. A call such as `frames[0].postMessage(...)` executes in the
child frame's realm, so its record shows up in that frame's `__pm.sent()` - switch
frames in the console (or read the tool's `--dynamic` output) when a send seems
to be missing.

## Options worth knowing

```
--crawl N --max-pages N       widen script discovery on page targets
--sourcemaps                  analyse original sources behind sourceMappingURL
--no-third-party              only scripts on the target's registrable domain
--max-messages N              payload matrix size per finding (default 40)
--confirm-severity LEVEL      only confirm findings at/above this severity
--settle MS                   wait after each message (raise on slow targets)
--reuse-browser               keep one browser window, cache and session for the whole
                              run (default: one window at a time, closed between findings)
--browser-restart-every N     retire and relaunch Chromium every N findings (default 40,
                              0 to never; ignored with --reuse-browser)
--browser-restarts N          how many times a dead browser may be relaunched (default 5)
--min-severity LEVEL          reporting floor (default LOW)
--show-all                    output every candidate (default: confirmed findings only)
--all-senders                 report every wildcard postMessage, not just sensitive ones
--baseline FILE --only-new    diff against a previous findings.json
--fail-on LEVEL               exit code 2 for CI gating
--allow-private               permit private / link-local addresses and internal names
--proxy / -H / -b / --storage-state    Burp, auth headers, cookies, logged-in state
```

## Testing the tool itself

```bash
python tests/selftest.py                       # analyser regression over a fixture corpus
python tests/test_shapes.py                    # message-shape recovery: the payload has to
                                               # land on the path the handler actually reads
python tests/test_hardening.py                 # the safety rails below, end to end
                                               # (the payload-delivery and tracker checks
                                               #  drive a real Chromium when it is installed)
python tests/lab/serve.py 8123                 # intentionally vulnerable lab
python tests/lab/serve.py 8124 --deny          # same lab, framing blocked (popup path)
python tests/lab/serve.py 8125 --csp           # same bug behind a nonce CSP
python pmhunter.py -u http://127.0.0.1:8123/index.html -o lab-out --confirm --dynamic
python tests/test_poc_pages.py lab-out         # asserts the generated PoCs actually fire
python tests/vulnlab/verify.py                 # end-to-end: does it find AND prove them?
```

`tests/vulnlab/` is the acceptance test for the whole pipeline. It serves
thirteen handlers that are bugs and five that are not, runs real `--confirm` scans, and
holds each result against a table written before the scan — each row carrying
both the verdicts it must produce and the verdicts it must **never** produce.

It runs twice, because a verdict is only correct relative to what the page
allows. Without a CSP an HTML-injection handler has to come back `CONFIRMED`
(script execution proven); under a nonce `script-src` the same markup is still
parsed but the injected `onerror=` never runs, so the same handler has to come
back `CONFIRMED-INJECTION` and not a step higher. Running both is what pins
`CONFIRMED-INJECTION` down from both sides — required where it is the honest
answer, forbidden where it is not:

```
                 plain pass            csp pass
handler          expected   forbidden  expected             forbidden
v01-direct       CONFIRMED  -          CONFIRMED-INJECTION  CONFIRMED
v02-helper       CONFIRMED  -          CONFIRMED-INJECTION  CONFIRMED
v03-nested       CONFIRMED  -          CONFIRMED-INJECTION  CONFIRMED
v04-unpacked     CONFIRMED  -          CONFIRMED-INJECTION  CONFIRMED
v05-json         CONFIRMED  -          CONFIRMED-INJECTION  CONFIRMED
v06-eval         CONFIRMED  -          not proven (CSP blocks eval)
v07-merge        CONFIRMED  -          CONFIRMED (a policy governs script,
                                                  not Object.prototype)
v08-goto         CONFIRMED/CONFIRMED-REDIRECT      never CONFIRMED-INJECTION
v10-toponly      CONFIRMED  -          CONFIRMED-INJECTION  CONFIRMED
v11-fetch        CONFIRMED-REQUEST     CONFIRMED-REQUEST
                 never CONFIRMED-INJECTION, never CONFIRMED (nothing is injected
                 and nothing runs - a URL is requested)
v12-open         CONFIRMED  -          CONFIRMED-REQUEST    CONFIRMED
                 never CONFIRMED-INJECTION (window.open is not markup injection,
                 and the window it opens is not the victim)
v13-popnav       CONFIRMED/CONFIRMED-REDIRECT      CONFIRMED-REDIRECT
                 the same sink as v08 over a popup: the proving payload has to
                 reach a live handler, after the ones that missed the key
                 navigated the victim away
s01…s05          never proven in either pass
eval(d.command)  never reported at all (INFO: no cross-origin sender)
v09-source       explained, not proven (see the nulled-source rule below)

plain  true positives: 12/12 proven   false positives: 0/4
csp    true positives: 11/11 proven   false positives: 0/5
```

A confirmed finding on `s01`–`s05` fails the run, an unproven one on `v01`–`v13`
fails it, and so does a forbidden verdict — reported as `FORBIDDEN VERDICT`
rather than a generic miss, because grading a redirect as markup injection is a
different kind of wrong from missing it. `v09` is a real bug this Chromium cannot
reproduce (again, see below), so it is checked for the two things that must hold
anyway: the source check is recognised, and the run explains the delivery instead
of blaming the message shape.

## Scope and safety

The payloads are DOM-side proofs of execution (`alert(document.domain)` plus a
callback to your own collector). Nothing is written to the target's data and no
third party is contacted — the collector is your own host.

Run this only against assets you own or that are in scope of a bug bounty
programme or a written engagement. Third-party scripts found on a target are
flagged as such: check the programme's scope before reporting them.

These rails are enforced in code and covered by `tests/test_hardening.py`:

**Your session stays on the target's domain.** `-b/--cookie` and any
credential-shaped `-H` header (`Cookie`, `Authorization`, anything containing
`auth`/`token`/`session`/`api-key`) are attached per request and only to the
target's registrable domain. The redirect chain is walked one hop at a time and
each hop is judged on its own, so a target that redirects to a CDN — or to an
attacker-chosen host — never receives your session. Non-credential custom headers
(a programme's required identification header) still go everywhere.

The same fence applies inside Chromium. A browser context applies its extra
headers to *every* request it makes, and a victim page pulls in analytics, fonts,
CDNs and ad frames — so handing `-H` straight to the context sent your
`Authorization` to all of them. During `--confirm`/`--dynamic` the credential
headers are attached per request instead, by the same registrable-domain test,
and a run that cannot name a target domain sends none of them at all. `-b/--cookie`
stays on the HTTP layer: Chromium serves `Cookie` from its own jar and ignores one
set on an intercepted request, so carrying it that way would look like an
authenticated confirmation without being one — use `--storage-state` for that.

**A scan stays on the public internet.** Requests to RFC1918/CGNAT/unique-local
addresses, link-local (`169.254.169.254`, the cloud metadata service) and
internal-only names are refused, on the typed URL and on every redirect hop.
Loopback stays allowed — the PoC harness and the test lab live there. Pass
`--allow-private` for an internal engagement.

**The collector proves it owns its port.** `SO_REUSEADDR` on Windows lets a
process bind a port another process already holds; the bind succeeds and the
requests go elsewhere. The collector asks each candidate port for a token only it
knows, and moves on until it gets its own answer back. Before a confirmation run
starts, the browser is asked whether the harness actually loaded — if it did not,
the finding is reported `NOT TESTED`, never as a silent "no signal" on a target
that was in fact exploitable.

**The loopback origin is not a public web server.** It holds the PoC pages and
`hits.jsonl`. Requests whose `Host` is not loopback are rejected (DNS rebinding),
directory listing is off, `Access-Control-Allow-Origin` is sent only on the
`/hit` beacon and never on the hit log, and POST bodies and captured fields are
capped.

**Target text never becomes PoC code.** Every string a PoC page embeds — the
target URL, a handler label, an allow-listed origin, the payload itself — is
copied out of the target's own markup or built from a payload, and is serialised
with `utils.js_str`, which escapes `<`, `>`, `&` and U+2028/U+2029 so a
`</script>` in a target URL — or in the `data:text/html,<script>` payload the
matrix carries — cannot close the block it lives in.

**The payload the handler receives is the payload that was built.** A
`__proto__` key written as a JavaScript object literal sets the object's
prototype instead of creating an own property, and `postMessage` serialises with
the structured clone algorithm, which copies own properties only. Every
prototype-pollution payload therefore used to arrive as `{}` — in the generated
PoC pages *and* over `page.evaluate` during `--confirm`, which rebuilds its
argument by assignment in the page and loses the key the same way. Payloads now
travel as JSON text and are parsed inside the page, so the pollution probe lands
and a target that was polluting fine no longer reports "no signal". That includes
the last hop: the null-origin PoC re-serialised the matrix into an object literal
on its way into the sandboxed frame, which threw the key away again, so the one
page a `NULL-ORIGIN` + pollution finding ships delivered `{}`. It parses JSON text
there too, as does the relay gadget it prints.

**An origin check written on a name is still an origin check.** A handler that
does `var h = e.origin; if (!h.startsWith(TRUSTED)) return;` — or
`new URL(e.origin).hostname.endsWith(...)` — matched no check pattern, so the
verdict came back `NONE`, "the handler accepts messages from any origin", and
scored the full 45 points for it: a CRITICAL on a handler that does validate. The
origin is now followed through the names it is bound to. The same pass closed the
other direction, which is rule 19's defect one pattern over: an unrelated
`location.hostname.includes("staging")` or a logged `document.referrer` next to a
strict `===` used to drag the verdict down to WEAK. Both now have to be tested
*against the sender's origin* to count.

**Every CSP on the page is enforced, not the first one.** A page may carry a
header policy and a `<meta>` policy, or two policies in one comma-separated
header, and the browser enforces all of them — the strictest wins. Reading the
first and stopping called a page with `'unsafe-inline'` in the header and a nonce
in the `<meta>` wide open, and the report then claimed DOM XSS where the injected
handler never runs. Conversely `frame-ancestors` is a header-only directive: no
browser enforces it from a `<meta>` tag, and honouring a meta copy marked a
framable page "not framable" — which drops the iframe delivery and buries a
frame-gated handler as INFO with no PoC. It is reported now, never enforced.

**`frame-ancestors https://*.partner.com` does not mean "anyone".** Only a bare
`*` or a scheme source (`https:`) lets an arbitrary attacker page frame the
target; a host wildcard would need you to own a subdomain of that host. Reading
the `*` as "anyone" picked the iframe delivery for a page that refuses the frame,
and an exploitable handler came back as a silent no-signal. The popup delivery is
chosen instead.

**A run that proves nothing leaves nothing behind.** With the confirmed-only
default, no `report.md`, `findings.json`, `index.html` or PoC page is written
when nothing was demonstrated — and a copy from an *earlier* run in the same
output directory is removed, because it would be read as this run's result. Only
files whose content identifies them as pmhunter output are touched. If the
browser phase itself failed, or Playwright is missing, the run says so instead of
printing a clean-looking "no confirmed findings".

**The evidence names the payload that actually produced it.** A sink that
re-renders (`innerHTML +=` rebuilds every earlier payload) and a beacon that takes
a moment on the wire both deliver signals after the next payload has been sent.
Crediting them to whatever was in flight put the wrong payload in the report's
reproduction step — and a beacon from a markup-only payload credited to an
`onerror` payload turns proven markup injection into a claim of script execution.
Every canary carries its own label, so each signal is filed against its own
payload, and the matrix ends with a grace drain so the last payload's beacon is
not thrown away. That only works while every producer of a label spells it the
same way: `confirm` deleted the unsafe characters, the PoC builders replaced them,
and the navigation canary carried the label raw — which is both a malformed URL
(a `switch` constant may contain a space or an `&`) and a label the lookup cannot
find, so a navigation that named its own payload was filed against whichever one
was in flight. One transform, `utils.safe_label`, is now used on every side.

**A no-signal has to say something true.** The explanation for a cross-site
delivery that loaded logged out — the page sets `SameSite` cookies a browser does
not send to a third-party frame, so a handler a signed-in bundle registers was
never there — was comparing against strings the page context has never produced,
so it could not fire on any target. It fires now, including for an unset
`SameSite` (the browser default is Lax), and points at `--storage-state`.

**A modern handler destructures its event.** `({data}) => …`, `({data: payload,
origin}) => …` and `({data: {html}}) => …` bind the message to bare names; those
names are tracked as message data, so the sink they reach is tainted and the
finding is graded on it. (The parameter is read from the beautified source, where
a destructured one spans several lines — the event identifier survives that now.)

**Every PoC page it can generate is loaded in a browser by the test suite.** The
`_random-token` page asked for a victim frame the document never rendered, so it
threw on load and proved nothing — and the page test skipped it, which is why
nobody noticed. Nothing is skipped any more: a page that throws is reported as
BROKEN rather than as a silent no-signal.

**One malformed line does not end the scan.** `http://[not a url` in a
`-l targets.txt` used to raise out of `urlparse` and abort the whole run; it is
now skipped with a warning like any other unparseable target.

**A loud sink category has to be earned.** `.src =` is one pattern but several
different bugs: the element the assignment is made on decides the grading, so
`img.src = e.data.pixel` is a network sink rather than a CRITICAL script load,
and a `.src` whose element nothing identifies falls back to navigation instead of
being guessed. `setAttribute()` only counts as script execution for attributes
that load or run something, a bare `open(` is not matched inside `xhr.open(`, and
an unrelated `new RegExp` in a handler body no longer downgrades a strict
`event.origin === "…"` check to WEAK.

**A handler nobody can post to is never dressed as a bug.** Listeners on a
service worker, socket, worker, port or channel are held at INFO with CVSS 0.0,
get no exploit path and no PoC page, and are skipped by `--confirm`. Their
report section replaces the reproduction steps with the reason no cross-origin
sender exists. Findings that reach no sink at all are capped at LOW for the same
reason: reachability on its own is not a submission.

**No sink, no PoC.** A handler that is reachable but whose data lands nowhere —
no HTML/JS sink, no navigation, no storage write, no request, no reuse of
`event.origin` — gets no PoC page at all. A PoC that delivers a payload and then
has nothing to report reads like an exploit while proving nothing, which is how a
LOW turns into an N/A. Its report section says what is missing and how to look
for the gadget instead, and keeps the accepted message shape as the starting
point. If `--confirm` then proves a sink the static pass never saw, the PoC is
generated after all.

**A handler that only exists in a frame is not a finding on a page that refuses
framing.** Embed SDKs register their `message` listener behind a
`if (top === window) return;` guard, so in a top-level window — a popup
included — the listener is never attached. When the scanned page also sends
`X-Frame-Options`/`frame-ancestors`, no delivery an attacker controls can reach
it: the finding drops to INFO with CVSS 0.0, no exploit path and no PoC, and the
report says to re-test on a path of the host that does allow framing. The mirror
case (`if (top !== window) return;`) is handled too: iframe delivery is dropped
and only the popup path is offered.

**`obj[data.method]()` is only "arbitrary invocation" until the object is
known.** When the bundle defines the dispatch target as an object literal, its
keys are resolved in scope and reported as the exact call surface. A fixed map
whose method names contain nothing dangerous is capped at MEDIUM with a
scope-unchanged CVSS vector, and the report lists the methods and says to read
them rather than claiming arbitrary internal method invocation. A map that does
expose something sink-shaped (`renderHtml`, `navigate`, `eval*`, …) keeps its
severity.

**A handler passed by reference is resolved in scope, or not at all.**
`addEventListener("message", e)` in a minified bundle is resolved by walking the
enclosing scopes outward and taking the nearest binding that precedes the use —
the order the engine resolves in. A one- or two-character name with no binding in
an enclosing scope is left unresolved and reported as such, instead of being
matched to the first same-named function in the file and reported with a body
that belongs to unrelated code. When a resolved body never reads
`.data`/`.origin`/`.source`, the finding is capped and flagged as possibly
mis-resolved.

**The browser confirms a handler in the window that handler registers in.** The
framing guard has decided the PoC's delivery since the rule above was written,
but the confirmation phase picked its own from the framing *headers* alone
(`popup if not framable or opener_gated else iframe`). A handler behind
`if (window !== top) return;` was therefore tested inside an iframe, where the
registration never runs: the whole matrix was posted at a document with no
listener and the run reported "no signal" on a live bug. One function,
`analyzer.delivery_for`, now answers that question for both, so the PoC page and
the confirmation cannot disagree about which window the handler lives in.

**Every `frame-ancestors` on the page is enforced too.** The rule above made
`script-src` read all the policies; `frame-ancestors` was left stopping at the
first one it found. A page carrying `frame-ancestors *` from an edge policy and
`frame-ancestors 'none'` from the application came back framable, so the iframe
delivery was picked for a frame the browser refuses — the same silent no-signal
the host-wildcard rule exists to prevent. The first policy that does *not* let an
arbitrary page frame the target is the one that decides.

**`'unsafe-inline'` is not `'unsafe-eval'`.** A policy of
`script-src 'unsafe-inline'` runs an injected `onerror=` and still blocks
`eval()`. The CSP pass returned early whenever inline script was permitted, so
that page's `eval()` sink was never measured against the policy and the report
claimed code execution the policy stops. The two permissions are read
independently now; the eval finding is downgraded and re-titled on its own.

**A redirect is not markup injection.** The `external-redirect` payload puts the
collector URL straight into a navigation sink, and the browser records two things
for that one event — a request and a frame navigation. The request was read
first, and because that payload's label is markup-only the verdict came out
`CONFIRMED-INJECTION`, so the submission draft told the programme "markup
injection is proven" about a payload that injected no markup at all. A navigation
now outranks a markup-only beacon: the verdict is `CONFIRMED-REDIRECT`. A beacon
from a payload that executes is still execution, and a genuine markup-only beacon
is still an injection.

**A source check written on a name is still a source check.** The origin analysis
follows a guard through the names it is bound to; the source analysis matched the
literal `e.source` only. `const { source } = e; if (source !== frame.contentWindow)
return;` recorded no check at all, so the `source-null` delivery was never offered
and `--confirm` used the ordinary sender — which that handler rejects. Both
properties share one resolver now, and the comparison is matched written either
way round. A bare `source` the handler never bound to the event stays an ordinary
variable.

**A severity floor must not skip the findings confirmation exists to settle.**
This is the one that made real targets come back empty. Almost every real bundle
unpacks the message and hands it to a helper — the handler body itself contains
no sink, so `_score` caps it at LOW by the no-sink ceiling, and
`--confirm-severity` (MEDIUM by default) then skipped it. The browser was never
pointed at the single shape only the browser can resolve, and the run printed
"no finding qualified for confirmation" followed by "no confirmed findings". The
recorded `15.acronis.com` scan is exactly this: eight reachable handlers, every
one `sinks=0`, not one ever confirmed. A reachable handler the static pass could
not grade is now confirmed regardless of the floor — its severity is not a
measurement, it is an admission of ignorance. `--no-blind-confirm` restores the
old behaviour for a wide sweep where browser time matters more.

**A bug the browser proved is graded on what the browser saw.** The other half of
the same defect: once confirmation *did* run, the finding kept the static pass's
verdict. A DOM XSS whose canary had just executed in the target origin was
written up as **LOW, CVSS 3.1 `AC:H/C:L/I:N`, CWE-346 "accepts cross-origin
messages"** — an informational, for proven script execution. Runtime evidence
outranks a static guess: the observed signal sets the category, the CWE, the CVSS
vector and the severity, and the proof itself is recorded as the sink. It only
ever raises, and only to what was actually observed — execution is CRITICAL,
pollution HIGH, a markup-only beacon MEDIUM injection, a navigation MEDIUM
redirect. A finding the static pass already graded higher is left alone.

**A prototype-pollution payload has to land where the merge reads.** The nested
path rule above never reached the pollution branch, which returns its three
variants early and always put `__proto__` at the message root. A handler written
`merge(CONFIG, d.options)` therefore got `d.options === undefined`, merged
nothing, and the run reported no signal on a page that pollutes perfectly well.
The container is recovered the same way every other sink path is, and a short
list of the usual names (`options`, `config`, `settings`, …) covers the handlers
whose path could not be proven.

**The nulled-source sender must not replace the ordinary one — and it no longer
nulls anything.** One `event.source` comparison anywhere in a handler switched
the *whole* matrix onto `pmhSendNulledSource`, so the delivery that works was
never tried. Worse, measured in this Chromium, detaching the sending frame
delivers a **detached window** (`event.source.closed === true`), never
`event.source === null` — the technique the page is named for does not produce a
null source any more. The ordinary delivery is now always primary and the nulled
variant is an extra attempt on top, and when a source-checking handler comes back
quiet the run says *that*, instead of blaming the message shape the way it used
to.

**The grade a confirmation supports and the payloads that reproduce it are two
different questions.** An `img-onerror` payload that ends in `exec` proves script
execution — CRITICAL — but it is HTML injection that carries it. Writing the
signal's category straight onto the recorded sink made the PoC builder pick the
raw-JavaScript payloads, and raw JavaScript pasted into `innerHTML` runs nothing:
the page shipped payloads that cannot work, for a bug the tool had just proven.
The severity comes from the signal, the sink category comes from the payload that
won.

**A PoC for a navigation sink has to put the victim back.** The confirmer re-arms
a victim a payload navigated away (see the rule above); the generated PoC pages
did not. One payload setting `location.href` to an undefined value is enough to
take the frame off the target, and every later payload then lands on a document
that never had the handler — so a navigation finding shipped a page that proved
nothing. The iframe PoC now watches for the unexpected load and re-points itself,
capped the same way.

**A page's CSP is a fact about the page, not about one finding's sink.** The CSP
pass returned before recording anything when the static analysis had found no
sink — so the helper-function shape never learned that the page blocks inline
script, the payload matrix never included the markup-only payloads, and the only
payloads sent were `onerror=` handlers the policy refuses to run. The canary
still reached `innerHTML`, so the run came back `REACHED-SINK`: real markup
injection into another origin, provable with one `<img src=collector>`, reported
as unproven.

**`data:` is a navigation.** The re-arm above only watched http(s) URLs, on the
grounds that `about:blank` and `about:srcdoc` are harness plumbing — but
`location.href = "data:text/html,…"` really does move the victim (measured in
Chromium), and the early return fired *before* the lost-victim bookkeeping. The
victim was never put back, so every payload after that one was posted at a
`data:` document with no handler. On the CSP lab that cost a navigation finding
its entire matrix: 19 messages, zero signals, on a handler the plain run
confirms. Only `about:` is plumbing now; a `data:`/`blob:` URL the payload
steered is recorded as the navigation it is, and the victim is re-armed.

**Taint does not cross a member access.** `is_tainted` matched the event name with
`\b`, which does not exclude a preceding dot, so an unrelated object with an `e`
property (`widget.e.data`) marked a sink tainted — and a tainted sink is worth its
full weight in the score. It uses the same member-access boundary as every other
alias test in the analyser.

**A callback only proves execution when the payload that fired it can execute.**
Two components answered "which payload is this?" differently: `payload_family`
in the analyser has always read every segment of a nested label, while the
verdict read `label.split(":")[0]`. So a markup-only payload delivered over a
string or delimited protocol arrived as `string:img-load`, matched nothing in
the markup set, and its network callback — markup that was merely *parsed* — was
graded `CONFIRMED`, i.e. script execution proven, on a payload that contains no
script. Both sides read the whole label now.

**A request is not markup injection.** The payloads carrying a bare URL
(`external-redirect`, `marker`) were kept out of `CONFIRMED` only by sitting in
the markup-only set, which filed them under `CONFIRMED-INJECTION` instead — so a
handler that does nothing but `fetch(d.url)` was written up as markup injection
whose "script execution is blocked by the page CSP", on a page that sends no CSP
at all. Two false claims in one sentence of a paste-ready report. Those payloads
have their own verdict, `CONFIRMED-REQUEST`: the target origin requested a URL
the message chose, and nothing else is claimed.

**A window a payload opened is not the victim.** The document under test used to
be "any top-level frame that is not the harness", so `window.open(d.url)` — and
the null-origin sender's own sandboxed popup, and a subframe of the victim that
loaded an attacker URL — were read as the target navigating off its own origin:
a redirect claim the browser never saw, plus a wasted re-arm reloading a victim
that had not moved. The popup this run opened is remembered, so only its
navigation counts; everything else is recorded as the sink reach it is.

**A report may not claim more than the browser saw.** `apply_confirmation` only
ever raises a grade, and the wording surfaces read the *sink category* rather
than the verdict — so a finding graded `CONFIRMED-INJECTION` (markup parsed,
script did not run) was still titled "DOM XSS", its impact section promised
"can execute JavaScript in the target's origin", its escalation section walked
through OAuth account takeover, and step 2 of the reproduction said the payload
executes. The confirmation paragraph directly above said the opposite. The
observed verdict is kept on the finding and every one of those surfaces obeys it.

**A severity floor must not delete what the browser settles — including this
one.** `--confirm-severity` learned that a reachable handler whose sink lives in
a helper is *ungraded* rather than low-value, and is confirmed whatever its
score. `--min-severity` runs one step earlier and had not: `--min-severity
MEDIUM --confirm` threw those handlers away before the browser ever saw them,
which is exactly the shape that comes back CRITICAL once it has. They are held
back through the browser phase now, and the floor is applied again afterwards,
against the grade the confirmation produced.

**Ctrl-C stops the queue; it does not retract what was proved.** The
confirmation queue is the long part of a run and every output step came after
it, so a run that printed `CONFIRMED` for three findings and was then
interrupted wrote no report, no `findings.json` and no PoC page — the evidence
existed only in terminal scrollback. An interrupt now ends the queue and falls
through to the ordinary output, says out loud that the findings it never reached
are untested rather than clean, and exits 130 so a script around it still knows
the run was cut short.

**The popup PoC re-arms too.** The re-arm above was added to the iframe page
only, and the popup page is what a `top`-gated or unframable target gets — not a
rare case. An opener cannot see where a cross-origin popup went, but it does
know which payloads aim at a navigation sink, so those re-point the window (and
reopen one a payload closed), capped like the confirmer's.

**The payload that proves a bug has to be sent while a handler still exists.**
A navigation sink fires on a payload that landed on the *wrong* key too:
`location.href = d.url` with `d.url` undefined sends the victim to `/undefined`,
and the handler is gone until the victim is re-armed. The matrix spread each
payload family across every candidate key before giving any key a second
payload, so six wrong keys burnt the fixed six re-arms and the payload that
proves the bug — `external-redirect` on the key the analyser had ranked first —
was still fifteen messages away, landing on a dead document. Measured on a
popup-delivered `location.href = d.url` under a nonce CSP: no signal before,
`CONFIRMED-REDIRECT` after. The ranked key now gets every payload family before
a lower-ranked key gets its first, and the re-arm budget is one per payload (the
matrix is finite, so that is the real bound) rather than a fixed six.

## References

- HackTricks — *PostMessage Vulnerabilities* (and its sub-pages on blocking the
  main page, SOP bypass with iframes, and stealing messages by navigating frames)
- jlajara — *DOM XSS via postMessage* (Marketo `indexOf`, reveal.js
  CVE-2020-8127)
- ysamm — fbevents OAuth exfiltration, CAPIG origin-derived script loading,
  Facebook Payments partner-relay XSS, Facebook SDK `Math.random()` callback
  prediction
- terjanq / NDevTK — soXSS null-origin chain, SekaiCTF *obligatory-calc*
  source nulling, Postviewer blocking races
- GeekyCat — Google VRP: hijacking Google Docs screenshots (wildcard
  `targetOrigin` + frame navigation)
- MDN — `Window.postMessage()`, `Event.isTrusted`; OWASP HTML5 Security Cheat
  Sheet (Web Messaging)
