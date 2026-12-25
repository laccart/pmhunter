"""
Browser-side reconnaissance snippet.

`pmhunter --tracker` writes pm-tracker.js and a bookmarklet. Paste it into the
DevTools console of a target page *before* the app boots (or run it and reload
through a snippet / auto-open DevTools) to see:

  * every `message` listener as it is registered, with its source and stack
  * every message the page sends, with its targetOrigin (wildcards highlighted)
  * every message the page receives, with origin, source identity and isTrusted
  * a `__pm` API for replaying, fuzzing and dumping what was captured

This is the manual counterpart to `--confirm`: same instrumentation, driven by
hand when a flow needs a human (login, MFA, a wizard step).
"""

from __future__ import annotations

from urllib.parse import quote

TRACKER_JS = r"""
/* pmhunter pm-tracker - paste into the DevTools console of the target page */
(() => {
  if (window.__pm) { console.warn('[pmhunter] tracker already installed'); return; }
  const S = {
    listeners: [], sent: [], received: [],
    color: { l: 'color:#58a6ff;font-weight:700', s: 'color:#d29922;font-weight:700',
             r: 'color:#3fb950;font-weight:700', w: 'color:#f85149;font-weight:700' }
  };

  const short = (v, n) => {
    try { return (typeof v === 'string' ? v : JSON.stringify(v)).slice(0, n || 300); }
    catch (e) { return String(v).slice(0, n || 300); }
  };

  // ---- listener registration -------------------------------------------
  const origAdd = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, fn, opts) {
    if (String(type).toLowerCase() === 'message' && fn) {
      let stack = '';
      try { stack = new Error().stack.split('\n').slice(2, 7).join('\n'); } catch (e) {}
      const src = typeof fn === 'function' ? fn.toString() : String(fn);
      const rec = { at: new Date().toISOString(), where: location.href, src, stack,
                    target: this === window ? 'window' : String(this) };
      S.listeners.push(rec);
      console.groupCollapsed('%c[pmhunter] message listener #' + S.listeners.length,
                             S.color.l, location.href);
      console.log(src.slice(0, 4000));
      console.log('%cregistered from:', 'color:#8b949e', stack);
      console.log('%chints:', 'color:#8b949e', __pmHints(src));
      console.groupEnd();
    }
    return origAdd.apply(this, arguments);
  };

  try {
    const d = Object.getOwnPropertyDescriptor(Window.prototype, 'onmessage');
    if (d && d.set) {
      Object.defineProperty(window, 'onmessage', {
        configurable: true,
        get() { return d.get.call(window); },
        set(fn) {
          const src = typeof fn === 'function' ? fn.toString() : String(fn);
          S.listeners.push({ at: new Date().toISOString(), where: location.href, src,
                             via: 'onmessage' });
          console.log('%c[pmhunter] window.onmessage set', S.color.l, src.slice(0, 1500));
          return d.set.call(window, fn);
        }
      });
    }
  } catch (e) {}

  // ---- outgoing messages -------------------------------------------------
  const wrapPost = (obj, label) => {
    try {
      const orig = obj.postMessage;
      if (typeof orig !== 'function' || orig.__pmWrapped) return;
      const wrapped = function (msg, targetOrigin) {
        const wild = targetOrigin === '*' || targetOrigin === undefined;
        S.sent.push({ at: new Date().toISOString(), msg: short(msg, 2000),
                      targetOrigin: String(targetOrigin), from: location.href, via: label });
        console.log('%c[pmhunter] -> postMessage (' + label + ') targetOrigin=' +
                    String(targetOrigin) + (wild ? '  <-- WILDCARD' : ''),
                    wild ? S.color.w : S.color.s, msg);
        return orig.apply(this, arguments);
      };
      wrapped.__pmWrapped = true;
      obj.postMessage = wrapped;
    } catch (e) {}
  };
  // Window.prototype first: `frames[0].postMessage(...)` resolves to the child
  // realm's own function, so patching only `window` misses every send aimed at a
  // frame. (Cross-origin frames cannot be patched at all - run the tracker there
  // too, or use --confirm.)
  try { wrapPost(Window.prototype, 'Window.prototype'); } catch (e) {}
  wrapPost(window, 'window');
  try { wrapPost(MessagePort.prototype, 'MessagePort'); } catch (e) {}
  try { wrapPost(Worker.prototype, 'Worker'); } catch (e) {}

  // ---- incoming messages -------------------------------------------------
  origAdd.call(window, 'message', (e) => {
    let src = 'unknown';
    try {
      if (e.source === window) src = 'self';
      else if (e.source === window.parent) src = 'parent';
      else if (e.source === window.opener) src = 'opener';
      else if (e.source === null) src = 'null (sender gone)';
      else src = 'other window';
    } catch (err) {}
    S.received.push({ at: new Date().toISOString(), origin: e.origin, source: src,
                      isTrusted: e.isTrusted, data: short(e.data, 2000) });
    console.log('%c[pmhunter] <- message from ' + e.origin + ' (source: ' + src +
                ', isTrusted: ' + e.isTrusted + ')', S.color.r, e.data);
  }, true);

  // ---- quick triage of a handler body ------------------------------------
  function __pmHints(src) {
    const out = [];
    if (!/\.origin/.test(src)) out.push('NO event.origin CHECK');
    if (/indexOf\s*\(|\.search\s*\(|\.match\s*\(|startsWith|endsWith|includes/.test(src))
      out.push('substring/regex origin check - likely bypassable');
    if (/\.origin\s*[!=]==?\s*(window|self|location)\s*\.\s*origin/.test(src))
      out.push('compares against window.origin - null-origin sandbox bypass');
    if (/isTrusted/.test(src)) out.push('uses isTrusted (not an authorisation check)');
    if (/\.source\s*[!=]=/.test(src)) out.push('event.source check - nullable via iframe removal');
    const sinks = src.match(/innerHTML|outerHTML|document\.write|insertAdjacentHTML|srcdoc|eval\(|new Function|setTimeout\(|location\s*=|location\.href|\.src\s*=|\$\.extend|Object\.assign/g) || [];
    if (sinks.length) out.push('sinks: ' + [...new Set(sinks)].join(', '));
    return out.length ? out : ['nothing obvious - read it by hand'];
  }

  // ---- console API --------------------------------------------------------
  window.__pm = {
    listeners: () => S.listeners,
    sent: () => S.sent,
    received: () => S.received,
    dump: () => JSON.stringify(S, null, 2),
    hints: (i) => S.listeners.length
      ? __pmHints(S.listeners[i || 0].src)
      : ['no listener captured yet - the tracker has to be installed before the ' +
         'app registers them'],
    /* send a message to this window (or a frame index / window handle) */
    send: (data, win) => {
      const w = typeof win === 'number' ? window.frames[win] : (win || window);
      w.postMessage(data, '*');
      console.log('%c[pmhunter] sent', S.color.s, data);
    },
    /* spray common shapes with a payload to see which one lands */
    fuzz: (payload, win) => {
      payload = payload || '<img src=x onerror=alert(document.domain)>';
      const tkeys = ['type', 'action', 'cmd', 'method', 'event', 'msg_type', 'name'];
      const skeys = ['html', 'body', 'content', 'message', 'msg', 'data', 'payload',
                     'text', 'value', 'template', 'url', 'src'];
      const w = typeof win === 'number' ? window.frames[win] : (win || window);
      let n = 0;
      skeys.forEach((sk) => {
        w.postMessage({ [sk]: payload }, '*'); n++;
        tkeys.forEach((tk) => { w.postMessage({ [tk]: 'render', [sk]: payload }, '*'); n++; });
      });
      w.postMessage(payload, '*'); n++;
      w.postMessage(JSON.stringify({ type: 'render', html: payload }), '*'); n++;
      console.log('%c[pmhunter] fuzzed ' + n + ' shapes', S.color.s);
    },
    /* prototype pollution probe + check */
    pollute: (win) => {
      const w = typeof win === 'number' ? window.frames[win] : (win || window);
      // JSON.parse, not an object literal: `{__proto__: {...}}` in source sets
      // the prototype instead of creating an own property, and postMessage's
      // structured clone copies own properties only - the literal form arrives
      // at the handler as {} and the probe silently proves nothing
      const probe = '{"__proto__":{"pmhPolluted":1}}';
      w.postMessage(JSON.parse(probe), '*');
      w.postMessage(probe, '*');
      setTimeout(() => console.log('%c[pmhunter] ({}).pmhPolluted =', S.color.s,
                                   ({}).pmhPolluted), 500);
    },
    clear: () => { S.listeners.length = 0; S.sent.length = 0; S.received.length = 0; }
  };

  console.log('%c[pmhunter] tracker installed (this frame only - switch frames in the ' +
              'console to inspect others). API: __pm.listeners() __pm.sent() ' +
              '__pm.received() __pm.hints(i) __pm.send(data[,frame]) __pm.fuzz([payload]' +
              '[,frame]) __pm.pollute([frame]) __pm.dump()', 'color:#58a6ff;font-weight:700');
})();
"""

def bookmarklet() -> str:
    """URL-encoded one-liner for a browser bookmark."""
    body = "\n".join(line for line in TRACKER_JS.strip().splitlines()
                     if not line.strip().startswith("/*"))
    return "javascript:" + quote(body, safe="")
