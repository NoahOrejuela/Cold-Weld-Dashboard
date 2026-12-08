"""The dashboard's web server: standard library only, loopback only, no JavaScript.

Security, in the order a request meets it:
  1. It listens on a loopback address only; to reach it from elsewhere, use an SSH tunnel.
  2. The Host header must name that address and port, so a hostile page cannot reach it by DNS rebinding.
  3. Every page needs the session cookie that the one-time login link printed at start sets (HttpOnly,
     SameSite=Strict). The link's token is compared in constant time and works once.
  4. A POST also needs its Origin to be this server and the session's CSRF token, and the server must have been
     started with --who: without a name to record, it is read-only.
  5. Approve and deny run `cold-weld queue approve|deny` with USER set to that name, so the gates, the lock and the
     audit line are Cold Weld's own. The dashboard never changes Cold Weld's state itself.
Every value on a page is escaped unless the code marks it as markup, and the Content-Security-Policy allows no
script and nothing from elsewhere.
"""

from __future__ import annotations

import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cold_weld.ir import utc

from . import __version__, data

DECIDE_TIMEOUT = 900  # seconds: an approved action runs its tool, under that tool's own timeout too
CSP = ("default-src 'none'; style-src 'self'; img-src 'none'; form-action 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")
CSS = (Path(__file__).parent / "style.css").read_bytes()
# Not "no-referrer": under it browsers send `Origin: null` on form posts, and the Origin check refuses every one.
# "same-origin" still sends nothing to other sites.
REFERRER = "same-origin"
VERDICT_CLASS = {"malicious": "v-mal", "suspicious": "v-sus", "benign": "v-ben"}


# ---- markup, escaped by default -------------------------------------------------------------------------------

class Safe(str):
    """Markup this module built; everything else is text and gets escaped."""


def esc(value) -> Safe:
    return value if isinstance(value, Safe) else Safe(html.escape(str(value), quote=True))


def tag(name: str, *children, **attrs) -> Safe:
    at = "".join(f' {k.rstrip("_").replace("_", "-")}="{esc(v)}"' for k, v in attrs.items() if v is not None)
    return Safe(f"<{name}{at}>" + "".join(esc(c) for c in children if c is not None) + f"</{name}>")


def join(*parts) -> Safe:
    return Safe("".join(esc(p) for p in parts if p is not None))


def when(ts) -> Safe:
    """An ISO time, in UTC whatever offset it was written with, as one unbroken '2026-12-04 03:08:27 UTC'."""
    u = utc(ts)
    return tag("span", u[:19].replace("T", " ") + " UTC" if u else str(ts or "") or "-", class_="when")


# The IR is Markdown that Cold Weld already escaped for Markdown. This renders only the forms it uses (headings,
# bullets, tables, bold, code) and escapes HTML before anything else, so no input can produce markup.
_CODE = re.compile(r"(`+) ?(.+?) ?\1")
_UNESC = re.compile(r"\\(&lt;|&gt;|&amp;|[\\`*\[\]|!~])")


def inline(text: str) -> Safe:
    out, last = [], 0
    escaped = html.escape(text, quote=False)
    for m in _CODE.finditer(escaped):
        out.append(_plain(escaped[last:m.start()]))
        out.append(f"<code>{m.group(2)}</code>")
        last = m.end()
    out.append(_plain(escaped[last:]))
    return Safe("".join(out))


def _plain(escaped: str) -> str:
    return _UNESC.sub(r"\1", re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped))


def markdown(text: str) -> Safe:
    out, rows, items = [], [], []

    def flush():
        if rows:
            head, *body = rows
            thead = tag("thead", tag("tr", *(tag("th", c, scope="col") for c in head))) if any(head) else None
            out.append(tag("table", thead, tag("tbody", *(tag("tr", *(tag("td", c) for c in r)) for r in body))))
            rows.clear()
        if items:
            out.append(tag("ul", *(tag("li", i) for i in items)))
            items.clear()

    for line in text.splitlines():
        if line.startswith("|"):
            if items:
                flush()
            cells = [inline(c.strip()) for c in re.split(r"(?<!\\)\|", line.strip()[1:-1])]
            if not all(re.fullmatch(r"-+", c) for c in cells):  # the |---|---| separator
                rows.append(cells)
            continue
        if line.startswith("- "):
            if rows:
                flush()
            items.append(inline(line[2:]))
            continue
        flush()
        if line.startswith("## "):
            out.append(tag("h2", inline(line[3:])))
        elif line.startswith("# "):
            out.append(tag("h1", inline(line[2:])))
        elif line.strip():
            out.append(tag("p", inline(line)))
    flush()
    return join(*out)


def table(head: list[str], rows: list[list], empty: str) -> Safe:
    if not rows:
        return tag("p", empty, class_="empty")
    return tag("table", tag("thead", tag("tr", *(tag("th", h, scope="col") for h in head))),
               tag("tbody", *(tag("tr", *(tag("td", c) for c in r)) for r in rows)))


# ---- the server -----------------------------------------------------------------------------------------------

class Dash:
    def __init__(self, paths: data.Paths, *, who: str = "", host: str = "127.0.0.1", port: int = 8765,
                 log: bool = True):
        addr = ipaddress.ip_address(host)
        if not addr.is_loopback:
            raise ValueError(f"{host} is not a loopback address: the dashboard listens on this machine only "
                             "(for another machine, use an SSH tunnel: ssh -L 8765:127.0.0.1:8765 HOST)")
        self.paths, self.who, self.log = paths, who.strip(), log
        self.login_token, self.sessions, self.lock = secrets.token_urlsafe(24), {}, threading.Lock()
        self.deciding: set[str] = set()  # actions whose approve or deny is running now
        handler = type("Handler", (Handler,), {"dash": self})
        server_class = type("Server", (ThreadingHTTPServer,), {"address_family": socket.AF_INET6 if addr.version == 6 else socket.AF_INET,
                                                                 "daemon_threads": True})
        self.httpd = server_class((host, port), handler)
        bound = self.httpd.server_address[1]
        name = f"[{host}]" if addr.version == 6 else host
        self.hosts = {f"{name}:{bound}", f"localhost:{bound}"}
        self.origins = {f"http://{h}" for h in self.hosts}
        self.url = f"http://{name}:{bound}"
        self.cookie = f"cwdash{bound}"  # browsers share cookies across ports: one name per dashboard

    def login_url(self) -> str:
        return f"{self.url}/login?token={self.login_token}"

    def consume(self, token: str) -> str | None:
        """A new session for the printed link's token, which then stops working; None for any other token."""
        with self.lock:
            if not hmac.compare_digest(token.encode(), self.login_token.encode()):
                return None
            self.login_token = secrets.token_urlsafe(24)
            sid = secrets.token_urlsafe(32)
            self.sessions[sid] = secrets.token_urlsafe(32)  # its CSRF token
            return sid

    def decide(self, qid: str, approve: bool) -> tuple[bool, str]:
        """Run Cold Weld's own `queue approve|deny`, recording who decided."""
        p = self.paths
        argv = [sys.executable, "-c", "import sys; from cold_weld.cli import main; sys.exit(main(sys.argv[1:]))",
                "--state", str(p.state), "--operator", str(p.operator), "--harness", str(p.harness),
                *(["--storage-cap", p.storage_cap] if p.storage_cap else []),
                "queue", "approve" if approve else "deny", qid]
        env = {**os.environ, "USER": f"{self.who} (cold-weld-dash)"}
        try:
            out = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=DECIDE_TIMEOUT)
        except subprocess.TimeoutExpired:
            return False, f"cold-weld did not finish within {DECIDE_TIMEOUT} s; check `cold-weld queue list --all`"
        return out.returncode == 0, (out.stdout + out.stderr).strip() or f"exit {out.returncode}"


class Handler(BaseHTTPRequestHandler):
    dash: Dash
    server_version = f"cold-weld-dash/{__version__}"
    sys_version = ""

    def log_message(self, fmt, *args):  # one line per request, without the query string (the login token)
        if not self.dash.log:
            return
        sys.stderr.write(f"{self.log_date_time_string()} {self.command} {urlsplit(self.path).path} "
                         f"{args[1] if len(args) > 1 else ''}\n")

    # -- plumbing --
    def send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", headers: dict | None = None):
        self.send_response(status)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(body)), "Content-Security-Policy": CSP,
                     "X-Content-Type-Options": "nosniff", "Referrer-Policy": REFERRER,
                     "Cache-Control": "no-store", "X-Frame-Options": "DENY", **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def page(self, title: str, body: Safe, status: int = 200, refresh: bool = False):
        self.send(status, render(self.dash, title, body, refresh).encode())

    def fail(self, status: int, message: str):
        self.page(HTTPStatus(status).phrase, tag("section", tag("h1", HTTPStatus(status).phrase),
                                                   tag("p", message), class_="notice"), status)

    def session(self) -> str | None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie[self.dash.cookie].value if self.dash.cookie in cookie else ""
        return sid if sid in self.dash.sessions else None

    def gate(self) -> str | None:
        """The checks every request passes; the session id, or None after an error was sent."""
        if self.headers.get("Host", "") not in self.dash.hosts:
            self.send(421, b"wrong host", "text/plain")  # DNS rebinding, or a proxy this was not meant for
            return None
        url = urlsplit(self.path)
        if url.path == "/login":
            if self.command == "HEAD":  # a link preview or a terminal checking the link: it must not use it up
                self.send(200, b"", "text/plain")
                return None
            if self.session():  # the link opened again in a browser that is already in
                self.send(303, b"", headers={"Location": "/"})
                return None
            sid = self.dash.consume(parse_qs(url.query).get("token", [""])[0])
            if sid is None:
                self.fail(403, "That login link is not valid, or was already used. Restart cold-weld-dash for "
                               "a new one.")
                return None
            self.send(303, b"", headers={"Location": "/", "Set-Cookie": f"{self.dash.cookie}={sid}; HttpOnly; "
                                                                         "SameSite=Strict; Path=/"})
            return None
        if url.path == "/style.css":
            self.send(200, CSS, "text/css; charset=utf-8")
            return None
        sid = self.session()
        if sid is None:
            self.fail(401, "Open the login link cold-weld-dash printed when it started.")
        return sid

    # -- requests --
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.guarded(self.get)

    def do_POST(self):
        self.guarded(self.post)

    def guarded(self, handle):
        """Any error while building a page becomes a page saying what failed, not an empty response."""
        try:
            handle()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            if self.dash.log:
                traceback.print_exc()
            self.fail(500, f"This page could not be built: {type(exc).__name__}: {exc}. Cold Weld's own commands "
                           "(cold-weld doctor, cold-weld queue list) say more.")

    def get(self):
        if self.gate() is None:
            return
        path, p = urlsplit(self.path).path, self.dash.paths
        if path == "/":
            return self.page("Overview", overview(self.dash, self.csrf()), refresh=True)
        if path == "/queue":
            return self.page("Queue", queue_page(self.dash, self.csrf()))
        if path == "/audit":
            return self.page("Audit log", audit_page(p))
        if path.startswith("/runs/") and data.run_id_ok(p, run_id := path[len("/runs/"):]):
            return self.page(f"Run {run_id}", run_page(p, run_id))
        self.fail(404, "Nothing here. Use the links above.")

    def post(self):
        sid = self.gate()
        if sid is None:
            return
        if self.headers.get("Origin", "") not in self.dash.origins:
            return self.fail(403, "This request did not come from the dashboard's own page.")
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if size < 0:  # read(-1) would wait for the connection to close
            return self.fail(400, "Malformed request.")
        form = parse_qs(self.rfile.read(min(size, 4096)).decode("utf-8", "replace"))
        if not hmac.compare_digest(form.get("csrf", [""])[0].encode(), self.dash.sessions[sid].encode()):
            return self.fail(403, "This form has expired. Reload the page and try again.")
        if not self.dash.who:
            return self.fail(403, "Read-only: start cold-weld-dash with --who NAME to approve or deny, so the "
                                  "audit log can record who decided.")
        parts = urlsplit(self.path).path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "queue" or parts[2] not in ("approve", "deny"):
            return self.fail(404, "Nothing here.")
        qid, verb = parts[1], parts[2]
        if qid not in data.pending_ids(self.dash.paths):
            return self.fail(409, f"{qid} is not pending any more. See the queue for what happened to it.")
        with self.dash.lock:
            busy = qid in self.dash.deciding
            self.dash.deciding.add(qid)
        if busy:  # a second click while an approved tool runs: Cold Weld would refuse it, and its page would hide
            return self.fail(409, f"{qid} is already being decided. The queue shows the outcome once it finishes.")
        try:  # the first one's output
            ok, out = self.dash.decide(qid, verb == "approve")
        finally:
            with self.dash.lock:
                self.dash.deciding.discard(qid)
        self.page("Decision", tag("section",
                                  tag("h1", f"{'Approved' if verb == 'approve' else 'Denied'}: {qid}" if ok else
                                      f"{qid}: cold-weld reported a problem"),
                                  tag("pre", out, class_="output"),
                                  tag("p", tag("a", "Back to the queue", href="/queue")),
                                  class_="notice" + ("" if ok else " bad")), 200 if ok else 500)

    def csrf(self) -> str:
        return self.dash.sessions[self.session()]


# ---- pages ----------------------------------------------------------------------------------------------------

def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def render(dash: Dash, title: str, body: Safe, refresh: bool) -> str:
    mode = tag("span", f"approving as {dash.who}" if dash.who else "read-only",
               class_="mode " + ("live" if dash.who else "ro"))
    nav = tag("nav", *(tag("a", label, href=href) for label, href in
                       (("Overview", "/"), ("Queue", "/queue"), ("Audit log", "/audit"))), mode)
    return "<!DOCTYPE html>" + tag(
        "html",
        tag("head", Safe('<meta charset="utf-8">'), Safe('<meta name="viewport" content="width=device-width, '
                                                          'initial-scale=1">'),
            Safe('<meta http-equiv="refresh" content="30">') if refresh else None,
            tag("title", f"Cold Weld: {title}"), Safe('<link rel="stylesheet" href="/style.css">')),
        tag("body", tag("header", tag("a", "Cold Weld", href="/", class_="brand"), nav),
            tag("main", body),
            tag("footer", f"cold-weld-dash {__version__}, reading {dash.paths.state.resolve()}. Times are UTC.")),
        lang="en")


def decide_form(dash: Dash, csrf: str, qid: str) -> Safe | str:
    if not dash.who:
        return ""
    buttons = []
    for verb, label in (("approve", "Approve and run"), ("deny", "Deny")):
        buttons.append(tag("form", Safe(f'<input type="hidden" name="csrf" value="{esc(csrf)}">'),
                           tag("button", label, type="submit", class_=verb),
                           method="post", action=f"/queue/{qid}/{verb}"))
    return tag("div", *buttons, class_="decide")


def pending_block(dash: Dash, csrf: str, pending: list[dict], limit: int | None) -> Safe:
    items = []
    for q in pending[:limit]:
        items.append(tag("li", tag("div", tag("code", q.get("tool", "?")), " ",
                                   tag("code", json.dumps(q.get("args", {})), class_="args"), class_="what"),
                         tag("div", f"Rule {q.get('rule', '?')}, alert {q.get('alert', '?')}. "
                                    f"Expires in {q['minutes_left']} min.", class_="meta"),
                         decide_form(dash, csrf, q["id"])))
    more = len(pending) - (limit or len(pending))
    return tag("ul", *items, tag("li", tag("a", f"{more} more in the queue", href="/queue")) if more > 0 else None,
               class_="pending")


def overview(dash: Dash, csrf: str) -> Safe:
    p = dash.paths
    pending, _ = data.queue(p)
    w, chain, store = data.watcher(p), data.audit(p, 0)[0], data.store(p)
    if pending:
        needs = tag("section", tag("h1", f"{len(pending)} action{'s' if len(pending) != 1 else ''} waiting for you"),
                    tag("p", ("Unattended runs queued these. Each runs" if len(pending) > 1 else
                              "An unattended run queued this. It runs") + " through every gate again when approved."
                        if dash.who else "Start with --who NAME to decide here, or use `cold-weld queue`."),
                    pending_block(dash, csrf, pending, 3), class_="needs")
    else:
        needs = tag("section", tag("h1", "Nothing is waiting for you"), class_="needs calm")
    state = ("Stopped: the STOP file is present" if w["stopped"] else
             f"Paused until {time.strftime('%H:%M UTC', time.gmtime(w['paused_until']))} after model failures"
             if w["paused_until"] else "Watching")
    facts = tag("dl",
                tag("dt", "Unattended mode"), tag("dd", state, class_="bad" if w["stopped"] else None),
                tag("dt", "Last hour"), tag("dd", f"{_n(w['runs_hour'], 'run')}, {_n(w['auto_hour'], 'automatic action')}"),
                tag("dt", "Alerts"), tag("dd", f"{w['inbox']} waiting, {w['failed']} failed"),
                tag("dt", "Undo pending"), tag("dd", f"{_n(w['undo_pending'], 'automatic change')} set to expire"),
                tag("dt", "Audit chain"),
                tag("dd", (f"intact, head {chain['head'][:16]}" if chain["head"] else "no entries yet") if chain["ok"]
                    else f"BROKEN: {chain['message']}",
                    class_=None if chain["ok"] else "bad"),
                tag("dt", "Storage"), tag("dd", f"{store['used']} of {store['cap']} ({store['percent']}%)",
                                           class_="bad" if store["percent"] >= 90 else None))
    decoys = table(["Decoy", "Kind", "Port", "State", "Touches", "From"],
                   [[tag("strong", d["decoy"]), d["kind"], d["port"],
                     tag("span", d["state"], class_=f"s-{d['state']}"), d["touches"], ", ".join(d["sources"]) or "-"]
                    for d in data.decoys(p)], "No Lebel telemetry yet.")
    found = data.canary_hits(p)
    hits = tag("ul", *(tag("li", tag("span", h["what"], class_="line"),
                             tag("span", "Found ", when(h.get("ts")), f" in {Path(str(h.get('file', ''))).name}, "
                                 f"canary {h.get('canary', '?')}" + (f", and on {_n(h['repeats'], 'more line')} in "
                                 "that scan" if h.get("repeats") else ""), class_="meta")) for h in found),
               class_="hits") if found else tag("p", "No canary has come back.", class_="empty")
    return join(needs,
                tag("div", tag("section", tag("h2", "Status"), facts), tag("section", tag("h2", "Decoys"), decoys),
                    class_="pair"),
                tag("section", tag("h2", "Recent runs"), runs_table(p)),
                tag("section", tag("h2", "Canary hits"), hits))


def runs_table(p: data.Paths) -> Safe:
    rows = []
    for r in data.runs(p):
        problems = ", ".join(x for x in (f"{r['tool_errors']} tool errors" if r["tool_errors"] else "",
                                         f"{r['findings']} check findings" if r["findings"] else "",
                                         f"{_n(r['dropped'], 'tool call')} not run" if r["dropped"] else "",
                                         "stopped early" if r["error"] else "") if x) or "-"
        rows.append([tag("a", r["stamp"], href=f"/runs/{r['id']}"), r["temperament"],
                     tag("span", r["verdict"], class_="verdict " + VERDICT_CLASS.get(r["verdict"], "")),
                     r["queued"] or "-", problems, tag("span", r["task"], class_="task")])
    return table(["Run", "Temperament", "Verdict", "Queued", "Problems", "Task"], rows,
                 "No runs with a JSON record yet (Cold Weld 0.22 and later write one per run).")


def run_page(p: data.Paths, run_id: str) -> Safe:
    ir_text, record = data.report(p, run_id)
    return join(tag("section", markdown(ir_text), class_="report"),
                tag("details", tag("summary", "The full run record"), tag("pre", record, class_="record"))
                if record else None)


def queue_page(dash: Dash, csrf: str) -> Safe:
    pending, decided = data.queue(dash.paths)
    history = table(["Action", "Status", "Decided", "By", "Note"],
                    [[tag("code", f"{q.get('tool')} {json.dumps(q.get('args', {}))}"),
                      tag("span", q.get("status", "?"), class_=f"q-{q.get('status', '')}"),
                      when(q.get("decided")), q.get("decided_by", "-"), str(q.get("note", ""))[:160]]
                     for q in decided], "Nothing decided yet.")
    return join(tag("section", tag("h1", f"{len(pending)} pending"),
                    pending_block(dash, csrf, pending, None) if pending else tag("p", "Nothing is waiting.",
                                                                                 class_="empty"),
                    class_="needs" if pending else "needs calm"),
                tag("section", tag("h2", "Recently decided"), history))


AUDIT_FIRST = ("tool", "args", "decision", "approval", "ok", "by", "id", "alert", "rule", "verdict", "canary",
               "file", "repeats", "why", "note", "error")
AUDIT_HIDE = {"ts", "event", "prev"}  # the time and event have columns; prev is the chain


def audit_details(r: dict) -> str:
    """Every field Cold Weld wrote, so a new kind of event is never a blank row: the ones that say what happened first,
    and nothing that is empty, a hash, or false (`error false`, `dry_run false`), except `ok false`, which matters."""
    keys = [k for k in AUDIT_FIRST if k in r] + [k for k in r if k not in AUDIT_FIRST]
    parts = []
    for k in keys:
        v = r[k]
        if k in AUDIT_HIDE or k.endswith("_sha256") or v in (None, "", [], {}) or (v is False and k != "ok"):
            continue
        parts.append(f"{k} {data._clip(v if isinstance(v, str) else json.dumps(v), 160)}")
    return "; ".join(parts) or "-"


def audit_page(p: data.Paths) -> Safe:
    chain, rows = data.audit(p)
    status = tag("p", (f"The chain is intact. Head {chain['head']}" if chain["head"] else "No entries yet.")
                 if chain["ok"] else
                 f"The chain is BROKEN: {chain['message']}", class_="chain " + ("ok" if chain["ok"] else "bad"))
    lines = [[when(r.get("ts")), tag("strong", r.get("event", "?")), audit_details(r)] for r in rows]
    return join(tag("section", tag("h1", "Audit log"), status, table(["When", "Event", "Details"], lines,
                                                                    "The audit log is empty.")))
