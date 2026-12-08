"""cold-weld-dash against a real Cold Weld state: a queued action made by Cold Weld's own watcher."""
import http.client
import json
import time
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import cold_weld
from cold_weld import canary, unattended as u
from cold_weld.model import Call, Reply

from cold_weld_dash import data, server

DATA = Path(cold_weld.__file__).parent / "data"
HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(2)>'


class Scripted:
    """The model: queue one change, then report."""
    name = "scripted"

    def __init__(self, report):
        self.steps = [Reply("", [Call("c1", "write_rule", {"name": "cw_test.yml"})], native=True), Reply(report)]

    def chat(self, messages, tools=None):
        return self.steps.pop(0)


class Live(unittest.TestCase):
    who = "ana"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        for part in ("operator", "harness"):
            shutil.copytree(DATA / part, self.root / part)
        self.paths = data.Paths(self.root / "state", self.root / "operator", self.root / "harness")
        st = u.State(self.paths.state)
        (st.inbox / "a1.json").write_text(json.dumps({"source": "canary", "canary": "CWX", "file": "x.log"}))
        report = f"Summary: {HOSTILE}\nEvidence:\n- `{HOSTILE}`\nVerdict: suspicious"
        self.assertEqual(u.watch_once(self.paths.state, self.paths.operator, self.paths.harness,
                                      Scripted(report)).ran, ["a1.json"])
        [self.q] = u.queue_list(self.paths.state)
        self.dash = server.Dash(self.paths, who=self.who, port=0, log=False)
        threading.Thread(target=self.dash.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.dash.httpd.server_close)
        self.addCleanup(self.dash.httpd.shutdown)
        self.host = next(h for h in self.dash.hosts if h.startswith("127."))

    def request(self, method, path, *, cookie=None, host=None, origin=None, body=""):
        conn = http.client.HTTPConnection(*self.dash.httpd.server_address[:2], timeout=30)
        headers = {"Host": host or self.host}
        if cookie:
            headers["Cookie"] = cookie if "=" in cookie else f"{self.dash.cookie}={cookie}"
        if origin:
            headers["Origin"] = origin
        if body:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        out = (r.status, dict(r.getheaders()), r.read().decode())
        conn.close()
        return out

    def login(self):
        status, headers, _ = self.request("GET", f"/login?token={self.dash.login_token}")
        self.assertEqual(status, 303)
        return headers["Set-Cookie"].split(";")[0].split("=", 1)[1]

    def post(self, verb, cookie, *, csrf=None, origin="ok"):
        csrf = self.dash.sessions[cookie] if csrf is None else csrf
        return self.request("POST", f"/queue/{self.q['id']}/{verb}", cookie=cookie, body=f"csrf={csrf}",
                            origin=f"http://{self.host}" if origin == "ok" else origin)

    def status_of(self):
        return next(q for q in u.queue_list(self.paths.state) if q["id"] == self.q["id"])


class Gates(Live):
    def test_every_page_needs_the_session_the_one_time_link_sets(self):
        self.assertEqual(self.request("GET", "/")[0], 401)
        self.assertEqual(self.request("GET", "/login?token=wrong")[0], 403)
        token = self.dash.login_token
        status, headers, _ = self.request("GET", f"/login?token={token}")
        self.assertEqual(status, 303)
        self.assertIn("HttpOnly; SameSite=Strict", headers["Set-Cookie"])
        self.assertEqual(self.request("GET", f"/login?token={token}")[0], 403)  # the link works once
        cookie = headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
        status, _, body = self.request("GET", "/", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("1 action waiting for you", body)
        self.assertEqual(self.request("GET", "/", cookie="forged")[0], 401)

    def test_a_page_reached_under_another_host_name_is_refused(self):  # DNS rebinding
        cookie = self.login()
        self.assertEqual(self.request("GET", "/", cookie=cookie, host=f"evil.example:{self.host.split(':')[1]}")[0],
                         421)

    def test_a_post_needs_this_origin_and_the_sessions_csrf_token(self):
        cookie = self.login()
        self.assertEqual(self.post("approve", cookie, origin=None)[0], 403)
        self.assertEqual(self.post("approve", cookie, origin="http://evil.example")[0], 403)
        self.assertEqual(self.post("approve", cookie, csrf="guess")[0], 403)
        self.assertEqual(self.status_of()["status"], "pending")

    def test_it_listens_on_loopback_only(self):
        with self.assertRaisesRegex(ValueError, "not a loopback address.*SSH tunnel"):
            server.Dash(self.paths, host="0.0.0.0", port=0)

    def test_pages_allow_no_script_and_nothing_from_elsewhere(self):
        _, headers, _ = self.request("GET", "/", cookie=self.login())
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertNotIn("script-src", headers["Content-Security-Policy"])
        self.assertNotIn("unsafe", headers["Content-Security-Policy"])
        # Under "no-referrer" a real browser sends `Origin: null` on the approve form, and every approval fails
        # the Origin check (found by clicking Approve in Chromium; these tests set Origin themselves).
        self.assertEqual(headers["Referrer-Policy"], "same-origin")

    def test_a_run_id_names_a_run_and_nothing_else(self):
        cookie = self.login()
        for path in ("/runs/../../etc/passwd", "/runs/%2e%2e%2fqueue", "/runs/nope"):
            self.assertEqual(self.request("GET", path, cookie=cookie)[0], 404, path)


class Robustness(Live):
    def test_a_broken_file_gives_a_page_that_says_what_failed_not_an_empty_response(self):
        cookie = self.login()
        (self.paths.operator / "storage.toml").write_text("keep_runs_days = 'x'\n")  # an operator's typo
        status, _, body = self.request("GET", "/", cookie=cookie)
        self.assertEqual(status, 500)
        self.assertIn("storage.toml: keep_runs_days must be a positive number", body)

    def test_a_queue_file_cold_weld_did_not_write_is_skipped(self):
        (self.paths.state / "queue" / "junk.json").write_text('{"status": "pending", "expires": 9999999999}')
        status, _, body = self.request("GET", "/", cookie=self.login())
        self.assertEqual(status, 200)
        self.assertIn("1 action waiting for you", body)

    def test_an_expired_action_says_so(self):
        path = self.paths.state / "queue" / f"{self.q['id']}.json"
        path.write_text(json.dumps({**self.q, "expires": 1}))
        body = self.request("GET", "/queue", cookie=self.login())[2]
        self.assertIn("expired unapproved; Cold Weld records it on its next watch pass", body)
        self.assertIn('class="q-expired">expired', body)
        self.assertNotIn("awaiting the next w", body)  # not a time, so no time column cut it short

    def test_a_malformed_content_length_is_a_bad_request(self):
        cookie = self.login()
        for length in ("lots", "-1"):  # -1 would have read until the connection closed: a hung request
            conn = http.client.HTTPConnection(*self.dash.httpd.server_address[:2], timeout=10)
            conn.putrequest("POST", f"/queue/{self.q['id']}/deny", skip_host=True)
            for k, v in (("Host", self.host), ("Cookie", f"{self.dash.cookie}={cookie}"),
                         ("Origin", f"http://{self.host}"), ("Content-Length", length)):
                conn.putheader(k, v)
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 400, length)
            conn.close()
        self.assertEqual(self.status_of()["status"], "pending")

    def test_times_are_shown_in_utc_whatever_offset_they_were_written_with(self):
        self.assertIn(">2026-12-04 03:08:27 UTC<", server.when("2026-12-04T04:08:27.5+01:00"))
        self.assertIn(">-<", server.when(""))

    def test_the_audit_chain_is_verified_again_only_when_it_changes(self):
        real = server.data.util.verify_audit
        with mock.patch.object(server.data.util, "verify_audit", side_effect=real) as verify:
            server.data._VERIFIED.clear()
            for _ in range(3):
                self.assertTrue(server.data.audit(self.paths, 0)[0]["ok"])
            self.assertEqual(verify.call_count, 1)
            time.sleep(0.01)
            u.State(self.paths.state).log("test_event")  # the chain grows: verify it again
            self.assertTrue(server.data.audit(self.paths, 0)[0]["ok"])
            self.assertEqual(verify.call_count, 2)


class Login(Live):
    def test_two_dashboards_on_one_machine_keep_their_own_sessions(self):
        other = server.Dash(self.paths, who="bo", port=0, log=False)
        threading.Thread(target=other.httpd.serve_forever, daemon=True).start()
        self.addCleanup(other.httpd.server_close)
        self.addCleanup(other.httpd.shutdown)
        jar = {}  # a browser's cookies for 127.0.0.1: one per name, whatever the port
        for dash in (self.dash, other):
            conn = http.client.HTTPConnection(*dash.httpd.server_address[:2], timeout=10)
            conn.request("GET", f"/login?token={dash.login_token}",
                         headers={"Host": next(h for h in dash.hosts if h.startswith("127."))})
            name, value = conn.getresponse().getheader("Set-Cookie").split(";")[0].split("=", 1)
            conn.close()
            jar[name] = value
        cookies = "; ".join(f"{k}={v}" for k, v in jar.items())
        self.assertEqual(self.request("GET", "/", cookie=cookies)[0], 200)  # still in after logging in to the other

    def test_a_head_request_such_as_a_link_preview_does_not_use_up_the_link(self):
        token = self.dash.login_token
        self.assertEqual(self.request("HEAD", f"/login?token={token}")[0], 200)
        self.assertEqual(self.request("GET", f"/login?token={token}")[0], 303)  # the person's click still works

    def test_opening_the_link_again_when_already_in_goes_to_the_overview(self):
        cookie = self.login()
        status, headers, _ = self.request("GET", "/login?token=already-used", cookie=cookie)
        self.assertEqual((status, headers["Location"]), (303, "/"))

    def test_the_link_gives_one_session_even_to_requests_at_the_same_moment(self):
        token, results = self.dash.login_token, []
        threads = [threading.Thread(target=lambda: results.append(self.dash.consume(token))) for _ in range(20)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(sum(r is not None for r in results), 1)


class ReadOnly(Live):
    who = ""

    def test_without_a_name_to_record_nothing_can_be_decided(self):
        cookie = self.login()
        status, _, body = self.post("approve", cookie)
        self.assertEqual(status, 403)
        self.assertIn("start cold-weld-dash with --who NAME", body)
        self.assertEqual(self.status_of()["status"], "pending")
        self.assertNotIn("Approve and run", self.request("GET", "/queue", cookie=cookie)[2])


class Decisions(Live):
    def test_approve_runs_through_cold_weld_and_the_audit_log_names_who(self):
        cookie = self.login()
        status, _, body = self.post("approve", cookie)
        self.assertEqual(status, 200, body)
        self.assertIn(f"Approved: {self.q['id']}", body)
        rec = self.status_of()
        self.assertEqual((rec["status"], rec["decided_by"]), ("approved", "ana (cold-weld-dash)"))
        rows = [json.loads(l) for l in (self.paths.state / "audit.jsonl").read_text().splitlines()]
        [ran] = [r for r in rows if r["event"] == "call" and r["tool"] == "write_rule" and r["decision"] == "ran"]
        self.assertEqual(ran["approval"], "approved")  # a person, through Cold Weld's own gate chain
        self.assertTrue(any(r["event"] == "queue_approved" and r["by"] == "ana (cold-weld-dash)" for r in rows))
        self.assertEqual(self.post("approve", cookie)[0], 409)  # already decided: nothing runs twice

    def test_a_second_click_while_the_first_decision_runs_says_so_and_runs_nothing(self):
        cookie = self.login()
        self.dash.deciding.add(self.q["id"])  # the first click's approved tool is still running
        status, _, body = self.post("approve", cookie)
        self.assertEqual(status, 409)
        self.assertIn("already being decided", body)
        self.assertEqual(self.status_of()["status"], "pending")
        self.dash.deciding.clear()
        self.assertEqual(self.post("deny", cookie)[0], 200)  # and the guard lets go afterwards

    def test_deny_runs_nothing(self):
        cookie = self.login()
        self.assertEqual(self.post("deny", cookie)[0], 200)
        self.assertEqual(self.status_of()["status"], "denied")
        rows = [json.loads(l) for l in (self.paths.state / "audit.jsonl").read_text().splitlines()]
        self.assertFalse(any(r["event"] == "call" and r["decision"] == "ran" and r["tool"] == "write_rule"
                             for r in rows))


class Escaping(Live):
    def test_hostile_text_from_a_run_is_shown_never_executed(self):
        cookie = self.login()
        run_id = data.runs(self.paths)[0]["id"]
        for path in ("/", f"/runs/{run_id}"):
            body = self.request("GET", path, cookie=cookie)[2]
            self.assertNotIn("<script", body, path)
            self.assertNotIn("<img", body, path)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)

    def test_the_ir_renderer_converts_its_own_forms_and_escapes_the_rest(self):
        md = server.markdown("# IR x\n**BLUF:** bad\n| | |\n|---|---|\n| Hosts | `a<b` \\| c |\n- ``x ` <i>y</i>`` and \\![i](u)")
        self.assertIn("<h1>IR x</h1>", md)
        self.assertIn("<strong>BLUF:</strong> bad", md)
        self.assertIn("<td><code>a&lt;b</code> | c</td>", md)  # an escaped pipe stays inside its cell
        self.assertNotIn("<thead>", md)  # the IR's facts table has an empty header row
        self.assertIn("<li><code>x ` &lt;i&gt;y&lt;/i&gt;</code> and ![i](u)</li>", md)


class WhatColdWeldRecorded(Live):
    def test_every_audit_event_shows_what_cold_weld_wrote_not_a_dash(self):
        canary.issue(self.paths.state, "CWDASH123456", source="operator")
        (self.paths.operator / "watch.toml").write_text('sources = ["logs/*.log"]\n')
        (self.paths.operator / "logs").mkdir(exist_ok=True)
        (self.paths.operator / "logs" / "web.log").write_text("GET /?k=CWDASH123456\n" * 3)
        canary.scan(self.paths.state, self.paths.operator)
        body = self.request("GET", "/audit", cookie=self.login())[2]
        self.assertIn("canary CWDASH123456; file ", body)
        self.assertIn("repeats 2", body)
        self.assertIn("alert a1; rule canary-hit; verdict suspicious", body)  # the unattended run
        self.assertNotIn("<td>-</td>", body)
        self.assertNotIn("_sha256", body)
        self.assertNotIn("error false", body)
        self.assertIn("ok false", body)  # the queued write_rule did not run: that false is information

    def test_the_overview_counts_a_replayed_canary_and_tool_calls_that_did_not_run(self):
        canary.issue(self.paths.state, "CWDASH123456", source="operator")
        (self.paths.operator / "watch.toml").write_text('sources = ["logs/*.log"]\n')
        (self.paths.operator / "logs").mkdir(exist_ok=True)
        (self.paths.operator / "logs" / "web.log").write_text("GET /?k=CWDASH123456\n" * 300)
        canary.scan(self.paths.state, self.paths.operator)
        twin = self.paths.state / "runs" / f"{data.runs(self.paths)[0]['id']}.json"
        twin.write_text(json.dumps({**json.loads(twin.read_text()), "dropped": 2}))  # as Cold Weld 0.22.4 writes it
        body = self.request("GET", "/", cookie=self.login())[2]
        self.assertIn("and on 299 more lines in that scan", body)
        self.assertIn("2 tool calls not run", body)

class Summaries(unittest.TestCase):
    def test_a_hit_line_reads_as_what_happened(self):
        cut = '{"ts": "2026-12-04T03:08:29Z", "v": 1, "hive": "h", "decoy": "iam-cache", "kind": "http", "src": ' \
              '"10.20.7.15", "event": "hit", "method": "GET", "path": "/latest/meta-data/iam/security-credenti'
        self.assertEqual(data.what_happened(cut), "hit from 10.20.7.15 on iam-cache: GET")
        cmd = '2026-12-04T03:08:33Z app07 auditd type=EXECVE uid=33 argv="aws sts get-caller-identity"'
        self.assertEqual(data.what_happened(cmd), "app07 ran aws sts get-caller-identity")


if __name__ == "__main__":
    unittest.main()
