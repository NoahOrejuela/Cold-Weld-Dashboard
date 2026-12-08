# Changelog

## 0.1.2

Fixed
- A HEAD request on the login link used it up, so a link preview, or a terminal checking the link, locked you out
  before you clicked it. HEAD now leaves the link alone.
- The audit log showed only nine chosen fields, so canary hits, unattended runs, heartbeats and storage deletions
  read "-". Each line now shows every field Cold Weld wrote, the ones that say what happened first, leaving out
  empty values, hashes and false flags other than `ok`.
- A second click on Approve while the first approval's tool was still running showed Cold Weld's "already approved"
  error in place of the first one's output. The second click now says the action is already being decided.
- A negative Content-Length made a request wait until the connection closed; it is now a 400.

Added
- A canary seen on many lines in one scan says how many (Cold Weld 0.22.5 counts them), and a run shows tool calls
  that were not run (0.22.4 records them). Older Cold Weld versions show neither, as before.
- `.gitignore` and the GitHub Actions test workflow, missing from the first upload.

## 0.1.1

Fixed
- A page that hit an error sent an empty response. One malformed file (a queue entry Cold Weld did not write, a
  typo in storage.toml) took down the whole overview. Such a page now says what failed, and a queue file without an
  id is skipped.
- Two dashboards on one machine logged each other out: browsers share cookies across ports, and both used one
  cookie name. Each dashboard now has its own.
- Opening the login link again, in a browser that was already in, said the link was used up. It now goes to the
  overview.
- Two requests using the login link at the same moment could both get a session; the link is now used up atomically.
- A malformed Content-Length crashed the request; it is now a 400.
- An expired, still-pending action showed "awaiting the next w" in its Decided column.
- Times mixed zones: log times as written, "paused until" in local time. Every time is now UTC, and says so.
- Each 30-second refresh re-verified the whole audit chain, rotated archives included, and parsed the log's tail to
  throw it away. The chain is now verified again only when the audit files change.
- A Cold Weld version such as 0.23.0rc1 crashed the start-up check.

Documented: on a machine other people log in to, a local web server of theirs could receive the dashboard's session
cookie (browsers do not separate cookies by port).

## 0.1.0

First release: a local web dashboard for Cold Weld 0.22.2 or later, kept out of the harness.
- Overview: what waits for approval, unattended mode's state and last hour, the audit chain, storage against the
  ceiling, Lebel decoys from telemetry, recent runs with their verdicts, and canary hits as plain sentences.
- Each run's compact incident report (`cold-weld ir`), rendered, with the full run record beside it.
- The approval queue: approve or deny, through `cold-weld queue approve|deny`, recording who decided.
- The audit log's latest lines and whether its hash chain verifies.
- Loopback only, a one-time login link, Host and Origin checks, a CSRF token on every form, no JavaScript, and a
  Content-Security-Policy that allows no script. Read-only unless started with `--who NAME`.
