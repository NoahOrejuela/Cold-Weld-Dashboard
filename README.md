# cold-weld-dash

A local web dashboard for [Cold Weld](https://github.com/NoahOrejuela/Cold-Weld). It is a separate program on
purpose: the harness stays small, and nothing here can change how Cold Weld decides or what it may do.

It shows what is waiting for you, what unattended mode did, each run's incident report, the approval queue, the
audit log and whether its hash chain verifies, storage against the ceiling, canary hits, and the state of your
Lebel decoys. Started with `--who NAME`, it can also approve or deny queued actions. It does that by running
Cold Weld's own `cold-weld queue approve|deny`, so every gate runs again and the audit log records the decision as
NAME (cold-weld-dash).

Standard-library Python 3.11+, no dependencies. Needs Cold Weld 0.22.2 or later in the same Python.

## Install and start

```
pip install ./cold-weld          # Cold Weld, from its repository, if it is not installed yet
pip install ./cold-weld-dash     # this repository

cd /where/you/run/cold-weld      # the folder with state/, operator/ and harness/
cold-weld-dash --who ana         # or with no --who, for a read-only view
```

It prints a login link. Open it once in a browser on the same machine; it sets a session cookie and stops working
for anyone else, so a link left in a terminal's scrollback is no use to anyone. Restart the dashboard for a new one.
Times on every page are UTC.

| Option | Default | |
|---|---|---|
| `--state`, `--operator`, `--harness` | `state`, `operator`, `harness` | the same folders you give `cold-weld` |
| `--storage-cap SIZE` | Cold Weld's own | pass it if you pass it to `cold-weld` |
| `--port` | 8765 | `0` picks a free port |
| `--host` | 127.0.0.1 | loopback addresses only (`::1` works too) |
| `--who NAME` | none: read-only | recorded on every approval and denial |

From another machine, use an SSH tunnel rather than exposing it:

```
ssh -L 8765:127.0.0.1:8765 you@cold-weld-host
```

## Pages

- **Overview.** Actions waiting for approval come first, then unattended mode (watching, paused or stopped by the
  STOP file; runs and automatic actions in the last hour), the audit chain, storage, decoys, recent runs and their
  verdicts, and canary hits as one line each ("app07 ran curl -H 'Authorization: Bearer svc-…'"). It refreshes
  every 30 seconds.
- **A run.** Its compact incident report, as `cold-weld ir` writes it, with the full run record below.
- **Queue.** Pending actions with their arguments, rule and time left; approve or deny each. Below them, what was
  decided recently, by whom, and what happened.
- **Audit log.** Its latest 200 lines and whether the hash chain verifies.

## Security

Cold Weld runs tools and holds incident data, so the dashboard is built as if a hostile page were open in the
same browser and hostile text were in every log line.

- **Loopback only.** It refuses any other address.
- **A one-time login link.** It sets an HttpOnly, SameSite=Strict session cookie. Every page needs that session.
- **Host check.** A request must name the dashboard's own address and port. That stops a hostile site reaching it
  through DNS rebinding.
- **Forms.** Every approve and deny needs the dashboard's own Origin and the session's CSRF token.
- **Read-only without `--who`.** No name, no decisions: the audit log must be able to say who decided.
- **Decisions go through Cold Weld.** The dashboard never writes Cold Weld's state. It runs `cold-weld queue
  approve|deny`, which re-runs every gate (temperament, scope, storage ceiling, STOP) and writes the audit line.
- **No JavaScript.** The Content-Security-Policy allows no script and nothing from another origin. Every value is
  HTML-escaped by default. The incident report's Markdown is escaped before it is converted, so log text cannot
  become markup.

## Not done yet

- One operator name per dashboard process; there are no per-user accounts. Start one per person if you need that,
  each on its own port; each keeps its own session.
- Use it on a machine only you log in to. Browsers send a cookie for 127.0.0.1 to every port on it, so if another
  local user ran a web server and you browsed to it, that server could receive your dashboard session. On a shared
  host, run Cold Weld and the dashboard under an account no one else uses, and reach it over the SSH tunnel.
- No live push: the overview refreshes every 30 seconds.
- Tested on Linux with Chromium. A form post from a browser that strips the Origin header is refused.

## Tests

```
python -m unittest discover -s tests
```

The tests run against a real Cold Weld state, with a queued action made by Cold Weld's own watcher, and approve it
through the real `cold-weld` command.

MIT licensed.
