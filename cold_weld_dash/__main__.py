"""cold-weld-dash [--state state] [--operator operator] [--harness harness] [--port 8765] [--who NAME]

Serves a dashboard for a Cold Weld installation on this machine. Run it from the folder you run `cold-weld` in.
It prints a one-time login link. Without --who it is read-only; with it, queued actions can be approved or denied
and the audit log records NAME (cold-weld-dash) as the one who decided.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from . import MIN_COLD_WELD, __version__


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cold-weld-dash", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", default="state", type=Path, help="Cold Weld's state folder (default: ./state)")
    ap.add_argument("--operator", default="operator", type=Path, help="Cold Weld's operator folder")
    ap.add_argument("--harness", default="harness", type=Path, help="Cold Weld's harness folder")
    ap.add_argument("--storage-cap", metavar="SIZE", help="the same ceiling you give cold-weld, if you give one")
    ap.add_argument("--host", default="127.0.0.1", help="a loopback address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765, help="default 8765; 0 picks a free one")
    ap.add_argument("--who", default="", help="your name, recorded on every approval and denial; omit for read-only")
    ap.add_argument("--version", action="version", version=f"cold-weld-dash {__version__}")
    a = ap.parse_args(argv)
    try:
        import cold_weld
    except ImportError:
        print("cold-weld-dash: Cold Weld is not installed in this Python. Install it first, from its repository: "
              "pip install ./cold-weld", file=sys.stderr)
        return 2
    have = tuple(int(x) for x in re.findall(r"\d+", cold_weld.__version__)[:3])  # "0.23.0rc1" too
    if have < MIN_COLD_WELD:
        print(f"cold-weld-dash: needs Cold Weld {'.'.join(map(str, MIN_COLD_WELD))} or later; this is "
              f"{cold_weld.__version__}", file=sys.stderr)
        return 2
    if not a.state.is_dir() and not a.operator.is_dir():  # neither: not where cold-weld runs
        print(f"cold-weld-dash: no Cold Weld folders here ({a.state.resolve()}, {a.operator.resolve()}): run it "
              "where you run cold-weld, or pass --state and --operator", file=sys.stderr)
        return 2
    from .data import Paths
    from .server import Dash
    try:
        dash = Dash(Paths(a.state, a.operator, a.harness, a.storage_cap), who=a.who, host=a.host, port=a.port)
    except (ValueError, OSError) as exc:
        print(f"cold-weld-dash: {exc}", file=sys.stderr)
        return 2
    print(f"cold-weld-dash {__version__}: {'approving as ' + dash.who if dash.who else 'read-only'}; "
          f"reading {a.state.resolve()}")
    print(f"Open (works once): {dash.login_url()}", flush=True)
    try:
        dash.httpd.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        dash.httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
