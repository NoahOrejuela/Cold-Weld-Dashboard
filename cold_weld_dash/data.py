"""Read-only views of a Cold Weld installation, through Cold Weld's own code where it has one.

Nothing here writes to Cold Weld's state, beyond the empty folders Cold Weld's own readers create and its hourly
storage-size cache. Decisions on queued actions go through the `cold-weld` command
(see server.decide), so every gate and audit line stays Cold Weld's.
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from cold_weld import bench, ir, storage, unattended, util

LIFECYCLE = {"up": "up", "rearm": "up", "down": "down", "autoscuttle": "scuttled", "error": "error"}


@dataclass
class Paths:
    state: Path
    operator: Path
    harness: Path
    storage_cap: str | None = None


def _tail_lines(path: Path, n: int, max_bytes: int = 1 << 20) -> list[str]:
    """The last n lines of a file, reading at most its last megabyte (audit logs and telemetry grow)."""
    if n <= 0:
        return []
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.seek(max(0, f.tell() - max_bytes))
            data = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    lines = data.splitlines()
    return lines[1 if size else 0:][-n:]  # a cut first line is a partial line


def _json(line: str) -> dict:
    with contextlib.suppress(ValueError):
        rec = json.loads(line)
        if isinstance(rec, dict):
            return rec
    return {}


def runs(p: Paths, limit: int = 25) -> list[dict]:
    """The latest runs, newest first, from their JSON twins."""
    out = []
    for twin in sorted((p.state / "runs").glob("*.json"), reverse=True)[:limit]:
        rec = _json(twin.read_text(encoding="utf-8", errors="replace")) if twin.is_file() else {}
        if not rec.get("stamp"):
            continue
        out.append({"id": twin.stem, "stamp": rec["stamp"], "temperament": rec.get("temperament", "?"),
                    "verdict": bench.stated_verdict(rec.get("report", "")) or "none",
                    "task": _clip((rec.get("task") or "").strip().splitlines()[0] if rec.get("task") else "", 140),
                    "queued": rec.get("queued", 0), "tool_errors": rec.get("tool_errors", 0),
                    "error": rec.get("error", ""), "findings": len(rec.get("findings", [])),
                    "dropped": rec.get("dropped", 0)})
    return out


def run_id_ok(p: Paths, run_id: str) -> bool:
    """A run id from a URL names a twin in state/runs, and nothing else."""
    return run_id.replace("-", "").replace("T", "").replace("Z", "").isalnum() and \
        (p.state / "runs" / f"{run_id}.json").is_file()


def report(p: Paths, run_id: str) -> tuple[str, str]:
    """(the compact IR, the full run record) for one run."""
    record = p.state / "runs" / f"{run_id}.md"
    try:
        text = ir.generate(p.state, p.operator, str(p.state / "runs" / f"{run_id}.json"))
    except ValueError as exc:
        text = f"(no incident report: {exc})"
    return text, record.read_text(encoding="utf-8", errors="replace") if record.is_file() else ""


def queue(p: Paths) -> tuple[list[dict], list[dict]]:
    """(pending actions, the 20 most recently decided), each with minutes left or when it was decided."""
    now, pending, decided = time.time(), [], []
    for q in unattended.queue_list(p.state):
        if not q.get("id"):
            continue  # not a queue entry Cold Weld wrote
        if q.get("status") == "pending" and q.get("expires", 0) > now:
            pending.append({**q, "minutes_left": int((q["expires"] - now) // 60)})
        elif q.get("status") == "pending":
            decided.append({**q, "status": "expired", "decided": "",
                            "note": "expired unapproved; Cold Weld records it on its next watch pass"})
        else:
            decided.append(q)
    decided.sort(key=lambda q: str(q.get("decided", "")), reverse=True)
    return pending, decided[:20]


def pending_ids(p: Paths) -> set[str]:
    return {q["id"] for q in queue(p)[0]}


_VERIFIED: dict = {}  # audit path -> (the audit files' sizes and times, the verification)


def _verify(path: Path) -> tuple:
    """util.verify_audit, again only when the log or a rotated archive changed: it reads the whole chain, and the
    overview refreshes every 30 seconds."""
    files = [path, *storage.rotated_audit_files(path)]
    key = tuple((str(f), s.st_size, s.st_mtime_ns) for f in files if (s := _stat(f)))
    hit = _VERIFIED.get(str(path))
    if hit and hit[0] == key:
        return hit[1]
    result = util.verify_audit(path)
    _VERIFIED[str(path)] = (key, result)
    return result


def _stat(path: Path):
    with contextlib.suppress(OSError):
        return path.stat()
    return None


def audit(p: Paths, n: int = 200) -> tuple[dict, list[dict]]:
    """(the chain's verification, its last n lines, newest first)."""
    ok, msg, head = _verify(p.state / "audit.jsonl")
    lines = [_json(line) for line in _tail_lines(p.state / "audit.jsonl", n)]
    return {"ok": ok, "message": msg, "head": head}, [r for r in reversed(lines) if r]


def watcher(p: Paths) -> dict:
    """Unattended mode: stopped, paused, and what it did in the last hour."""
    st = unattended.State(p.state)
    led, now = {}, time.time()
    with contextlib.suppress(OSError, ValueError):
        led = json.loads(st.ledger_path.read_text())
    hour = lambda key: sum(1 for t in led.get(key, []) if now - t < 3600)  # noqa: E731
    return {"stopped": st.stop.exists(), "paused_until": led.get("paused_until", 0) if
            led.get("paused_until", 0) > now else 0, "runs_hour": hour("runs"), "auto_hour": hour("auto"),
            "undo_pending": len(led.get("undo", [])), "inbox": len(list(st.inbox.glob("*.json"))) if
            st.inbox.is_dir() else 0, "failed": len(list(st.failed.glob("*.json"))) if st.failed.is_dir() else 0}


def store(p: Paths) -> dict:
    policy = storage.load_policy(p.operator, p.storage_cap)
    use = storage.measure(policy, p.operator, p.state, p.harness)
    return {"used": storage.human(use.total), "cap": storage.human(policy.cap),
            "percent": round(use.percent(policy.cap), 1), "telemetry": storage.human(use.telemetry)}


def _clip(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n - 1].rsplit(" ", 1)[0] + "…"


def _field(line: str, name: str) -> str:
    """One string field from a JSON line the hit log cut at 300 characters (so it may not parse)."""
    m = re.search(rf'"{name}":\s*"((?:[^"\\]|\\.)*)"', line)
    return m.group(1) if m else ""


def what_happened(line: str) -> str:
    """A hit's line, as one sentence: a Lebel telemetry event, a command, or the line itself."""
    if line.lstrip().startswith("{") and (decoy := _field(line, "decoy")):
        event, src = _field(line, "event") or "event", _field(line, "src")
        request = " ".join(x for x in (_field(line, "method"), _field(line, "path")) if x)
        return f"{event}{' from ' + src if src not in ('', '-') else ''} on {decoy}" + (f": {request}" if request else "")
    if cmd := re.search(r'\bargv="(.*)"?\s*$', line):
        host = line.split()[1] if len(line.split()) > 1 else "?"
        return f"{host} ran {cmd.group(1).rstrip(chr(34))}"
    return line


def canary_hits(p: Paths, n: int = 8) -> list[dict]:
    hits = [r for r in reversed([_json(line) for line in _tail_lines(p.state / "canary-hits.jsonl", n)]) if r]
    return [{**h, "what": _clip(what_happened(str(h.get("line", ""))), 160)} for h in hits]


def decoys(p: Paths) -> list[dict]:
    """Each Lebel decoy's last lifecycle state and its touches since, from the telemetry storage.toml lists."""
    seen: dict[tuple, dict] = {}
    for name in storage.load_policy(p.operator, p.storage_cap).telemetry:
        for rec in map(_json, _tail_lines(p.operator / name, 5000)):
            if not rec.get("decoy"):
                continue
            d = seen.setdefault((rec.get("hive"), rec["decoy"]), {
                "hive": rec.get("hive", "?"), "decoy": rec["decoy"], "kind": rec.get("kind", "?"),
                "port": rec.get("port", "?"), "state": "?", "since": "", "touches": 0, "last_touch": "",
                "sources": set()})
            if rec.get("event") in LIFECYCLE:
                d.update(state=LIFECYCLE[rec["event"]], since=rec.get("ts", ""))
                if rec["event"] in ("up", "rearm"):
                    d.update(touches=0, sources=set())
            elif rec.get("src") not in (None, "", "-"):
                d["touches"] += 1
                d["last_touch"] = rec.get("ts", "")
                d["sources"].add(str(rec["src"]))
    return [{**d, "sources": sorted(d["sources"])} for d in seen.values()]
