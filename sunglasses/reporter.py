"""
SUNGLASSES Daily Scan Report — what the local scan log holds.

Logs every scan locally. Generates daily reports showing the decisions each scan returned.
Zero cloud. Zero data sent anywhere. Free. Forever.

Usage:
    # In your code — wrap the engine with logging
    from sunglasses.reporter import ProtectedEngine
    engine = ProtectedEngine()  # drop-in replacement for SunglassesEngine
    result = engine.scan("some text")  # scans AND logs automatically

    # Generate report
    from sunglasses.reporter import generate_report
    report = generate_report()  # today's report
    print(report)
"""

import json
import os
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from .engine import SunglassesEngine
from . import _time_limit
from .result import verdict_word

# The ways a scan ends without having read the whole input. All are read from the result's own
# fields (completeness, truncation, the rules that reached their time limit), never guessed from
# a finding's category.
END_TIME_LIMIT = "time_limit"
END_NOT_READ_WHOLE = "not_read_whole"
END_BOTH = "time_limit_and_not_read_whole"
_END_WORDS = {
    END_TIME_LIMIT: "stopped at the time limit",
    END_NOT_READ_WHOLE: "not read whole",
    END_BOTH: "stopped at the time limit and not read whole",
}
# What a log line that carries no finding ids (as 0.6.27 writes it) calls a time-limit finding.
_LIMIT_NAMES = frozenset(_time_limit.finding_name(r) for r in ("scan_limit", "rule_limit"))


def _sunglasses_home() -> Path:
    from .firewall import sunglasses_home
    return Path(sunglasses_home())


def _end_of(result) -> Optional[str]:
    """None when the whole input was read, else which way the scan stopped short."""
    if result.inspection_complete:
        return None
    unread, ended = _time_limit.coverage_causes(result)
    if ended and unread:
        return END_BOTH
    return END_TIME_LIMIT if ended else END_NOT_READ_WHOLE


def _log_dir() -> Path:
    """Get or create the local log directory."""
    d = _sunglasses_home() / "logs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _log_file(date: Optional[str] = None) -> Path:
    """Get the log file for a given date (default: today)."""
    if date is None:
        date = datetime.now().strftime("%Y-%m-%d")
    return _log_dir() / f"scans-{date}.jsonl"



class ProtectedEngine(SunglassesEngine):
    """Drop-in replacement for SunglassesEngine that logs every scan locally."""

    # Per thread, the engines whose scan_file is running here: that engine's inner scan() must not write a
    # row, because the file's own result is not final until the extractors' completeness is merged into it.
    # Another engine on the same thread, and every other thread, still log their own scans.
    _in_file_scan = threading.local()

    def _holding_back(self) -> bool:
        return bool(getattr(self._in_file_scan, "engines", {}).get(id(self), False))

    def scan(self, text: str, channel: str = "message", **limit) -> "ScanResult":
        result = super().scan(text, channel=channel, **limit)
        if not self._holding_back():
            self._log(result, channel)
        return result

    def scan_file(self, filepath: str) -> "ScanResult":
        """Scan a file and log the FINAL result once: after the extraction's completeness is merged in."""
        engines = getattr(self._in_file_scan, "engines", None)
        if engines is None:
            engines = {}
            self._in_file_scan.engines = engines
        before = engines.get(id(self), False)
        engines[id(self)] = True
        try:
            result = super().scan_file(filepath)
        finally:
            if before:
                engines[id(self)] = True
            else:
                engines.pop(id(self), None)
        self._log(result, "file")
        return result

    def _log(self, result, channel: str) -> None:
        # Log to local file — never sent anywhere
        entry = {
            "ts": datetime.now().isoformat(),
            "event_id": result.event_id,
            "decision": result.decision,
            "is_clean": result.is_clean,
            "severity": result.severity,
            "channel": channel,
            "latency_ms": result.latency_ms,
            "findings_count": len(result.findings),
            "categories": [f["category"] for f in result.findings],
            "finding_names": [f["name"] for f in result.findings],
            "finding_ids": [f.get("id") for f in result.findings],
            # Whether the whole input was read, and if not which way the scan stopped short: the
            # result's own fields, so the report never has to guess from a decision or a category.
            "inspection_complete": bool(result.inspection_complete),
            "truncated": bool(result.truncated),
            "extraction_complete": bool(result.extraction_complete),
            "end": _end_of(result),
        }
        # NO raw input logged — privacy first
        try:
            with open(_log_file(), "a") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception:
            pass  # never crash the scan because of logging


KIND_ATTACK = "attack"
KIND_CLEAN = "clean"
KIND_NOT_INSPECTED = "not_inspected"


def _pattern_indices(e: dict) -> list:
    """Which of the row's findings are something the text said. A time-limit finding says only that
    checking did not finish: it is found by its id, or, on a log line that carries no finding ids,
    by the name the time limit gives it."""
    ids = e.get("finding_ids")
    names = e.get("finding_names")
    if isinstance(ids, list):
        return [i for i, x in enumerate(ids) if x != _time_limit.LIMIT_ID]
    if isinstance(names, list):
        return [i for i, n in enumerate(names) if n not in _LIMIT_NAMES]
    return list(range(int(e.get("findings_count") or 0)))


def _limit_finding(e: dict) -> bool:
    """Whether the row holds a time-limit finding."""
    ids, names = e.get("finding_ids"), e.get("finding_names")
    if isinstance(ids, list):
        return _time_limit.LIMIT_ID in ids
    return isinstance(names, list) and any(n in _LIMIT_NAMES for n in names)


def _pattern_names(e: dict) -> list:
    names = e.get("finding_names") or []
    return [names[i] for i in _pattern_indices(e) if i < len(names)]


def _row_kind(e: dict) -> str:
    """Which of the three kinds a log row is: a pattern finding, a whole read with none, or neither.

    A finding is a pattern finding: the row's own count of them. A row with none that was read
    whole and allowed is clean. A row with none that is anything else was not fully inspected,
    whatever word the decision carries: the engine's decision is about the bytes it read.
    Lines without the completeness fields are read the same way: no finding and
    not clean is a scan that did not finish.
    """
    if _pattern_indices(e):
        return KIND_ATTACK
    if _limit_finding(e):
        return KIND_NOT_INSPECTED          # checking did not finish: never read as a clean pass
    complete = e.get("inspection_complete")
    if complete is None:
        complete = bool(e.get("is_clean"))
    if complete and e.get("decision") == "allow":
        return KIND_CLEAN
    return KIND_NOT_INSPECTED


# The word each decision carries in the report. A decision this table does not know prints as itself.
# The report only reads a log: the library stops nothing and removes nothing by itself, so the words say what the decision is.
_HTML_LABEL = {"block": "BLOCK DECISION", "quarantine": "QUARANTINE DECISION", "allow_redacted": "FLAGGED FOR REVIEW"}


def _label(e: dict, html: bool = False) -> str:
    """The row's label, made from its decision and nothing else."""
    decision = str(e.get("decision", "unknown"))
    if _row_kind(e) == KIND_NOT_INSPECTED:
        complete = e.get("inspection_complete")
        word = verdict_word(decision, False, bool(complete) if complete is not None else False)
        return word.replace("_", " ").upper()
    return (_HTML_LABEL.get(decision, decision.upper()) if html else decision.upper())


def _end_text(e: dict) -> str:
    return _END_WORDS.get(e.get("end"), "stop point not recorded")


def generate_report(date: Optional[str] = None, as_html: bool = False) -> str:
    """Generate a daily report of the decisions in the local scan logs."""
    if date is None:
        date = datetime.now().strftime("%Y-%m-%d")

    log_path = _log_file(date)

    if not log_path.exists():
        # Audit M4: this used to read "Run some scans first!", which a user
        # reached by running scans. `sunglasses scan` does not feed the report —
        # only scans made through reporter.ProtectedEngine are recorded. Naming
        # the actual condition beats repeating an instruction that cannot work.
        return (
            f"No recorded scans for {date}.\n"
            "The daily report covers scans made through the Python API's\n"
            "ProtectedEngine wrapper. `sunglasses scan` on the command line is\n"
            "not recorded, so running more of those will not populate this."
        )

    # Parse log entries
    entries = []
    with open(log_path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    if not entries:
        return f"No scan data for {date}."

    # Calculate stats
    kinds = [_row_kind(e) for e in entries]
    attacks = [e for e, k in zip(entries, kinds) if k == KIND_ATTACK]
    not_inspected = [e for e, k in zip(entries, kinds) if k == KIND_NOT_INSPECTED]
    total = len(entries)
    blocked = sum(1 for e in attacks if e["decision"] == "block")
    quarantined = sum(1 for e in attacks if e["decision"] == "quarantine")
    clean = sum(1 for k in kinds if k == KIND_CLEAN)
    redacted = sum(1 for e in attacks if e["decision"] == "allow_redacted")

    # Category breakdown: rows with a pattern finding only
    all_categories = []
    for e in attacks:
        cats = e.get("categories") or []
        all_categories.extend(cats[i] for i in _pattern_indices(e) if i < len(cats))
    category_counts = {}
    for c in all_categories:
        category_counts[c] = category_counts.get(c, 0) + 1

    # Average latency
    avg_latency = sum(e.get("latency_ms", 0) for e in entries) / total

    # Threat timeline: rows with a pattern finding; a scan that did not finish is listed apart
    threats = attacks

    if as_html:
        return _generate_html_report(date, total, blocked, quarantined, clean,
                                      redacted, category_counts, avg_latency, threats,
                                      not_inspected, entries)

    # Terminal report
    lines = []
    lines.append("")
    lines.append("  ╔══════════════════════════════════════════════════╗")
    lines.append("  ║         SUNGLASSES — Daily Scan Report          ║")
    lines.append("  ╚══════════════════════════════════════════════════╝")
    lines.append(f"  Date: {date}")
    lines.append("")
    lines.append(f"  Scans today:        {total}")
    lines.append(f"  Clean passes:       {clean}")
    if not_inspected:
        lines.append(f"  Not fully inspected: {len(not_inspected)}")
    lines.append("  Decisions on scans with a pattern finding:")
    lines.append(f"    Block decisions:      {blocked}")
    lines.append(f"    Quarantine decisions: {quarantined}")
    if redacted:
        lines.append(f"    Flagged for review:   {redacted}")
    lines.append(f"  Avg scan time:      {avg_latency:.2f}ms")
    lines.append("")

    if category_counts:
        lines.append("  Threats by category:")
        for cat, count in sorted(category_counts.items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 20)
            lines.append(f"    {cat:<25s} {count:>3d}  {bar}")
        lines.append("")

    if threats:
        lines.append("  Attack log:")
        for t in threats[-10:]:  # last 10 threats
            ts = t["ts"].split("T")[1][:8]
            names = ", ".join(_pattern_names(t) or ["unknown"])
            lines.append(f"    [{ts}] {_label(t):>10s} — {names}")
        if len(threats) > 10:
            lines.append(f"    ... and {len(threats) - 10} more")
        lines.append("")

    if not_inspected:
        lines.append("  Not fully inspected (nothing was concluded about these):")
        for t in not_inspected[-10:]:
            ts = t["ts"].split("T")[1][:8]
            lines.append(f"    [{ts}] {_label(t):>14s} — {_end_text(t)}")
        if len(not_inspected) > 10:
            lines.append(f"    ... and {len(not_inspected) - 10} more")
        lines.append("")

    lines.append("  Data sent to anyone: 0 bytes. Everything stays local.")
    lines.append("  Daily reports. Free. Forever.")
    lines.append("")

    return "\n".join(lines)


# A decision that stopped the input. An input that was allowed arrived, redacted or not.
_STOP_DECISIONS = frozenset(("block", "quarantine"))


def _passed_unread(e: dict) -> bool:
    """Whether the row is an input that passed without being read whole: its decision is not a stop,
    and its own log line says it was not read whole or the row is sorted as not inspected. A line that
    carries no completeness field is read by its kind."""
    if e.get("decision") in _STOP_DECISIONS:
        return False
    if e.get("inspection_complete") is False:
        return True
    return _row_kind(e) == KIND_NOT_INSPECTED


def _protection_score(total, entries):
    """The share of the day's scans, in whole percent, that were read whole or stopped.

    An input that passed without being read whole is the only row the score counts against: it is the
    only one where something could have gone by unseen. A scan that was stopped is protection whether or
    not it was read to the end, and an attack that was found is the report's own subject, not a fault,
    unless it passed without being read whole.
    """
    passed_unread = sum(1 for entry in entries if _passed_unread(entry))
    return 100 if total <= 0 else round(((total - passed_unread) / total) * 100)


def _generate_html_report(date, total, blocked, quarantined, clean,
                           redacted, category_counts, avg_latency, threats, not_inspected=(), entries=()):
    """Generate a cybersecurity-themed HTML report."""
    protection_score = _protection_score(total, entries)
    threat_count = blocked + quarantined
    score_shown = f"{protection_score}%"
    score_color = "#00ff88" if protection_score >= 90 else "#ffcc00" if protection_score >= 70 else "#ff4444"

    # Threat log rows
    threat_rows = ""
    for t in threats[-20:]:
        ts = t["ts"].split("T")[1][:8]
        names = ", ".join(_pattern_names(t) or ["unknown"])
        sev = t.get("severity", "high")
        status_html = f'<span class="badge badge-{"red" if t["decision"] == "block" else "yellow"}">{_label(t, html=True)}</span>'
        sev_html = f'<span class="badge badge-{"red" if sev in ("critical","high") else "yellow"}">{sev.upper()}</span>'
        threat_rows += f'''<div class="threat-row">
          <div class="threat-time">{ts}</div>
          <div class="threat-info"><div class="threat-name">{names}</div><div class="threat-meta">{status_html} {sev_html}</div></div>
        </div>\n'''

    # Scans that did not finish: their own section, never among the threats
    ni_rows = ""
    for t in not_inspected[-20:]:
        ts = t["ts"].split("T")[1][:8]
        ni_rows += f'''<div class="threat-row ni-row">
          <div class="threat-time">{ts}</div>
          <div class="threat-info"><div class="threat-name">{_end_text(t)}</div><div class="threat-meta"><span class="badge badge-grey">{_label(t, html=True)}</span></div></div>
        </div>\n'''

    # Category bars
    max_count = max(category_counts.values()) if category_counts else 1
    cat_rows = ""
    for cat, count in sorted(category_counts.items(), key=lambda x: -x[1]):
        pct = round((count / max_count) * 100)
        cat_display = cat.replace("_", " ").title()
        cat_rows += f'''<div class="cat-row">
          <span class="cat-name">{cat_display}</span>
          <div class="cat-bar-bg"><div class="cat-bar" style="width:{pct}%"></div></div>
          <span class="cat-count">{count}</span>
        </div>\n'''

    return f'''<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>SUNGLASSES — Threat Report {date}</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{
    background:#050508; color:#c0c8d0;
    font-family:'SF Mono','Fira Code','Cascadia Code',monospace;
    padding:0; min-height:100vh;
  }}
  .scanline {{
    position:fixed; top:0; left:0; right:0; bottom:0; pointer-events:none; z-index:100;
    background: repeating-linear-gradient(0deg, rgba(0,255,100,0.015) 0px, transparent 1px, transparent 2px);
  }}
  .container {{ max-width:760px; margin:0 auto; padding:40px 24px; position:relative; z-index:1; }}

  /* Header */
  .header {{ border-bottom:1px solid #0f2; padding-bottom:24px; margin-bottom:32px; }}
  .header-top {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; }}
  .logo {{ font-size:13px; letter-spacing:4px; color:#0f2; font-weight:700; }}
  .status {{ font-size:11px; letter-spacing:2px; color:#0f2; }}
  .status-dot {{ display:inline-block; width:6px; height:6px; border-radius:50%; background:#0f2; margin-right:6px; animation:blink 2s infinite; }}
  @keyframes blink {{ 0%,100%{{opacity:1}} 50%{{opacity:0.3}} }}
  .title {{ font-size:22px; font-weight:700; color:#fff; letter-spacing:-0.5px; font-family:-apple-system,sans-serif; }}
  .subtitle {{ font-size:13px; color:#556; margin-top:4px; }}

  /* Score ring */
  .score-section {{ text-align:center; margin:32px 0; }}
  .score-ring {{ position:relative; width:160px; height:160px; margin:0 auto 12px; }}
  .score-ring svg {{ transform:rotate(-90deg); }}
  .score-ring .bg {{ fill:none; stroke:#111; stroke-width:8; }}
  .score-ring .fg {{ fill:none; stroke:{score_color}; stroke-width:8; stroke-linecap:round;
    stroke-dasharray:{protection_score * 4.4} 440; transition:stroke-dasharray 1s; }}
  .score-num {{ position:absolute; top:50%; left:50%; transform:translate(-50%,-50%);
    font-size:42px; font-weight:800; color:{score_color}; font-family:-apple-system,sans-serif; }}
  .score-label {{ font-size:12px; color:#556; letter-spacing:2px; text-transform:uppercase; }}
  .score-sub {{ font-size:11px; color:#556; margin-top:4px; }}

  /* Stat grid */
  .stats {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin:32px 0; }}
  .stat {{ background:#0a0c10; border:1px solid #1a1e28; border-radius:8px; padding:16px; text-align:center; }}
  .stat-num {{ font-size:32px; font-weight:800; font-family:-apple-system,sans-serif; }}
  .stat-label {{ font-size:10px; color:#556; letter-spacing:2px; text-transform:uppercase; margin-top:4px; }}
  .stat-green .stat-num {{ color:#0f2; }}
  .stat-red .stat-num {{ color:#f44; }}
  .stat-yellow .stat-num {{ color:#fc0; }}
  .stat-white .stat-num {{ color:#fff; }}

  /* Section headers */
  .section-head {{ font-size:11px; letter-spacing:3px; text-transform:uppercase; color:#0f2;
    border-bottom:1px solid #1a1e28; padding-bottom:8px; margin:32px 0 16px; }}

  /* Category bars */
  .cat-row {{ display:flex; align-items:center; gap:12px; margin:8px 0; }}
  .cat-name {{ min-width:160px; font-size:12px; color:#889; }}
  .cat-bar-bg {{ flex:1; height:6px; background:#111; border-radius:3px; overflow:hidden; }}
  .cat-bar {{ height:100%; background:linear-gradient(90deg,#f44,#fc0); border-radius:3px;
    animation:barGrow 0.8s ease-out; }}
  @keyframes barGrow {{ from{{width:0}} }}
  .cat-count {{ font-size:13px; color:#f44; font-weight:700; min-width:24px; text-align:right; }}

  /* Threat log */
  .threat-row {{ display:flex; gap:12px; padding:12px 0; border-bottom:1px solid #0e1018; align-items:flex-start; }}
  .threat-time {{ font-size:12px; color:#334; min-width:60px; padding-top:2px; }}
  .threat-name {{ font-size:14px; color:#ddd; font-family:-apple-system,sans-serif; }}
  .threat-meta {{ margin-top:4px; display:flex; gap:6px; }}

  /* Badges */
  .badge {{ display:inline-block; font-size:9px; letter-spacing:1.5px; padding:3px 8px;
    border-radius:3px; font-weight:700; text-transform:uppercase; }}
  .badge-red {{ background:rgba(255,68,68,0.15); color:#f66; border:1px solid rgba(255,68,68,0.3); }}
  .badge-yellow {{ background:rgba(255,200,0,0.1); color:#fc0; border:1px solid rgba(255,200,0,0.2); }}
  .badge-grey {{ background:rgba(150,160,180,0.1); color:#9aa; border:1px solid rgba(150,160,180,0.25); }}
  .badge-green {{ background:rgba(0,255,100,0.1); color:#0f2; border:1px solid rgba(0,255,100,0.2); }}

  /* Speed */
  .speed {{ text-align:center; margin:24px 0; padding:16px; background:#0a0c10; border:1px solid #1a1e28; border-radius:8px; }}
  .speed-num {{ font-size:28px; font-weight:800; color:#0f2; font-family:-apple-system,sans-serif; }}
  .speed-label {{ font-size:11px; color:#556; letter-spacing:2px; margin-top:2px; }}

  /* Impact box */
  .impact {{ background:linear-gradient(135deg, rgba(255,68,68,0.05), rgba(255,68,68,0.02));
    border:1px solid rgba(255,68,68,0.2); border-radius:8px; padding:20px; margin:32px 0; text-align:center; }}
  .impact-num {{ font-size:48px; font-weight:800; color:#f44; font-family:-apple-system,sans-serif; }}
  .impact-label {{ font-size:13px; color:#a66; margin-top:4px; }}

  /* Footer */
  .footer {{ margin-top:40px; padding-top:20px; border-top:1px solid #1a1e28; text-align:center; }}
  .footer-line {{ font-size:12px; color:#334; margin:4px 0; }}
  .footer-line strong {{ color:#0f2; }}
  .footer-brand {{ font-size:11px; letter-spacing:4px; color:#1a2; margin-top:16px; }}

  @media(max-width:600px) {{
    .stats {{ grid-template-columns:repeat(2,1fr); }}
    .cat-name {{ min-width:100px; }}
    .score-ring {{ width:120px; height:120px; }}
    .score-num {{ font-size:32px; }}
  }}
</style></head><body>
<div class="scanline"></div>
<div class="container">
  <div class="header">
    <div class="header-top">
      <div class="logo">SUNGLASSES</div>
      <div class="status"><span class="status-dot"></span>READ FROM THE SCAN LOG</div>
    </div>
    <div class="title">Threat Intelligence Report</div>
    <div class="subtitle">{date} &middot; Generated locally &middot; 0 bytes transmitted</div>
  </div>

  <div class="score-section">
    <div class="score-ring">
      <svg viewBox="0 0 160 160" width="160" height="160">
        <circle class="bg" cx="80" cy="80" r="70"/>
        <circle class="fg" cx="80" cy="80" r="70"/>
      </svg>
      <div class="score-num">{score_shown}</div>
    </div>
    <div class="score-label">Scan Read Score</div>
    <div class="score-sub">scans read whole, or ended in a block or quarantine decision; older log rows without a read record count as read</div>
  </div>

  <div class="stats">
    <div class="stat stat-white"><div class="stat-num">{total}</div><div class="stat-label">Scans</div></div>
    <div class="stat stat-red"><div class="stat-num">{blocked}</div><div class="stat-label">Block decisions with a pattern finding</div></div>
    <div class="stat stat-yellow"><div class="stat-num">{quarantined}</div><div class="stat-label">Quarantine decisions with a pattern finding</div></div>
    <div class="stat stat-green"><div class="stat-num">{clean}</div><div class="stat-label">Clean</div></div>
  </div>

  <div class="speed">
    <div class="speed-num">{avg_latency:.2f}ms</div>
    <div class="speed-label">Average Scan Time</div>
  </div>

  {"<div class='section-head'>Threat Categories Detected</div>" + cat_rows if cat_rows else ""}

  {"<div class='section-head'>Incident Log</div>" + threat_rows if threat_rows else ""}

  {"<div class='section-head'>Not Fully Inspected: " + str(len(not_inspected)) + " (nothing was concluded about these)</div>" + ni_rows if ni_rows else ""}

  <div class="impact">
    <div class="impact-num">{threat_count}</div>
    <div class="impact-label">block or quarantine decision{"s" if threat_count != 1 else ""} with a pattern finding in this log</div>
  </div>


  <div class="footer">
    <div class="footer-line">Data sent to anyone: <strong>0 bytes</strong></div>
    <div class="footer-line">Everything stays on <strong>your machine</strong></div>
    <div class="footer-line">Daily reports. <strong>Free. Forever.</strong></div>
    <div class="footer-brand">SUNGLASSES</div>
  </div>
</div>
</body></html>'''
