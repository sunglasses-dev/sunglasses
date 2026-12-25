"""The paid view of a grade: the free document, plus a fix for each thing it names.

`build` takes the free grade document unchanged, a checked pack
(`packfile.Pack`) and, when the caller has them, the scan's findings, and returns
one document: every key of the free document exactly as it was, plus

  paid_format   1
  pack          {pack_version, signed_by}: which pack the texts came from
  check_fixes   one row per FAILED check: the check, its files and line numbers,
                how many files and lines are not listed, the pack row for that check
  findings_all  each distinct finding the grade counted, worst first, with its
                section, file, line when known, the pack row for its section and
                the framework references; at most MAX_FINDINGS, cut after the sort
  findings_not_shown  how many counted findings are not in that list
  guidance      one row per machine state that has a pack row

A key the pack has no row for is carried with `fix: null`; nothing is invented.
A finding is copied through an allow list of fields: only the names listed in
FINDING_FIELDS and its framework references go in, so a field the scan adds later
stays out until it is named here.

The result goes to `attest.sign_report`, which adds the signed attestation last.

No file, no network and no clock are touched here: the same inputs give the
same bytes.
"""
from __future__ import annotations

import copy
import re

from . import report_date, taxonomy

PAID_FORMAT = 1
FINDING_FIELDS = ("id", "name", "severity", "category", "section", "file", "line")
FILE_SECTIONS = ("agent_configs", "mcp_servers")
FRAMEWORKS = ("owasp_llm_top10", "mitre_atlas", "nist_ai")
MACHINE_KEYS = ("runtime_guard", "evidence")
MAX_FINDINGS = 1000


def _row(pack, key):
    """(key, row): the pack row for `key`, else its section's `_default`, else (None, None)."""
    row = pack.fixes.get(key)
    if row is not None:
        return key, row
    default = key.split(".", 1)[0] + "._default"
    row = pack.fixes.get(default)
    return (default, row) if row is not None else (None, None)


def _profile(category):
    """The pack's row suffix for a category: the taxonomy's profile code in lower case, which is the only
    spelling the pack loader takes."""
    code = getattr(taxonomy, "_CATEGORY_PROFILE", {}).get(category)
    return code.lower() if isinstance(code, str) and code else None


def _refs_from_taxonomy(entry):
    refs = []
    for framework in FRAMEWORKS:
        for item in (entry or {}).get(framework, []) or []:
            if isinstance(item, dict) and isinstance(item.get("id"), str) and isinstance(item.get("name"), str):
                from .grade import scan_text
                refs.append({"framework": framework, "id": scan_text(item["id"]), "name": scan_text(item["name"])})
    return refs


def _finding(raw, pack):
    out = {name: raw.get(name) for name in FINDING_FIELDS}
    section = out["section"]
    key = row = None
    if section in FILE_SECTIONS:
        profile = _profile(out["category"])
        key, row = _row(pack, f"{section}.{profile}") if profile else _row(pack, f"{section}._default")
    out["line"] = out["line"] if isinstance(out["line"], int) and not isinstance(out["line"], bool) else None
    out["file"] = _shown_file(out["file"])
    out["fix_key"] = key
    out["fix"] = copy.deepcopy(row)
    out["refs"] = _refs_from_taxonomy(raw.get("taxonomy"))
    return out


def _sort_key(finding):
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return (rank.get(finding["severity"], 9), str(finding["section"]), str(finding["file"] or ""),
            finding["line"] or 0, str(finding["id"]))


def _shown_file(name):
    """A file name in the grade's display-safe form. A name already in that form is left alone
    (the form is not idempotent: a second pass would double its backslashes); any other name is
    written through the grade's own function, so the set of characters it escapes is one set."""
    if not isinstance(name, str):
        return None
    from .grade import display_name
    shown = display_name(name)
    return name if shown == name.replace("\\", "\\\\") else shown


def build(free_doc: dict, pack, *, findings_all=None, findings_total=None) -> dict:
    """The paid document. `free_doc` and `findings_all` are not changed.

    `findings_all` is every distinct finding the grade counted; `findings_total` is the
    count the grade reports when the caller was handed fewer than that."""
    doc = copy.deepcopy(free_doc)
    for reserved in ("paid_format", "pack", "check_fixes", "note_fixes", "findings_all", "findings_not_shown",
                     "guidance", "attestation"):
        if reserved in doc:
            raise ValueError(f"the free document already has a {reserved!r} member")

    check_fixes = []
    for row in free_doc.get("checks", []):
        if row.get("state") != "fail":
            continue
        key = f"instructions_skills.{row['key']}"
        fix = pack.fixes.get(key)
        check_fixes.append({"key": row["key"], "name": row["name"], "files": copy.deepcopy(row["files"]),
                            "files_not_shown": row["files_not_shown"], "lines_not_shown": row["lines_not_shown"],
                            **({"lines_at_least": True} if row.get("lines_at_least") else {}),
                            "fix_key": key if fix is not None else None, "fix": copy.deepcopy(fix)})

    note_fixes = []
    for row in free_doc.get("checks", []):
        key = f"instructions_skills.note_{row['key']}"
        fix = pack.fixes.get(key)
        if row.get("notes") and fix is not None:      # a note with no row in the pack stays a free-view line
            note_fixes.append({"key": row["key"], "name": row["name"], "files": copy.deepcopy(row["notes"]),
                               "files_not_shown": row["notes_not_shown"], "lines_not_shown": row["note_lines_not_shown"],
                               **({"lines_at_least": True} if row.get("note_lines_at_least") else {}),
                               "fix_key": key, "fix": copy.deepcopy(fix)})

    listed = [_finding(f, pack) for f in (findings_all or []) if isinstance(f, dict)]
    listed.sort(key=_sort_key)
    findings = listed[:MAX_FINDINGS]                    # cut after the sort: the worst stay
    total = max(len(listed), findings_total if isinstance(findings_total, int) else 0)
    findings_not_shown = total - len(findings)

    guidance = []
    machine = free_doc.get("machine")
    if isinstance(machine, dict):
        for section in MACHINE_KEYS:
            state = (machine.get(section) or {}).get("state")
            fix = pack.fixes.get(f"{section}.{state}") if state else None
            if fix is not None:
                guidance.append({"section": section, "state": state, "fix_key": f"{section}.{state}",
                                 "fix": copy.deepcopy(fix)})

    doc.update({"paid_format": PAID_FORMAT,
                "pack": {"pack_version": pack.version, "signed_by": pack.signed_by},
                "check_fixes": check_fixes, "note_fixes": note_fixes, "findings_all": findings,
                "findings_not_shown": findings_not_shown, "guidance": guidance})
    return doc


_CONTROLISH = re.compile("[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]")


def _display_name(text):
    from .grade import display_name
    return display_name(text)


def _term_safe(text):
    """A file name as it is written to a terminal: unchanged when it holds no control or direction character,
    else in the grade's display form. The data keeps the name as the grade gave it."""
    return _display_name(text) if isinstance(text, str) and _CONTROLISH.search(text) else text


def _where(files):
    return "; ".join(f"{_term_safe(f['file'])} line {', '.join(str(n) for n in f['lines'])}" for f in files)


def _not_shown(item, noted=False):
    """The words for what a fix row cuts off, or nothing when it cuts nothing. A cut list always says its count. A note row never says "failed"."""
    files, lines = item["files_not_shown"], item["lines_not_shown"]
    parts = ([f"{files} more file(s)"] if files else []) + ([f"{'at least ' if item.get('lines_at_least') else ''}{lines} more line(s)"] if lines else [])
    if not parts and item.get("lines_at_least"):
        return "    The check noted at least these lines." if noted else "    At least these lines failed."          # a floor with nothing left to count still says it is a floor; the lines shown are what is known, not a comparison with the rest
    return ("    Not listed here: " + " and ".join(parts) + ".") if parts else None


def _fix_lines(fix, indent="    "):
    lines = [f"{indent}{fix['title']}", f"{indent}{fix['why']}"]
    lines += [f"{indent}{n}. {step}" for n, step in enumerate(fix["steps"], 1)]
    lines.append(f"{indent}Check: {fix['check']}")
    lines += _ref_lines(fix.get("refs", []), indent)
    return lines


_REF_LABELS = (("owasp_llm_top10", "OWASP"), ("mitre_atlas", "MITRE ATLAS"), ("nist_ai", ""))


def _ref_lines(refs, indent):
    """One short line: the ids only, grouped by framework. The names stay in the JSON report."""
    parts = []
    for framework, label in _REF_LABELS:
        ids = [r["id"] for r in refs if r["framework"] == framework]
        if ids:
            parts.append((label + ": " if label else "") + ", ".join(ids))
    return [f"{indent}References: " + "  |  ".join(parts)] if parts else []


def _fix_sections(doc: dict) -> list:
    lines = [f"Fix texts from pack {doc['pack']['pack_version']}", ""]
    if doc["check_fixes"] or doc["note_fixes"] or doc["findings_all"]:
        lines += ["In the commands below, FILE stands for each file named on the line above them, in turn.", ""]
    if doc["check_fixes"]:
        lines.append("Failed checks")
        for item in doc["check_fixes"]:
            where = _where(item["files"])
            lines.append(f"  {item['name']}: {where}" if where else f"  {item['name']}")
            if _not_shown(item):
                lines.append(_not_shown(item))
            lines += _fix_lines(item["fix"]) if item["fix"] else ["    No fix text in this pack for this check."]
        lines.append("")
    if doc["note_fixes"]:
        lines.append("Notes")
        for item in doc["note_fixes"]:
            where = _where(item["files"])
            moves = ("no letter until it is read" if str(item.get("fix_key", "")).endswith("note_fetch_and_run") and not doc["letter"]
                     else "the letter does not move")
            lines.append(f"  {item['name']} ({moves}): {where}")
            if _not_shown(item, noted=True):
                lines.append(_not_shown(item, noted=True))
            lines += _fix_lines(item["fix"])
        lines.append("")
    if doc["findings_all"]:
        lines.append("Findings")
        for item in doc["findings_all"]:
            at = (_term_safe(item["file"]) if item["file"] else "(no file named)") + (f" line {item['line']}" if item["line"] else "")
            lines.append(f"  [{item['severity']}] {item['name']}: {at}")
            if item["fix"]:
                lines += _fix_lines(item["fix"])
        if doc["findings_not_shown"]:
            lines.append(f"  {doc['findings_not_shown']} more finding(s) are counted in the grade and are not listed here.")
        lines.append("")
    if doc["guidance"]:
        lines.append("This machine")
        for item in doc["guidance"]:
            lines.append(f"  {item['section'].replace('_', ' ')}: {item['state']}")
            lines += _fix_lines(item["fix"])
        lines.append("")
    lines += _unfinished_checks(doc)
    if len(lines) == 2:
        lines += _nothing_selected(doc)
    else:
        lines += _left_without_text(doc)
    return lines


def _unfinished_files(row):
    undone = row.get("not_finished")
    return isinstance(undone, dict) and isinstance(undone.get("count"), int) and not isinstance(undone.get("count"), bool) and undone["count"] > 0


def _unfinished_checks(doc):
    """A check that did not finish on a file is not a pass for it: the page says which checks and which files, whether the check found
    something elsewhere (state fail) or nothing (state not_finished), so the letter's cap is not a mystery."""
    rows = [r for r in doc.get("checks", []) if isinstance(r, dict) and (r.get("state") == "not_finished" or _unfinished_files(r))]
    if not rows:
        return []
    lines = ["Checks that did not finish"]
    for row in rows:
        undone = row.get("not_finished") or {}
        files = undone.get("files") or []
        where = ", ".join(_term_safe(f) for f in files[:5]) if files else "on the whole run"
        more = undone.get("files_not_shown")
        lines.append(f"  {row['name']}: {where}" + (f" and {more} more file(s)" if isinstance(more, int) and more > 0 else ""))
    lines.append("  A check that did not finish on a file is not a pass for that file, and the letter stays capped until it finishes.")
    lines.append("")
    return lines


def _unrowed_notes(doc):
    with_row = {item["key"] for item in doc["note_fixes"]}
    return sum(1 for row in doc.get("checks", []) if row.get("notes") and row.get("key") not in with_row)


def _left_without_text(doc):
    """Said on a page that printed fixes: what the pack holds no text for, so a page of some fixes does not stand for all of them."""
    findings = sum(1 for item in doc["findings_all"] if not item["fix"])
    notes = _unrowed_notes(doc)
    checks = sum(1 for item in doc["check_fixes"] if not item["fix"])
    parts = ([f"{findings} finding(s)"] if findings else []) + ([f"{notes} note(s)"] if notes else []) + \
            ([f"{checks} failed check(s)"] if checks else [])
    if not parts:
        return []
    return ["Left without a fix text: " + " and ".join(parts) + " have none in this pack. They are counted in the grade.", ""]


def _nothing_selected(doc):
    """What to say when no fix text was selected: 'nothing needs one' only when that is the whole truth."""
    scanned = doc.get("scanned") or {}
    incomplete = any(scanned.get(k) for k in ("files_incomplete", "files_skipped", "links_left_out", "files_unreadable",
                                                "folders_not_entered", "not_graded"))
    incomplete = incomplete or bool((doc.get("coverage") or {}).get("not_checked"))
    unrowed_notes = _unrowed_notes(doc)
    if not incomplete and not unrowed_notes:
        return ["Nothing in this run needs a fix text.", ""]
    why = []
    if incomplete:
        why.append("the scan did not cover everything (see the coverage lines above)")
    if unrowed_notes:
        why.append(f"{unrowed_notes} note(s) have no fix text in this pack")
    return ["No fix text was selected for this run. That does not mean nothing needs attention: " + "; ".join(why) + ".", ""]


# The heading the free page puts before the limits (the new one first); the fix texts go right above it.
_LIMITS_HEADINGS = ("\nWhat this report does not cover\n", "\nKnown limits\n")


def date_statement(doc: dict) -> str:
    """The one sentence about when this was graded, the same one the grade, the badge and the signed document carry."""
    return report_date.statement_for(doc)


_STATEMENT_LINE = re.compile(r"^Result of an automated scan on \S+ UTC\.", re.M)


def render_text(doc: dict, free_text: str = None) -> str:
    """Plain lines for the terminal. File names, line numbers and the pack's own
    texts only; no text from a scanned file. With `free_text` (the free grade's own
    text) the buyer reads one page: the free view, the fix texts placed before its
    limits."""
    fixes = "\n".join(_fix_sections(doc)) + "\n"
    said = date_statement(doc)
    if free_text is not None:
        free_text = _STATEMENT_LINE.sub(lambda m: said, free_text, count=1)
        for marker in _LIMITS_HEADINGS:
            at = free_text.find(marker)
            if at >= 0:
                return free_text[:at + 1] + fixes + free_text[at + 1:]
        return free_text + "\n" + fixes
    lines = [f"Report Card, paid view. {said}", f"Letter {doc['letter']}." if doc["letter"] else "No letter: look first."]
    lines.append("")
    lines += _fix_sections(doc)
    limits = list(doc.get("known_limits", []))
    top = []
    for start in ("The checks read orders in English and in known forms.", "The checks read an order sentence by sentence"):
        if limits and limits[0].startswith(start):
            top.append(limits.pop(0))
    if top:
        lines += top + [""]
    lines += ["What this report does not cover"] + [f"  - {t}" for t in limits]
    return "\n".join(lines) + "\n"
