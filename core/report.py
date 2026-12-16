# -*- coding: utf-8 -*-
"""Findings, the SOC L1 case shape, and the markdown report."""

import json
import re
from datetime import datetime

from . import config

SEV_ORDER = {"High": 3, "Medium": 2, "Low": 1, "Info": 0}

_ATTACK = None


def attack_map():
    """Technique ids and names live in config/attack.json, not in the code."""
    global _ATTACK
    if _ATTACK is None:
        try:
            _ATTACK = json.loads(config.read_text("config/attack.json") or "{}")
        except Exception as exc:
            print("[!] config/attack.json مش مقروء (%s) - هستخدم المفاتيح زي ما هي." % exc)
            _ATTACK = {}
    return _ATTACK


def attack_text(key):
    """'brute_force' -> 'T1110 Brute Force'. An unknown key is passed through as-is."""
    if not key:
        return ""
    entry = attack_map().get(key)
    if not isinstance(entry, dict):
        return key
    return ("%s %s" % (entry.get("id", ""), entry.get("name", ""))).strip()


def attack_key_for_id(technique_id):
    """'T1110' -> 'brute_force', so a source that already carries ATT&CK ids can be mapped back."""
    want = str(technique_id or "").strip().lower()
    if not want:
        return ""
    for key, entry in attack_map().items():
        if isinstance(entry, dict) and str(entry.get("id", "")).lower() == want:
            return key
    return ""


def attack_url(key):
    entry = attack_map().get(key)
    return entry.get("url", "") if isinstance(entry, dict) else ""


def now_stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def file_stamp():
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def human_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d B" % n) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def shorten(text, limit=600):
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def finding(severity, title, evidence="", why="", fix="", mitre="", event_ids=None):
    """mitre is a key from config/attack.json (or plain text, which is passed through)."""
    return {"severity": severity, "title": title, "evidence": evidence, "why": why,
            "fix": fix, "mitre": attack_text(mitre), "attack_key": mitre,
            "event_ids": list(event_ids or [])}


def worst(findings):
    best = "Info"
    for f in findings:
        if SEV_ORDER.get(f.get("severity"), 0) > SEV_ORDER.get(best, 0):
            best = f.get("severity")
    return best


def sort_findings(findings):
    return sorted(findings, key=lambda f: -SEV_ORDER.get(f.get("severity"), 0))


def render_findings(findings, cfg=None):
    if not findings:
        return "مفيش حاجة لافتة في البيانات اللي اتقرأت."
    mark = {"High": "[!!]", "Medium": "[! ]", "Low": "[ .]", "Info": "[i ]"}
    out = []
    for f in sort_findings(findings):
        out.append("%s %s - %s" % (mark.get(f["severity"], "[  ]"), f["severity"], f["title"]))
        if f.get("evidence"):
            out.append("     الدليل: %s" % shorten(f["evidence"], 320))
        if f.get("why"):
            out.append("     ليه مهم: %s" % f["why"])
        if f.get("mitre"):
            out.append("     MITRE ATT&CK: %s" % f["mitre"])
        if f.get("fix"):
            out.append("     الحل: %s" % f["fix"])
    return "\n".join(out)


def build_case(cfg, title, findings, tools=None, notes=None):
    sev = worst(findings)
    steps = []
    for f in sort_findings(findings):
        fix = (f.get("fix") or "").strip()
        if fix and fix not in steps:
            steps.append(fix)
    escalation = (cfg or {}).get("escalation") or {}
    decision = escalation.get(sev) or escalation.get("Info") or ""
    return {
        "title": title,
        "severity": sev,
        "findings": findings,
        "next_steps": steps,
        "mitre": sorted({f["mitre"] for f in findings if f.get("mitre")}),
        "decision": decision,
        "notes": list(notes or []),
        "tools": list(tools or []),
        "time": now_stamp(),
    }


def save_report(cfg, case, evidence_text, analysis):
    if not (cfg or {}).get("save_reports", True):
        return None
    config.ensure_dirs()
    slug = re.sub(r"[^a-z0-9]+", "-", (case.get("title") or "").lower()).strip("-")[:40]
    if not slug:
        slug = re.sub(r"[^a-z0-9]+", "-", "-".join(case.get("tools") or ["report"]).lower()).strip("-") or "report"
    path = config.path("reports", "%s-%s.md" % (file_stamp(), slug))
    lines = [
        "# %s" % case.get("title", "تقرير"),
        "",
        "**التاريخ:** %s  " % case.get("time", now_stamp()),
        "**الخطورة:** %s  " % case.get("severity", "Info"),
        "**الأدوات:** %s" % (", ".join(case.get("tools") or []) or "-"),
        "**الرد من:** %s" % (case.get("answered_by") or "-"),
        "",
        "## 1) إيه اللي حصل",
        (evidence_text or "-").strip(),
        "",
        "## 2) الخطورة والسبب",
        "- **%s**" % case.get("severity", "Info"),
    ]
    for f in sort_findings(case.get("findings") or []):
        lines.append("- %s (%s)%s" % (f["title"], f["severity"], (" - " + f["mitre"]) if f.get("mitre") else ""))
    lines += ["", "## 3) الخطوات الجاية"]
    if case.get("next_steps"):
        lines += ["%d. %s" % (i + 1, s) for i, s in enumerate(case["next_steps"])]
    else:
        lines.append("- مفيش خطوات مطلوبة.")
    lines += ["", "## 4) القرار", case.get("decision") or "-", ""]
    if case.get("mitre"):
        lines += ["### MITRE ATT&CK"] + ["- %s" % m for m in case["mitre"]] + [""]
    lines += ["## 5) التذكرة", "**Problem:** %s" % case.get("title", "-"), "",
              "**Analysis:**", (analysis or evidence_text or "-").strip(), "",
              "**Action taken:**"]
    lines += ["- %s" % s for s in case.get("next_steps")] or ["- -"]
    lines += ["", "**Result:** %s" % (case.get("decision") or "-"), ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
