# -*- coding: utf-8 -*-
"""Detection rules: Sigma's shape, in JSON so it needs no extra library.

A rule is one file in rules/ (or a list of rules in one file):

    {
      "title": "PowerShell with an encoded command",
      "id": "soc-l1-001",
      "logsource": {"product": "windows", "service": "sysmon"},
      "detection": {"selection": {"EventID": 1, "CommandLine|contains": ["-enc", "-encodedcommand"]},
                    "condition": "selection"},
      "level": "high",
      "description": "ليه القاعدة دي مهمة",
      "fix": "الحل المقترح",
      "tags": ["attack.powershell"],
      "falsepositives": ["..."]
    }

Supported field modifiers: (none = equals), |contains, |startswith, |endswith, |re, |gt, |lt.
Supported condition: "selection" (one selection block). That is enough for per-event rules;
the counting/aggregation rules (bursts, sprays) live in the analysers, not here.
"""

import json
import re

from . import config
from .report import finding, attack_map

LEVEL_TO_SEVERITY = {
    "critical": "High", "high": "High", "medium": "Medium", "low": "Low",
    "informational": "Info", "info": "Info",
}


def load_rules():
    folder = config.path("rules")
    if not folder.exists():
        return []
    rules = []
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            print("[!] قاعدة %s مش مقروءة: %s" % (path.name, exc))
            continue
        for rule in (data if isinstance(data, list) else [data]):
            if isinstance(rule, dict) and rule.get("detection"):
                rule.setdefault("_file", path.name)
                rules.append(rule)
    return rules


def _one_match(value, expected):
    if isinstance(expected, list):
        return any(_one_match(value, e) for e in expected)
    return str(value).strip().lower() == str(expected).strip().lower()


def _match_selection(fields, selection):
    for key, expected in selection.items():
        if "|" in key:
            field, modifier = key.split("|", 1)
        else:
            field, modifier = key, "equals"
        value = fields.get(field)
        if value is None or value == "":
            return False
        text = str(value)
        if modifier == "equals":
            if not _one_match(text, expected):
                return False
        elif modifier == "contains":
            options = expected if isinstance(expected, list) else [expected]
            if not any(str(o).lower() in text.lower() for o in options):
                return False
        elif modifier == "startswith":
            options = expected if isinstance(expected, list) else [expected]
            if not any(text.lower().startswith(str(o).lower()) for o in options):
                return False
        elif modifier == "endswith":
            options = expected if isinstance(expected, list) else [expected]
            if not any(text.lower().endswith(str(o).lower()) for o in options):
                return False
        elif modifier == "re":
            try:
                if not re.search(str(expected), text, re.I):
                    return False
            except re.error:
                return False
        elif modifier in ("gt", "lt"):
            try:
                left, right = float(text), float(expected)
            except (TypeError, ValueError):
                return False
            if modifier == "gt" and not left > right:
                return False
            if modifier == "lt" and not left < right:
                return False
        else:
            return False
    return True


def _logsource_ok(rule, source):
    logsource = rule.get("logsource") or {}
    want = (logsource.get("service") or logsource.get("product") or "").lower()
    if not want:
        return True
    return want == (source or "").lower()


def _attack_key(rule):
    for tag in rule.get("tags") or []:
        tag = str(tag)
        if tag.lower().startswith("attack."):
            key = tag.split(".", 1)[1]
            if key in attack_map():
                return key
    return ""


def apply_rules(rules, events, source):
    findings = []
    if not rules or not events:
        return findings
    for rule in rules:
        if not _logsource_ok(rule, source):
            continue
        selection = (rule.get("detection") or {}).get("selection") or {}
        hits = [e for e in events if _match_selection(e.get("fields") or {}, selection)]
        if not hits:
            continue
        samples = []
        for e in hits[:2]:
            fields = e.get("fields") or {}
            bits = [str(fields.get(k)) for k in ("Image", "CommandLine", "SourceIp", "QueryName",
                                                 "TargetObject", "RuleDescription") if fields.get(k)]
            when = e["time"].strftime("%H:%M") if e.get("time") else "?"
            text = " | ".join(bits) or (e.get("message") or "")
            text = " / ".join(part.strip() for part in text.splitlines() if part.strip())
            samples.append("%s %s" % (when, text[:200]))
        findings.append(finding(
            LEVEL_TO_SEVERITY.get(str(rule.get("level", "medium")).lower(), "Medium"),
            rule.get("title") or "قاعدة كشف",
            "%d مطابقة - %s" % (len(hits), "؛ ".join(samples)),
            rule.get("description") or "قاعدة كشف محلية اتطابقت على الأحداث دي.",
            rule.get("fix") or "راجع الأحداث المطابقة وحدد هل ده سلوك معروف ولا لأ",
            _attack_key(rule)))
    return findings
