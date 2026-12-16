# -*- coding: utf-8 -*-
"""Tool: apply the detection rules in rules/ to a log, on their own.

Same rules the log tool uses, but here they are the whole job: which rules matched,
which did not, and what each match looks like. This is the detection-engineering view.
"""

import sources
from core import rules
from core.report import finding, build_case, render_findings

TOOL = {
    "name": "sigma_scan",
    "cli": "sigma",
    "description": ("Apply the detection rules in rules/*.json (Sigma shape) to a log and report which "
                    "rules matched, with the evidence. Use path 'list' to show the rules without a log."),
    "parameters": {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Path to the log, or the word list"},
            "log_source": {"type": "string", "description": "auto | windows | sysmon | wazuh | syslog"},
            "rule": {"type": "string", "description": "Only this rule id (optional)"}
        },
        "required": ["path"]
    }
}


def _list_rules(rules_list):
    if not rules_list:
        return "مفيش قواعد في rules/. ضيف ملف .json واحد وهيتقرا لوحده."
    lines = ["%d قاعدة في rules/:" % len(rules_list)]
    for rule in rules_list:
        service = ((rule.get("logsource") or {}).get("service")
                   or (rule.get("logsource") or {}).get("product") or "any")
        lines.append("- %s  [%s]  %-7s %s" % (rule.get("id", "?"), service,
                                              rule.get("level", "?"), rule.get("title", "?")))
    return "\n".join(lines)


def run(cfg, path=None, log_source=None, rule=None):
    target = str(path or "").strip()
    rules_list = rules.load_rules()
    if rule:
        rules_list = [r for r in rules_list if str(r.get("id")) == str(rule)]
        if not rules_list:
            return "مفيش قاعدة بالرقم ده. شغّل: run.bat sigma list", build_case(cfg, "قواعد الكشف", [])

    if not target or target.lower() in ("list", "ls"):
        return _list_rules(rules_list), build_case(cfg, "قواعد الكشف", [], tools=["rules"])

    logs_cfg = cfg.get("logs") or {}
    wanted = (log_source or logs_cfg.get("source") or "auto").lower()
    if wanted in ("auto", ""):
        wanted = sources.auto_pick(target)
    module = sources.get(wanted) or sources.get("windows")
    events, notes, err = module.collect(cfg, target, int(logs_cfg.get("max_events") or 2000))
    if err:
        notes.append("تحذير: %s" % err)
    if not events:
        notes.append("مفيش أحداث اتقرأت - مفيش قواعد تتطبق.")
        return "\n".join(notes), build_case(cfg, "قواعد الكشف", [], tools=["rules"])

    notes.append("المصدر: %s | %d حدث | %d قاعدة اتطبقوا" % (
        module.NAME, len(events), len([r for r in rules_list
                                       if rules._logsource_ok(r, module.NAME)])))
    hits = rules.apply_rules(rules_list, events, module.NAME)
    matched_ids = set()
    for rule_obj in rules_list:
        selection = (rule_obj.get("detection") or {}).get("selection") or {}
        if rules._logsource_ok(rule_obj, module.NAME) and any(
                rules._match_selection(e.get("fields") or {}, selection) for e in events):
            matched_ids.add(str(rule_obj.get("id")))
    silent = [r.get("id") for r in rules_list
              if rules._logsource_ok(r, module.NAME) and str(r.get("id")) not in matched_ids]
    notes.append("قواعد طابقت: %s" % (", ".join(sorted(matched_ids)) or "مفيش"))
    if silent:
        notes.append("قواعد مطابقتش: %s" % ", ".join(str(s) for s in silent))
    if not hits:
        hits = [finding("Info", "مفيش قاعدة اتطابقت", "اتفحص %d حدث" % len(events),
                        "اللوج ده مش فيه السلوكيات اللي القواعد بتدور عليها - مش معناه إنه نضيف.",
                        "شوف القواعد اللي مطابقتش، ولو السلوك موجود في اللوج يبقى محتاج قاعدة جديدة", "")]
    case = build_case(cfg, "تطبيق قواعد الكشف", hits, tools=["rules", module.NAME], notes=notes)
    return "\n".join(notes) + "\n\n" + render_findings(hits), case
