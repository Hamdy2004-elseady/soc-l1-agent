# -*- coding: utf-8 -*-
"""Wazuh source: reads the SIEM's own alerts instead of raw logs.

Point it at an exported /var/ossec/logs/alerts/alerts.json (one JSON object per line)
or at the API export of the same. Nothing else in the agent changes: the alerts arrive
as normalised events with the Wazuh rule id, level, description, agent and source IP.
"""

import json
import pathlib
from datetime import datetime

NAME = "wazuh"
DESCRIPTION = "Wazuh alerts (alerts.json): rule id, level, description, agent, source IP"


def _time(value):
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).replace(tzinfo=None)
    except Exception:
        return None


def _normalise(alert):
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}
    mitre = (rule.get("mitre") or {})
    ids = mitre.get("id") or []
    if isinstance(ids, str):
        ids = [ids]
    src_ip = (data.get("srcip") or data.get("src_ip") or alert.get("srcip") or "")
    level = rule.get("level")
    return {
        "id": str(rule.get("id") or "wazuh"),
        "time": _time(alert.get("timestamp")),
        "provider": "wazuh",
        "level": str(level if level is not None else ""),
        "message": rule.get("description") or "",
        "pairs": {},
        "fields": {
            "EventID": str(rule.get("id") or ""),
            "RuleLevel": level,
            "RuleDescription": rule.get("description") or "",
            "AgentName": agent.get("name") or "",
            "AgentIp": agent.get("ip") or "",
            "SourceIp": src_ip,
            "Location": alert.get("location") or "",
            "MitreIds": ",".join(ids),
            "RuleGroups": ",".join(rule.get("groups") or []),
        },
        "source": NAME,
    }


def collect(cfg, target, max_events):
    notes = []
    path = pathlib.Path(str(target or "")).expanduser()
    if not path.exists():
        return [], notes, "الملف مش موجود: %s" % target
    notes.append("المصدر: %s (Wazuh alerts)" % path.name)
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    alerts = []
    if text.startswith("["):
        try:
            alerts = json.loads(text)
        except Exception as exc:
            return [], notes, "الـJSON مش مقروء: %s" % exc
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except Exception:
                continue
    events = [_normalise(a) for a in alerts[:max_events] if isinstance(a, dict)]
    if not events:
        return [], notes, "مفيش تنبيهات في الملف ده."
    return events, notes, ""
