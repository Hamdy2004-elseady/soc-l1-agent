# -*- coding: utf-8 -*-
"""Syslog source: auth.log, /var/log/secure, /var/log/syslog, or a text export."""

import pathlib
import re
from datetime import datetime

NAME = "syslog"
DESCRIPTION = "Linux syslog / auth.log text"

SYSLOG_RE = re.compile(r"^(?:<(\d+)>)?\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse(text, max_lines):
    out = []
    year = datetime.now().year
    for line in text.splitlines()[:max_lines]:
        m = SYSLOG_RE.match(line.strip())
        if not m:
            continue
        _, stamp, host, prog, pid, msg = m.groups()
        try:
            when = datetime.strptime("%d %s" % (year, stamp), "%Y %b %d %H:%M:%S")
        except ValueError:
            when = None
        found = IP_RE.search(msg)
        out.append({
            "id": "syslog", "time": when, "provider": prog.strip(), "level": "",
            "message": msg, "pairs": {},
            "fields": {"Program": prog.strip(), "Host": host, "Pid": pid or "",
                       "SourceIp": found.group(0) if found else "", "Message": msg},
            "source": NAME,
        })
    return out


def collect(cfg, target, max_events):
    notes = []
    path = pathlib.Path(str(target or "")).expanduser()
    if not path.exists():
        return [], notes, "الملف مش موجود: %s" % target
    notes.append("المصدر: %s" % path.name)
    text = path.read_text(encoding="utf-8", errors="replace")
    events = parse(text, max_events)
    if not events:
        return [], notes, "مفيش سطور بالشكل ده. لو ده لوج ويندوز، صدّره .evtx أو CSV."
    return events, notes, ""
