# -*- coding: utf-8 -*-
"""Windows Event Log source: exported .evtx, exported .csv, or the live local log."""

import csv
import io
import pathlib
import re
from datetime import datetime

from tools._base import ps_json

NAME = "windows"
DESCRIPTION = "Windows Event Log (Security/System), exported .evtx or .csv, or the live local log"

PAIR_RE = re.compile(r"^[ \t]*([A-Za-z\u0600-\u06FF][A-Za-z0-9\u0600-\u06FF _\-]{1,40}):[ \t]*(.+?)[ \t]*$", re.M)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_ts(value):
    if not value:
        return None
    text = re.sub(r"\s+", " ", str(value).strip())
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %I:%M:%S %p",
                "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            return datetime.strptime(text[: len(datetime(2000, 1, 1).strftime(fmt))], fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except Exception:
        return None


def parse_pairs(message):
    pairs = {}
    for key, value in PAIR_RE.findall(message or ""):
        k = key.strip().lower()
        if k not in pairs:
            pairs[k] = value.strip()
    return pairs


def pick(pairs, *names):
    for n in names:
        value = (pairs.get(n) or "").strip()
        if value and value not in ("-", "—", "N/A"):
            return value
    return ""


def normalise(eid, when, provider, level, message, source=NAME):
    pairs = parse_pairs(message)
    fields = {"EventID": eid}
    for key, names in (
        ("User", ("target user name", "account name", "new account name", "subject account name",
                  "اسم الحساب", "اسم حساب الهدف")),
        ("SourceIp", ("source network address", "ip address", "client address", "عنوان الشبكة المصدر")),
        ("LogonType", ("logon type", "نوع تسجيل الدخول")),
        ("CommandLine", ("process command line", "سطر أوامر العملية")),
        ("Image", ("new process name", "process name", "image path", "مسار الصورة")),
        ("ServiceName", ("service name", "اسم الخدمة")),
        ("ImagePath", ("image path", "مسار الصورة")),
    ):
        value = pick(pairs, *names)
        if value:
            fields[key] = value
    if not fields.get("SourceIp"):
        found = IP_RE.findall(message or "")
        if found:
            fields["SourceIp"] = found[0]
    return {"id": eid, "time": when, "provider": provider or "", "level": level or "",
            "message": message or "", "pairs": pairs, "fields": fields, "source": source}


def read_evtx(path, max_events):
    full = str(pathlib.Path(path).resolve()).replace("'", "''")
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n"
        "$ErrorActionPreference='Stop'\n"
        "try {\n"
        "  $ev = Get-WinEvent -Path '%s' -MaxEvents %d -ErrorAction Stop\n"
        "  $out = foreach ($e in $ev) { [pscustomobject]@{ Id=$e.Id; Time=$e.TimeCreated.ToString('s'); "
        "Provider=$e.ProviderName; Level=$e.LevelDisplayName; Message=$e.Message } }\n"
        "  ConvertTo-Json -InputObject @($out) -Depth 3 -Compress\n"
        "} catch { Write-Output ('{\"error\":\"' + ($_.Exception.Message -replace '\"','') + '\"}') }\n"
    ) % (full, int(max_events))
    data, err = ps_json(script, timeout=300)
    return _from_ps(data, err)


def read_live(log_names, max_events):
    logs = ",".join("'%s'" % n for n in log_names)
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n"
        "$out=@()\n"
        "foreach ($log in @(%s)) {\n"
        "  try { $out += Get-WinEvent -LogName $log -MaxEvents %d -ErrorAction Stop | ForEach-Object { "
        "[pscustomobject]@{ Id=$_.Id; Time=$_.TimeCreated.ToString('s'); Provider=$_.ProviderName; "
        "Level=$_.LevelDisplayName; Message=$_.Message } } } catch { }\n"
        "}\n"
        "if ($out.Count -eq 0) { Write-Output '{\"error\":\"مفيش أحداث - غالبًا محتاج تشغل كأدمن أو اللوج مش موجود\"}' } "
        "else { ConvertTo-Json -InputObject @($out) -Depth 3 -Compress }\n"
    ) % (logs, int(max_events))
    data, err = ps_json(script, timeout=300)
    return _from_ps(data, err)


def _from_ps(data, err):
    if data is None:
        return [], err
    if isinstance(data, dict):
        if "error" in data:
            return [], data["error"]
        data = [data]
    rows = []
    for item in data:
        try:
            eid = int(item.get("Id", 0))
        except (TypeError, ValueError):
            continue
        rows.append((eid, parse_ts(item.get("Time")), item.get("Provider"), item.get("Level"), item.get("Message")))
    return rows, ""


def read_csv(path, max_events):
    raw = pathlib.Path(path).read_bytes()
    text = ""
    for enc in ("utf-8-sig", "utf-16", "cp1256", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    lines = text.splitlines()
    first_line = lines[0] if lines else ""
    if "\t" in first_line:
        delim = "\t"
    elif "," in first_line:
        delim = ","
    elif ";" in first_line:
        delim = ";"
    else:
        delim = ","
    rows = list(csv.reader(io.StringIO(text), delimiter=delim))
    if not rows:
        return [], "الملف فاضي"
    header = [h.strip().lower() for h in rows[0]]

    def col(*names):
        for n in names:
            for i, h in enumerate(header):
                if n in h:
                    return i
        return -1

    i_id = col("event id", "eventid", "معرف الحدث")
    i_time = col("timecreated", "date and time", "time", "التاريخ")
    i_msg = col("message", "description", "الرسالة")
    i_prov = col("source", "provider", "المصدر")
    i_lvl = col("level", "المستوى")
    if i_id < 0:
        return [], "مفيش عمود Event ID في الـCSV. صدّر من Event Viewer بصيغة .evtx أو CSV."
    out = []
    for row in rows[1:max_events + 1]:
        if len(row) <= i_id:
            continue
        try:
            eid = int(str(row[i_id]).strip())
        except ValueError:
            continue
        out.append((eid,
                    parse_ts(row[i_time]) if 0 <= i_time < len(row) else None,
                    row[i_prov] if 0 <= i_prov < len(row) else "",
                    row[i_lvl] if 0 <= i_lvl < len(row) else "",
                    row[i_msg] if 0 <= i_msg < len(row) else ""))
    return out, ""


def collect(cfg, target, max_events):
    """Returns (events, notes, error)."""
    notes = []
    src = str(target or "").strip()
    if not src:
        return [], notes, "محتاج مسار ملف (.evtx / .csv) أو كلمة live"
    if src.lower() in ("live", "لايف"):
        rows, err = read_live(["Security", "System"], max_events)
        notes.append("المصدر: Security + System log الحي على الجهاز")
        return [normalise(*r) for r in rows], notes, err
    path = pathlib.Path(src).expanduser()
    if not path.exists():
        return [], notes, "الملف مش موجود: %s" % src
    notes.append("المصدر: %s" % path.name)
    if path.suffix.lower() in (".evtx", ".evt"):
        rows, err = read_evtx(path, max_events)
    else:
        rows, err = read_csv(path, max_events)
    return [normalise(*r) for r in rows], notes, err
