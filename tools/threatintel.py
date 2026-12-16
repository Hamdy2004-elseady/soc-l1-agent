# -*- coding: utf-8 -*-
"""Tool: reputation lookup for one IP or file hash (VirusTotal + AbuseIPDB).

Needs free API keys that only he can create. Without keys the tool says so plainly and
returns nothing else - it never fails, and the rest of the agent works offline.
Keys are read from config/secrets.json (not committed) or from the environment.
"""

import json
import re
import socket
import urllib.parse
import urllib.request

from core import config
from core.report import finding, build_case, render_findings

TOOL = {
    "name": "threat_intel",
    "cli": "intel",
    "description": ("Look up one IP address or file hash on VirusTotal and AbuseIPDB. Needs free API keys "
                    "in config/secrets.json. Without keys it says what is missing and stops. Sends the "
                    "indicator to those two services."),
    "parameters": {
        "type": "object",
        "properties": {
            "indicator": {"type": "string", "description": "An IP address or a file hash (md5/sha1/sha256)"},
            "kind": {"type": "string", "description": "ip | hash | auto"}
        },
        "required": ["indicator"]
    }
}

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32,64}$")
TIMEOUT = 20


def _keys(cfg):
    """Keys from config/secrets.json, then config.json, then the environment."""
    ti = cfg.get("threatintel") or {}
    vt = ti.get("virustotal_key") or ""
    abuse = ti.get("abuseipdb_key") or ""
    secrets_path = config.path(ti.get("secrets_file") or "config/secrets.json")
    if secrets_path.exists():
        try:
            data = json.loads(secrets_path.read_text(encoding="utf-8-sig"))
            vt = vt or data.get("virustotal_key", "")
            abuse = abuse or data.get("abuseipdb_key", "")
        except Exception as exc:
            print("[!] config/secrets.json مش مقروء: %s" % exc)
    import os
    vt = vt or os.environ.get("VT_API_KEY", "")
    abuse = abuse or os.environ.get("ABUSEIPDB_KEY", "")
    return vt.strip(), abuse.strip()


def _online():
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return True
    except Exception:
        return False


def _get_json(url, headers):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _virustotal(kind, indicator, key):
    path = "ip_addresses" if kind == "ip" else "files"
    data = _get_json("https://www.virustotal.com/api/v3/%s/%s" % (path, urllib.parse.quote(indicator)),
                     {"x-apikey": key, "Accept": "application/json"})
    attrs = ((data.get("data") or {}).get("attributes") or {})
    stats = attrs.get("last_analysis_stats") or {}
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total = sum(v for v in stats.values() if isinstance(v, int))
    return {
        "source": "VirusTotal",
        "malicious": malicious,
        "suspicious": suspicious,
        "total": total,
        "detail": "malicious=%s suspicious=%s من %s محرك" % (malicious, suspicious, total or "?"),
        "link": "https://www.virustotal.com/gui/%s/%s" % ("ip-address" if kind == "ip" else "file", indicator),
    }


def _abuseipdb(ip, key):
    data = _get_json("https://api.abuseipdb.com/api/v2/check?ipAddress=%s&maxAgeInDays=90"
                     % urllib.parse.quote(ip),
                     {"Key": key, "Accept": "application/json"})
    body = data.get("data") or {}
    return {
        "source": "AbuseIPDB",
        "score": body.get("abuseConfidenceScore", 0),
        "reports": body.get("totalReports", 0),
        "country": body.get("countryCode", ""),
        "isp": body.get("isp", ""),
        "detail": "درجة الثقة في سوء الاستخدام %s%% من %s تقرير - %s %s" % (
            body.get("abuseConfidenceScore", 0), body.get("totalReports", 0),
            body.get("countryCode", ""), body.get("isp", "")),
        "link": "https://www.abuseipdb.com/check/%s" % ip,
    }


def run(cfg, indicator=None, kind=None):
    value = str(indicator or "").strip()
    if not value:
        return "محتاج IP أو hash.", build_case(cfg, "فحص سمعة", [])
    kind = (kind or "auto").lower()
    if kind == "auto":
        kind = "ip" if IP_RE.match(value) else ("hash" if HASH_RE.match(value) else "")
    if kind not in ("ip", "hash"):
        return ("مش عارف ده إيه: %s. الأداة دي بتقبل IP أو hash (md5/sha1/sha256) بس، "
                "ومش بتفتح لينكات." % value), build_case(cfg, "فحص سمعة", [])

    vt_key, abuse_key = _keys(cfg)
    if not vt_key and not abuse_key:
        msg = ("مفيش مفاتيح API. اعمل حساب مجاني وخد مفتاح، وحطهم في config/secrets.json:\n"
               '{"virustotal_key": "...", "abuseipdb_key": "..."}\n'
               "VirusTotal: virustotal.com -> Community -> API key (مجاني، حد ٤ طلبات في الدقيقة)\n"
               "AbuseIPDB: abuseipdb.com/account/api (مجاني، ١٠٠٠ طلب في اليوم)\n"
               "من غير المفاتيح، باقي الأدوات شغالة عادي.")
        return msg, build_case(cfg, "فحص سمعة", [finding("Info", "مفاتيح الـAPI مش موجودة", msg, "", msg, "")])

    if not _online():
        msg = "مفيش إنترنت دلوقتي - الفحص ده محتاج نت، باقي الأدوات شغالة أوفلاين عادي."
        return msg, build_case(cfg, "فحص سمعة", [finding("Info", "مفيش إنترنت", msg, "", msg, "")])

    results, errors, notes = [], [], ["المؤشر: %s (%s)" % (value, kind),
                                      "تنبيه: المؤشر ده بيتبعت لـVirusTotal/AbuseIPDB - متبعتش حاجة داخلية حساسة."]
    if vt_key:
        try:
            results.append(_virustotal(kind, value, vt_key))
        except Exception as exc:
            errors.append("VirusTotal: %s" % exc)
    if abuse_key and kind == "ip":
        try:
            results.append(_abuseipdb(value, abuse_key))
        except Exception as exc:
            errors.append("AbuseIPDB: %s" % exc)

    findings = []
    for item in results:
        notes.append("%s: %s" % (item["source"], item["detail"]))
        if item["source"] == "VirusTotal":
            bad = item["malicious"] + item["suspicious"]
            severity = "High" if item["malicious"] >= 3 else ("Medium" if bad else "Low")
            findings.append(finding(severity, "VirusTotal: %d/%d محرك بيعتبره خطير" % (
                item["malicious"], item["total"] or 0),
                item["detail"], "نتيجة سمعة من VirusTotal - مش دليل لوحدها.",
                "لو الرقم عالي: اعزل الجهاز/الملف وارفع تذكرة. لو صفر: كمّل التحليل العادي",
                "command_interpreter"))
        else:
            severity = "High" if item["score"] >= 50 else ("Medium" if item["score"] >= 10 else "Low")
            findings.append(finding(severity, "AbuseIPDB: درجة %s%%" % item["score"],
                                    item["detail"], "سمعة العنوان من تقارير المستخدمين.",
                                    "لو النتيجة عالية: احجب العنوان وراجع أي اتصال بيه في اللوجات",
                                    "active_scanning"))
    for err in errors:
        notes.append("خطأ: %s" % err)
    if not findings:
        findings = [finding("Info", "مفيش نتيجة", "المفاتيح موجودة بس مفيش رد من الخدمات",
                            "", "جرّب تاني بعد شوية، وتأكد إن المفتاح صح", "")]
    case = build_case(cfg, "فحص سمعة %s" % value, findings, tools=["VirusTotal", "AbuseIPDB"], notes=notes)
    return "\n".join(notes) + "\n\n" + render_findings(findings), case
