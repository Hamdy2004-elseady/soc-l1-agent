# -*- coding: utf-8 -*-
"""Tool: read a log and say what happened - Windows Event Log, Sysmon, Wazuh, or syslog.

The log source is chosen in config/config.json ("logs": {"source": "auto"}) or per call,
so swapping the raw Event Log for Sysmon or for Wazuh alerts is a config change, not a
code change. Detection rules from rules/*.json are applied on top of the analysers.
"""

import re
from datetime import timedelta

import sources
from core import config, rules
from core.report import finding, build_case, render_findings, attack_key_for_id
from sources.windows_events import pick

TOOL = {
    "name": "analyze_logs",
    "cli": "logs",
    "description": ("Read a log and report what happened: Windows Event Log (.evtx/.csv/live), Sysmon, "
                    "Wazuh alerts, or syslog. Covers failed/successful logons, special privileges, new "
                    "accounts, services installed, suspicious processes, DNS queries. Read-only."),
    "parameters": {
        "type": "object",
        "properties": {
            "source": {"type": "string", "description": "Path to the log file, or the word live"},
            "log_source": {"type": "string",
                           "description": "auto | windows | sysmon | wazuh | syslog (default: from config)"},
            "max_events": {"type": "integer", "description": "How many events to read"}
        },
        "required": ["source"]
    }
}

EVENT_MEANING = {
    1102: ("Security log cleared", "High"), 4624: ("Successful logon", "Info"),
    4625: ("Failed logon", "Low"), 4634: ("Logoff", "Info"),
    4648: ("Logon with explicit credentials", "Medium"), 4672: ("Special privileges assigned", "Low"),
    4688: ("Process created", "Info"), 4719: ("Audit policy changed", "Medium"),
    4720: ("User account created", "Medium"), 4722: ("User account enabled", "Low"),
    4724: ("Password reset attempt", "Medium"), 4726: ("User account deleted", "Medium"),
    4728: ("Member added to global group", "Medium"), 4732: ("Member added to local group", "Medium"),
    4740: ("Account locked out", "Medium"), 4756: ("Member added to universal group", "Medium"),
    4907: ("Auditing settings changed", "Medium"), 7045: ("Service installed", "Medium"),
}

LOGON_TYPES = {
    2: "Interactive (على الجهاز)", 3: "Network (SMB/شير)", 4: "Batch (مهمة مجدولة)",
    5: "Service", 7: "Unlock", 8: "NetworkCleartext (باسورد plain)", 9: "NewCredentials (RunAs)",
    10: "RemoteInteractive (RDP)", 11: "CachedInteractive",
}

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

SUSPICIOUS_CMDLINE = [
    ("powershell", "-enc"), ("powershell", "-encodedcommand"), ("powershell", "bypass"),
    ("certutil", "-urlcache"), ("bitsadmin", "/transfer"), ("mshta", ""), ("rundll32", ""),
    ("vssadmin", "delete"), ("wbadmin", "delete"), ("schtasks", "/create"),
    ("net ", " user "), ("net ", " localgroup"), ("nltest", ""), ("wmic", "process call create"),
]

SSH_FAIL_RE = re.compile(r"(Failed password|Invalid user|authentication failure|Failed publickey)", re.I)
SSH_OK_RE = re.compile(r"(Accepted (password|publickey)|session opened for user|New session)", re.I)
SUDO_RE = re.compile(r"sudo:.*(COMMAND=|authentication failure|incorrect password)", re.I)

LOLBINS = ("powershell", "cmd.exe", "mshta", "rundll32", "regsvr32", "certutil", "wmic",
           "bitsadmin", "cscript", "wscript")


def _user_of(e):
    """Target account first: a 4625 message has Subject Account Name: - before the real target."""
    return (pick(e.get("pairs") or {}, "target user name", "target account name", "new account name",
                 "account name", "اسم الحساب", "اسم حساب الهدف")
            or (e.get("fields") or {}).get("User", ""))


def _ip_of(e):
    ip = pick(e.get("pairs") or {}, "source network address", "ip address", "عنوان الشبكة المصدر")
    if ip:
        return ip
    found = IP_RE.findall(e.get("message") or "")
    return found[0] if found else (e.get("fields") or {}).get("SourceIp", "")


def _logon_type(e):
    raw = pick(e.get("pairs") or {}, "logon type", "نوع تسجيل الدخول")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


# ------------------------------------------------------------------ windows security log

def analyse_windows(events):
    findings, notes = [], []
    if not events:
        return findings, notes
    timed = [e for e in events if e.get("time")]
    counts = {}
    for e in events:
        counts[e["id"]] = counts.get(e["id"], 0) + 1
    if timed:
        notes.append("المدى الزمني: %s -> %s (%d حدث، %d منهم بوقت معروف)" % (
            min(e["time"] for e in timed).strftime("%Y-%m-%d %H:%M"),
            max(e["time"] for e in timed).strftime("%Y-%m-%d %H:%M"), len(events), len(timed)))
    else:
        notes.append("%d حدث (مفيش تواريخ مقروءة)" % len(events))
    interesting = [(i, counts[i]) for i in sorted(counts, key=lambda x: -counts[x]) if i in EVENT_MEANING]
    if interesting:
        notes.append("الأحداث المهمة: " + ", ".join(
            "%d %s ×%d" % (i, EVENT_MEANING[i][0], c) for i, c in interesting[:12]))
    else:
        notes.append("مفيش أي Event ID أمني معروف في الملف ده (ممكن يكون Application log).")

    fails = [e for e in events if e["id"] == 4625]
    if fails:
        by_pair = {}
        for e in fails:
            by_pair.setdefault((_user_of(e) or "?", _ip_of(e) or "local"), []).append(e.get("time"))
        (user, ip), times = max(by_pair.items(), key=lambda kv: len(kv[1]))
        attempts = len(times)
        stamps = sorted(t for t in times if t)
        burst = any(len([t for t in stamps[i:] if t - stamps[i] <= timedelta(minutes=10)]) >= 5
                    for i in range(len(stamps)))
        spray = ""
        by_ip = {}
        for (u, src) in by_pair:
            if src not in ("local", "", "::1", "127.0.0.1"):
                by_ip.setdefault(src, set()).add(u)
        for src, users in by_ip.items():
            if len(users) >= 5:
                spray = "%s (%d حساب مختلف)" % (src, len(users))
                break
        if burst:
            findings.append(finding("High", "%d محاولة دخول فاشلة على %s في وقت قصير" % (attempts, user),
                                    "الحساب %s من %s - %d محاولة، منها ٥+ خلال ١٠ دقايق" % (user, ip, attempts),
                                    "ده نمط تخمين باسورد. لو بعده دخول ناجح يبقى الحساب اتخترق.",
                                    "راجع Account Lockout Policy، اقفل الحساب مؤقتًا، وامنع المصدر %s" % ip,
                                    "brute_force", [4625]))
        elif attempts >= 3:
            findings.append(finding("Medium", "محاولات دخول فاشلة متكررة على %s" % user,
                                    "%d محاولة على %s من %s" % (attempts, user, ip),
                                    "لو مش انت، يبقى حد بيجرب. لو انت، فيه باسورد قديم محفوظ بيحاول.",
                                    "اتأكد من المصدر، وراجع الحساب", "brute_force", [4625]))
        if spray:
            findings.append(finding("High", "Password spray من مصدر واحد",
                                    "العنوان %s جرّب دخول على حسابات كتير" % spray,
                                    "تخمين باسورد واحد على حسابات كتير بيتفادى قفل الحساب.",
                                    "احجب المصدر على الفايروول، وراجع سياسة القفل",
                                    "password_spray", [4625]))
        for (u, src), ts in by_pair.items():
            if not u or u == "?":
                continue
            stamps = sorted(t for t in ts if t)
            if not stamps:
                continue
            for e in [x for x in events if x["id"] == 4624]:
                if _user_of(e).lower() != u.lower() or not e.get("time"):
                    continue
                if timedelta(0) <= e["time"] - stamps[-1] <= timedelta(minutes=30):
                    findings.append(finding("High", "دخول ناجح بعد محاولات فاشلة على %s" % u,
                                            "فشل متكرر من %s ثم دخول ناجح الساعة %s" % (src, e["time"].strftime("%H:%M")),
                                            "أقوى مؤشر على إن حد خمّن الباسورد ودخل فعلًا.",
                                            "اقفل الجلسة، غيّر الباسورد، وراجع إيه اللي اتعمل بعدها (4688)",
                                            "valid_accounts", [4625, 4624]))
                    break

    logons = [e for e in events if e["id"] == 4624]
    if logons:
        types = {}
        for e in logons:
            types[_logon_type(e)] = types.get(_logon_type(e), 0) + 1
        notes.append("أنواع الدخول الناجح: " + ", ".join(
            "%s ×%d" % (LOGON_TYPES.get(t, "type %d" % t), c) for t, c in sorted(types.items(), key=lambda kv: -kv[1])))
        rdp = [e for e in logons if _logon_type(e) == 10]
        if rdp:
            srcs = sorted({_ip_of(e) for e in rdp if _ip_of(e)})
            findings.append(finding("Medium" if srcs else "Low", "%d جلسة RDP" % len(rdp),
                                    "مصادر: %s" % (", ".join(srcs[:6]) or "محلي"),
                                    "RDP أكتر بروتوكول بيتخم فيه، وأي جلسة من عنوان غريب تستاهل مراجعة.",
                                    "اتأكد إن المصادر معروفة، وقصر RDP على VPN أو شبكة الإدارة",
                                    "rdp", [4624]))
        if any(_logon_type(e) == 8 for e in logons):
            findings.append(finding("Medium", "دخول بباسورد غير مشفّر (Logon Type 8)",
                                    "الباسورد عدى على الشبكة plain",
                                    "أي حد على نفس الشبكة يقدر يقراه.",
                                    "امنع NTLMv1/basic واستخدم Kerberos أو TLS",
                                    "network_sniffing", [4624]))

    priv = [e for e in events if e["id"] == 4672]
    if priv:
        users = sorted({_user_of(e) for e in priv if _user_of(e)})
        notes.append("حسابات أخدت صلاحيات أدمن (4672): " + ", ".join(users[:10]) or "-")
        service_accounts = [u for u in users if u.lower().endswith("$") or u.lower() in
                            ("system", "local service", "network service")]
        if service_accounts:
            findings.append(finding("Info", "حسابات خدمة أخدت صلاحيات أدمن", ", ".join(service_accounts)[:200],
                                    "طبيعي للخدمات، بس كل حساب خدمة بصلاحيات أدمن = هدف لو باسورده ضعيف.",
                                    "راجع باسوردات حسابات الخدمة، وخليها Least Privilege (gMSA)",
                                    "valid_accounts_domain", [4672]))

    for e in [x for x in events if x["id"] == 4720]:
        who = pick(e.get("pairs") or {}, "subject account name", "اسم الحساب") or "?"
        new = pick(e.get("pairs") or {}, "new account name", "target user name", "اسم حساب الهدف") or _user_of(e) or "?"
        findings.append(finding("Medium", "حساب جديد اتعمل: %s" % new,
                                "اللي عمله: %s - الوقت: %s" % (who, e["time"].strftime("%Y-%m-%d %H:%M") if e.get("time") else "غير معروف"),
                                "إنشاء حساب من غير تذكرة معروفة هو أول خطوة في persistence.",
                                "اتأكد مين طلبه، ولو مش معروف: Disable-ADAccount -Identity %s" % new,
                                "create_account", [4720]))

    for e in [x for x in events if x["id"] == 7045]:
        svc = pick(e.get("pairs") or {}, "service name", "اسم الخدمة") or "?"
        img = pick(e.get("pairs") or {}, "image path", "مسار الصورة") or ""
        outside = bool(img) and not re.search(r"(?i)c:\\windows\\", img)
        findings.append(finding("High" if outside else "Medium", "خدمة جديدة اتسطبت: %s" % svc,
                                "المسار: %s%s" % (img, " (بره مجلد Windows)" if outside else ""),
                                "تسطيب خدمة أشهر طريقة يثبت بيها المهاجم نفسه، وبتشتغل كـSYSTEM.",
                                "راجعها: Get-CimInstance Win32_Service -Filter \"Name='%s'\" | Select PathName,StartName" % svc,
                                "windows_service", [7045]))

    if counts.get(1102) or counts.get(104):
        findings.append(finding("High", "اللوج اتمسح", "%d حدث مسح لوج" % (counts.get(1102, 0) + counts.get(104, 0)),
                                "مسح اللوج معناه إن حد عايز يخفي آثاره.",
                                "ارفع تذكرة فورًا، وابص على اللوجات المركزية وآخر نسخة احتياطية",
                                "clear_logs", [1102]))

    added = [e for e in events if e["id"] in (4728, 4732, 4756)]
    if added:
        names = sorted({pick(e.get("pairs") or {}, "member name", "member", "اسم العضو") or "?" for e in added})
        findings.append(finding("Medium", "أعضاء اتضافوا لجروبات", ", ".join(names[:8]),
                                "إضافة عضو لجروب صلاحيات = تصعيد صلاحيات دايم.",
                                "راجع: Get-ADGroupMember -Identity 'Domain Admins'",
                                "account_manipulation", [4728, 4732]))

    procs = [e for e in events if e["id"] == 4688]
    if procs:
        hits = []
        for e in procs:
            line = (pick(e.get("pairs") or {}, "process command line", "new process name",
                         "سطر أوامر العملية") or e.get("message") or "").lower()
            for first, second in SUSPICIOUS_CMDLINE:
                if first in line and (not second or second in line):
                    hits.append(line[:140])
                    break
        if hits:
            findings.append(finding("High", "أوامر مشبوهة في سجل العمليات (4688)",
                                    " | ".join(sorted(set(hits))[:5]),
                                    "الأوامر دي بتستخدم في التنفيذ والتحميل والتغطية.",
                                    "افتح الـCommandLine الكامل، اربطه بالحساب والوقت، وخد hashes للملفات",
                                    "command_interpreter", [4688]))
    return findings, notes


# ------------------------------------------------------------------ sysmon

def analyse_sysmon(events):
    findings, notes = [], []
    if not events:
        return findings, notes
    kinds = {}
    for e in events:
        kinds[(e.get("fields") or {}).get("SysmonEvent", "?")] = kinds.get(
            (e.get("fields") or {}).get("SysmonEvent", "?"), 0) + 1
    notes.append("%d حدث Sysmon: %s" % (len(events), ", ".join(
        "%s ×%d" % (k, v) for k, v in sorted(kinds.items(), key=lambda kv: -kv[1])[:8])))
    timed = [e for e in events if e.get("time")]
    if timed:
        notes.append("المدى الزمني: %s -> %s" % (min(e["time"] for e in timed).strftime("%Y-%m-%d %H:%M"),
                                                max(e["time"] for e in timed).strftime("%Y-%m-%d %H:%M")))

    created = [e for e in events if str(e["id"]) == "1"]
    from_temp, from_office, suspicious = [], [], []
    for e in created:
        f = e.get("fields") or {}
        image = (f.get("Image") or "").lower()
        cmd = (f.get("CommandLine") or "").lower()
        parent = (f.get("ParentImage") or "").lower()
        if re.search(r"\\(temp|users\\public|appdata\\local\\temp|downloads)\\", image):
            from_temp.append("%s (%s)" % (f.get("Image"), f.get("User") or "?"))
        if any(office in parent for office in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")) \
                and any(bin_name in image for bin_name in LOLBINS):
            from_office.append("%s شغّل %s" % (f.get("ParentImage"), f.get("Image")))
        for first, second in SUSPICIOUS_CMDLINE:
            if first in cmd and (not second or second in cmd):
                suspicious.append("%s | %s" % (f.get("Image") or "?", (f.get("CommandLine") or "")[:120]))
                break
    if from_temp:
        findings.append(finding("High", "عملية شغالة من Temp أو Users\\Public أو Downloads",
                                "؛ ".join(sorted(set(from_temp))[:4]),
                                "المسارات دي أي حد يقدر يكتب فيها - مكان كلاسيكي لملفات المهاجم.",
                                "راجع الملف: خد hash وارفعه على VirusTotal، وشوف إمتى اتعمل ومين عمله",
                                "lateral_tool_transfer"))
    if from_office:
        findings.append(finding("High", "برنامج أوفيس شغّل shell",
                                "؛ ".join(sorted(set(from_office))[:3]),
                                "ماكرو بيشغّل powershell/cmd = أشهر طريقة لتنفيذ كود من ملف Word/Excel.",
                                "اعتبر الملف مصاب: اقفله، وخد نسخة للتحليل، وراجع الإيميل اللي جابه",
                                "command_interpreter"))
    if suspicious:
        findings.append(finding("High", "CommandLine مشبوه في عمليات Sysmon",
                                "؛ ".join(sorted(set(suspicious))[:4]),
                                "أوامر بتستخدم في التنفيذ والتغطية والتحميل.",
                                "افتح الحدث الكامل (Event 1) واقرا الـParentImage والـHashes",
                                "command_interpreter"))

    dns = [e for e in events if str(e["id"]) == "22"]
    if dns:
        names = {}
        for e in dns:
            q = ((e.get("fields") or {}).get("QueryName") or "").lower()
            if q:
                names.setdefault(q, 0)
                names[q] += 1
        long_names = [n for n in names if len(n) > 45]
        notes.append("استعلامات DNS: %d اسم فريد" % len(names))
        if long_names or len(names) >= 100:
            findings.append(finding("Medium", "DNS غير طبيعي في Sysmon",
                                    "أسماء طويلة أو كتيرة: %s" % (", ".join(long_names[:3]) or "%d اسم" % len(names)),
                                    "أسماء عشوائية طويلة = DNS tunneling أو DGA.",
                                    "راجع الـprocess اللي بيسأل (Event 22 فيه Image)، واحجب الدومين لو مش معروف",
                                    "dns_tunneling"))

    net = [e for e in events if str(e["id"]) == "3"]
    if net:
        odd = {}
        for e in net:
            f = e.get("fields") or {}
            try:
                port = int(f.get("DestinationPort") or 0)
            except (TypeError, ValueError):
                port = 0
            if port and port not in (80, 443, 53, 123, 445, 139, 3389, 22, 25, 587, 993, 995):
                key = "%s:%s" % (f.get("DestinationIp") or "?", port)
                odd[key] = odd.get(key, 0) + 1
        if odd:
            top = sorted(odd.items(), key=lambda kv: -kv[1])[:4]
            findings.append(finding("Medium", "اتصالات على بورتات غير معتادة",
                                    ", ".join("%s ×%d" % (k, v) for k, v in top),
                                    "اتصال من جهازك لبورت غريب ممكن يكون C2 على بورت غير قياسي.",
                                    "شوف العملية صاحبة الاتصال في نفس الحدث (Image)، وقارنها بالوقت",
                                    "nonstandard_port"))

    drivers = [e for e in events if str(e["id"]) == "6"]
    bad_drivers = []
    for e in drivers:
        f = e.get("fields") or {}
        image = (f.get("Image") or "").lower()
        if image and "\\windows\\system32\\drivers\\" not in image:
            bad_drivers.append(f.get("Image"))
    if bad_drivers:
        findings.append(finding("High", "درايفر اتحمّل من مسار غريب",
                                "؛ ".join(sorted(set(bad_drivers))[:3]),
                                "درايفر من بره مجلد drivers معناه kernel-mode code من مصدر غير معروف.",
                                "راجع توقيع الملف: Get-AuthenticodeSignature '<path>' ولو مش موقّع اعتبره اختراق",
                                "windows_service"))
    return findings, notes


# ------------------------------------------------------------------ wazuh

def analyse_wazuh(events):
    findings, notes = [], []
    if not events:
        return findings, notes
    levels = []
    by_rule = {}
    agents = {}
    for e in events:
        f = e.get("fields") or {}
        try:
            level = int(f.get("RuleLevel") or 0)
        except (TypeError, ValueError):
            level = 0
        levels.append(level)
        key = "%s (%s)" % (f.get("RuleDescription") or "?", f.get("EventID") or "?")
        by_rule[key] = by_rule.get(key, 0) + 1
        agents[f.get("AgentName") or "?"] = agents.get(f.get("AgentName") or "?", 0) + 1
    notes.append("%d تنبيه Wazuh، أعلى مستوى %d، متوسط %.1f" % (
        len(events), max(levels) if levels else 0, (sum(levels) / len(levels)) if levels else 0))
    notes.append("أعلى القواعد: " + ", ".join("%s ×%d" % (k, v) for k, v in
                                              sorted(by_rule.items(), key=lambda kv: -kv[1])[:6]))
    notes.append("الأجهزة: " + ", ".join("%s ×%d" % (k, v) for k, v in
                                        sorted(agents.items(), key=lambda kv: -kv[1])[:6]))
    mitre_ids = []
    for e in events:
        for tid in str((e.get("fields") or {}).get("MitreIds") or "").split(","):
            if tid.strip() and tid.strip() not in mitre_ids:
                mitre_ids.append(tid.strip())
    attack_key = attack_key_for_id(mitre_ids[0]) if mitre_ids else ""
    if mitre_ids:
        notes.append("تقنيات ATT&CK في التنبيهات: %s" % ", ".join(mitre_ids[:6]))
    high = [e for e in events if int((e.get("fields") or {}).get("RuleLevel") or 0) >= 12]
    mid = [e for e in events if 7 <= int((e.get("fields") or {}).get("RuleLevel") or 0) < 12]
    if high:
        top = {}
        for e in high:
            f = e.get("fields") or {}
            top[f.get("RuleDescription") or "?"] = top.get(f.get("RuleDescription") or "?", 0) + 1
        findings.append(finding("High", "%d تنبيه Wazuh بمستوى عالي (12+)" % len(high),
                                "؛ ".join("%s ×%d" % (k, v) for k, v in sorted(top.items(), key=lambda kv: -kv[1])[:4]),
                                "Wazuh بيحط المستوى ده للتنبيهات اللي غالبًا مش إنذار كاذب.",
                                "افتح التنبيه في Wazuh dashboard واربطه بالحدث الأصلي على الـagent",
                                attack_key))
    if mid:
        findings.append(finding("Medium", "%d تنبيه Wazuh متوسط (7-11)" % len(mid),
                                "محتاجة مراجعة سريعة مش تحقيق كامل",
                                "مستوى متوسط = سلوك غريب محتاج تأكيد.",
                                "راجعها في الـdashboard، ولو متكررة اعمل قاعدة suppression",
                                attack_key))
    if not findings:
        findings.append(finding("Info", "مفيش تنبيهات عالية في Wazuh",
                                "%d تنبيه، أعلاها %d" % (len(events), max(levels) if levels else 0),
                                "الفترة دي هادية من ناحية الـSIEM.",
                                "لو متوقع نشاط، اتأكد إن الـagents شغالة وبتبعت",
                                ""))
    return findings, notes


# ------------------------------------------------------------------ syslog

def analyse_syslog(events):
    findings, notes = [], []
    if not events:
        return findings, notes
    progs = {}
    for e in events:
        p = (e.get("fields") or {}).get("Program", "?")
        progs[p] = progs.get(p, 0) + 1
    notes.append("%d سطر، البرامج: %s" % (len(events), ", ".join(
        "%s ×%d" % (p, c) for p, c in sorted(progs.items(), key=lambda kv: -kv[1])[:8])))
    timed = [e for e in events if e.get("time")]
    if timed:
        notes.append("المدى الزمني: %s -> %s" % (timed[0]["time"].strftime("%m-%d %H:%M"),
                                                timed[-1]["time"].strftime("%m-%d %H:%M")))

    fails, oks = {}, {}
    for e in events:
        msg = e.get("message") or ""
        ip_match = IP_RE.search(msg)
        ip = ip_match.group(0) if ip_match else "?"
        user_match = (re.search(r"for invalid user ([A-Za-z0-9._\-]+)", msg)
                      or re.search(r"for ([A-Za-z0-9._\-]+) from", msg)
                      or re.search(r"user=([A-Za-z0-9._\-]+)", msg))
        user = user_match.group(1) if user_match else "?"
        if SSH_FAIL_RE.search(msg):
            fails.setdefault((user, ip), []).append(e.get("time"))
        if SSH_OK_RE.search(msg):
            oks.setdefault((user, ip), []).append(e.get("time"))

    if fails:
        (user, ip), times = max(fails.items(), key=lambda kv: len(kv[1]))
        count = len(times)
        distinct_users = len({u for (u, i) in fails if i == ip})
        severity = "High" if count >= 5 or distinct_users >= 5 else "Medium"
        findings.append(finding(severity, "%d محاولة دخول فاشلة على %s من %s" % (count, user, ip),
                                "%d محاولة فاشلة%s" % (count, (" على %d حساب مختلف من نفس العنوان" % distinct_users)
                                                       if distinct_users >= 5 else ""),
                                "نمط تخمين باسورد على SSH أو خدمة دخول - لو بعده Accepted يبقى اتخترق.",
                                "احجب %s على الفايروول، وخلي الدخول بالمفتاح بس (PasswordAuthentication no)" % ip,
                                "brute_force"))
        fail_ips = {ip3 for (_, ip3) in fails}
        for (user2, ip2), times2 in oks.items():
            if ip2 in fail_ips and times2:
                findings.append(finding("High", "دخول ناجح بعد فشل على %s من %s" % (user2, ip2),
                                        "Accepted بعد محاولات فاشلة",
                                        "أقوى مؤشر على إن الحساب اتخترق.",
                                        "اقفل الجلسة، غيّر الباسورد، وراجع ~/.bash_history و cron و authorized_keys",
                                        "valid_accounts"))
                break

    sudo = [e for e in events if SUDO_RE.search(e.get("message") or "")]
    if sudo:
        findings.append(finding("Medium", "محاولات sudo", "%d سطر sudo لافت" % len(sudo),
                                "محاولة تصعيد صلاحيات على اللينكس - راجع مين عملها وإيه الأمر.",
                                "راجع /etc/sudoers، وخلي sudo مسجّل ومراقب",
                                "sudo"))

    blocked = [e for e in events if re.search(r"(BLOCK|DROP|DENY|UFW BLOCK)", e.get("message") or "", re.I)]
    if len(blocked) >= 20:
        findings.append(finding("Low", "%d محاولة اتصال متبلوكة على الفايروول" % len(blocked),
                                "أغلبها من نفس العنوان عادةً",
                                "مش هجوم ناجح، بس معناه إن فيه حد بيحاول - أو قاعدة بتمنع حاجة محتاجة.",
                                "شوف أكتر مصدر متكرر: grep BLOCK /var/log/syslog | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head",
                                "active_scanning"))
    return findings, notes


ANALYSERS = {
    "windows": analyse_windows,
    "sysmon": analyse_sysmon,
    "wazuh": analyse_wazuh,
    "syslog": analyse_syslog,
}

TOOL_LABEL = {"windows": "Windows Event Log", "sysmon": "Sysmon", "wazuh": "Wazuh",
              "syslog": "Syslog"}


def run(cfg, source=None, log_source=None, max_events=None):
    logs_cfg = cfg.get("logs") or {}
    max_events = int(max_events or logs_cfg.get("max_events") or 2000)
    src = str(source or "").strip()
    if not src:
        return "محتاج مسار ملف أو كلمة live.", build_case(cfg, "تحليل لوج", [])

    wanted = (log_source or logs_cfg.get("source") or "auto").lower()
    if wanted in ("auto", ""):
        wanted = sources.auto_pick(src)
    module = sources.get(wanted)
    if not module:
        return ("مصدر غير معروف: %s. المتاح: %s" % (wanted, ", ".join(sources.names()))), \
            build_case(cfg, "تحليل لوج", [])

    events, notes, err = module.collect(cfg, src, max_events)
    if err:
        notes.append("تحذير: %s" % err)

    # no Sysmon on the machine? fall back to the raw Event Log and say so
    fallback = (logs_cfg.get("fallback") or "").lower()
    if module.NAME == "sysmon" and (err or not events) and fallback and fallback != "sysmon":
        alt = sources.get(fallback)
        if alt:
            alt_events, alt_notes, alt_err = alt.collect(cfg, src, max_events)
            if alt_events:
                notes.append("Sysmon مش متاح أو مفيش أحداث Sysmon - رجعت للمصدر: %s" % fallback)
                notes.extend(alt_notes)
                module, events, err = alt, alt_events, alt_err
            else:
                notes.append("Sysmon ولا %s رجعوا أحداث." % fallback)

    # an exported Event Log that turns out to be Sysmon: switch to the Sysmon view
    if module.NAME == "windows" and events:
        sysmon_hits = sum(1 for e in events if "sysmon" in (e.get("provider") or "").lower())
        if sysmon_hits >= max(3, len(events) // 3):
            sysmon_mod = sources.get("sysmon")
            if sysmon_mod:
                events = [sysmon_mod.normalise_sysmon(e["id"], e.get("time"), e.get("provider"),
                                                      e.get("level"), e.get("message")) for e in events]
                module = sysmon_mod
                notes.append("الأحداث دي من Sysmon - اتحللت كـSysmon.")

    notes.insert(0, "المصدر المستخدم: %s" % module.NAME)
    analyser = ANALYSERS.get(module.NAME)
    findings, more = analyser(events) if analyser else ([], [])
    notes.extend(more)

    if logs_cfg.get("rules", True):
        rule_hits = rules.apply_rules(rules.load_rules(), events, module.NAME)
        if rule_hits:
            findings.extend(rule_hits)
            notes.append("قواعد الكشف: %d قاعدة اتطابقت (من rules/)" % len(rule_hits))

    if not findings and not err:
        notes.append("ملحوظة: مفيش حاجة لافتة في الملف ده - ممكن يكون Application log أو فترة هادية.")

    title = "تحليل %s" % TOOL_LABEL.get(module.NAME, module.NAME)
    case = build_case(cfg, title, findings, tools=[TOOL_LABEL.get(module.NAME, module.NAME)], notes=notes)
    return "\n".join(notes) + "\n\n" + render_findings(findings), case
