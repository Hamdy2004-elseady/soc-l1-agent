# -*- coding: utf-8 -*-
"""Tool: read a pcap with tshark and describe what is happening, defensively.

Looks for the things a SOC L1 actually looks for in a capture: beaconing (regular
callbacks), DNS anomalies, large transfers, unusual destination ports, plaintext
protocols, and one host touching many ports. It does not explain how to attack any
of it - findings come with what to check and what to fix.
"""

import csv
import io
import pathlib
import statistics

from core.report import finding, build_case, render_findings, human_bytes
from tools._base import tshark_exe, run_cmd, PORT_NOTES

TOOL = {
    "name": "analyze_pcap",
    "cli": "pcap",
    "description": ("Read a packet capture (.pcap/.pcapng) with tshark and summarise the traffic: who talked "
                    "to whom, protocols, beaconing, DNS anomalies, large transfers, unusual ports, plaintext "
                    "protocols. Defensive view only. Read-only."),
    "parameters": {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Path to the .pcap or .pcapng file"},
            "max_packets": {"type": "integer", "description": "Stop after this many packets (default from config)"}
        },
        "required": ["path"]
    }
}

FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "_ws.col.Protocol", "tcp.dstport",
          "udp.dstport", "frame.len", "dns.qry.name", "dns.qry.type", "dns.flags.rcode"]

COMMON_PORTS = {20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143, 161,
                389, 443, 445, 465, 514, 587, 636, 993, 995, 1433, 1521, 1900, 3306, 3389,
                5060, 5222, 5223, 5228, 5353, 5432, 5985, 5986, 8080, 8443, 8883}

PLAINTEXT = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 25: "SMTP", 514: "syslog"}


def _read_packets(path, max_packets):
    exe = tshark_exe()
    if not exe:
        return None, ("مش لاقي tshark. سطّب Wireshark (مجاني) من wireshark.org/download.html، "
                      "وبعدها اقرا الـpcap من غير ما تحتاج أدمن.")
    cmd = [exe, "-n", "-r", str(path), "-T", "fields", "-E", "separator=,", "-E", "quote=d",
           "-c", str(int(max_packets))]
    for field in FIELDS:
        cmd += ["-e", field]
    rc, out, err = run_cmd(cmd, timeout=600)
    if rc != 0 and not out.strip():
        return None, "tshark فشل: %s" % (err.strip()[:400] or "rc=%s" % rc)
    rows = list(csv.reader(io.StringIO(out)))
    packets = []
    for row in rows:
        if len(row) < len(FIELDS):
            row = row + [""] * (len(FIELDS) - len(row))
        try:
            ts = float(row[0])
        except ValueError:
            continue
        try:
            length = int(float(row[6]))
        except ValueError:
            length = 0
        packets.append({
            "ts": ts, "src": row[1], "dst": row[2], "proto": row[3] or "?",
            "dport": row[4] or row[5], "len": length, "qname": row[7],
            "qtype": row[8], "rcode": row[9],
        })
    return packets, (err.strip()[:300] if rc != 0 else "")


def _port_of(pkt):
    try:
        return int(pkt["dport"])
    except (TypeError, ValueError):
        return 0


def analyse_packets(packets, cfg):
    pcap_cfg = (cfg.get("pcap") or {})
    large_mb = float(pcap_cfg.get("large_transfer_mb") or 10)
    beacon_min = int(pcap_cfg.get("beacon_min_packets") or 10)
    findings, notes = [], []
    if not packets:
        return findings, notes

    span = packets[-1]["ts"] - packets[0]["ts"]
    total_bytes = sum(p["len"] for p in packets)
    notes.append("%d باكت، %s، على مدى %.0f ثانية" % (len(packets), human_bytes(total_bytes), span))

    convos, talkers, protos, dports = {}, {}, {}, {}
    for p in packets:
        key = (p["src"] or "?", p["dst"] or "?")
        entry = convos.setdefault(key, {"packets": 0, "bytes": 0, "proto": p["proto"], "ts": [], "ports": {}})
        entry["packets"] += 1
        entry["bytes"] += p["len"]
        entry["ts"].append(p["ts"])
        port = _port_of(p)
        if port:
            entry["ports"][port] = entry["ports"].get(port, 0) + 1
            dports[port] = dports.get(port, 0) + 1
        if p["src"]:
            talkers[p["src"]] = talkers.get(p["src"], 0) + p["len"]
        protos[p["proto"]] = protos.get(p["proto"], 0) + 1

    notes.append("البروتوكولات: " + ", ".join("%s ×%d" % (k, v) for k, v in
                                              sorted(protos.items(), key=lambda kv: -kv[1])[:8]))
    notes.append("أكبر المتكلمين: " + ", ".join("%s (%s)" % (k, human_bytes(v)) for k, v in
                                               sorted(talkers.items(), key=lambda kv: -kv[1])[:5]))

    # beaconing: same pair, regular gaps
    beacons = []
    for (src, dst), entry in convos.items():
        stamps = sorted(entry["ts"])
        if len(stamps) < beacon_min or not dst:
            continue
        gaps = [b - a for a, b in zip(stamps, stamps[1:]) if b - a > 0]
        if len(gaps) < beacon_min - 1:
            continue
        mean = statistics.mean(gaps)
        if mean < 2 or mean > 3600:
            continue
        spread = statistics.stdev(gaps) if len(gaps) > 1 else 0
        if mean and spread / mean < 0.2:
            port = max(entry["ports"].items(), key=lambda kv: kv[1])[0] if entry["ports"] else 0
            beacons.append((src, dst, port, mean, len(stamps)))
    if beacons:
        best = sorted(beacons, key=lambda b: -b[4])[:3]
        findings.append(finding("High", "نمط beaconing (اتصال دوري منتظم)",
                                "; ".join("%s -> %s:%s كل %.0f ثانية (%d باكت)" % b for b in best),
                                "الاتصال المنتظم بنفس الميعاد تقريبًا هو بصمة الـC2 (المخ بيستنى أوامر). "
                                "البرامج العادية نادرًا ما تبقى منتظمة بالشكل ده.",
                                "اتأكد من الـprocess اللي بيعمل الاتصال: netstat -ano | findstr %s ثم tasklist /fi \"pid eq <PID>\"، "
                                "ولو مش معروف احجب الـIP على الفايروول" % (best[0][1] if best else "IP"),
                                "app_layer_web"))

    # DNS anomalies
    qnames = {}
    nxdomain = 0
    txt = 0
    for p in packets:
        name = (p["qname"] or "").strip().lower()
        if name:
            qnames.setdefault(p["src"] or "?", set()).add(name)
        if str(p["rcode"]).strip() == "3":
            nxdomain += 1
        if str(p["qtype"]).strip() == "16":
            txt += 1
    if qnames:
        top = max(qnames.items(), key=lambda kv: len(kv[1]))
        long_names = sorted({n for names in qnames.values() for n in names if len(n) > 45})[:3]
        notes.append("DNS: %d اسم فريد، NXDOMAIN ×%d، TXT ×%d" % (
            len({n for names in qnames.values() for n in names}), nxdomain, txt))
        if len(top[1]) >= 100 or long_names:
            findings.append(finding("Medium", "DNS غير طبيعي",
                                    "أعلى مصدر %s طلب %d اسم مختلف%s" % (
                                        top[0], len(top[1]),
                                        (" - أمثلة طويلة: " + ", ".join(long_names)) if long_names else ""),
                                    "أسماء كتير أو طويلة وعشوائية = احتمال DNS tunneling أو DGA (malware بيسأل "
                                    "دومينز مولّدة) - أو تطبيق بيشتغل بشكل غلط.",
                                    "افتح الـDNS log على السيرفر، وشوف الأسماء دي بتروح فين، واحجب الدومين لو مش معروف",
                                    "dns_tunneling"))
        if nxdomain >= 50:
            findings.append(finding("Medium", "عدد كبير من NXDOMAIN (%d)" % nxdomain,
                                    "استعلامات لدومينز مش موجودة",
                                    "غالبًا malware بيدور على C2 مش شغال، أو DGA.",
                                    "راجع الجهاز اللي بيسأل، وخد baseline للأسماء الطبيعية على الشبكة",
                                    "fallback_channels"))
        if txt >= 30:
            findings.append(finding("Medium", "استعلامات DNS TXT كتير (%d)" % txt,
                                    "TXT مش شائع في الاستخدام العادي",
                                    "TXT من أشهر قنوات تسريب البيانات في DNS tunneling.",
                                    "راجع محتوى الاستعلامات على سيرفر الDNS",
                                    "dns_tunneling"))

    # large transfers
    big = [(k, v) for k, v in convos.items() if v["bytes"] >= large_mb * 1024 * 1024]
    if big:
        big.sort(key=lambda kv: -kv[1]["bytes"])
        findings.append(finding("Medium", "نقل بيانات كبير",
                                "; ".join("%s -> %s %s" % (k[0], k[1], human_bytes(v["bytes"])) for k, v in big[:3]),
                                "نقل كبير لبره الشبكة ممكن يكون تسريب بيانات (exfiltration) أو نسخة احتياطية شرعية - "
                                "الفرق بيتحدد بالجهاز والوقت والوجهة.",
                                "اتأكد من الجهاز والوجهة: لو مش سيرفر معروف، احجب الوجهة وراجع الجهاز",
                                "exfil_c2"))

    # unusual ports
    odd = [(p, c) for p, c in dports.items() if p not in COMMON_PORTS and c >= 5]
    if odd:
        odd.sort(key=lambda kv: -kv[1])
        detail = []
        for port, count in odd[:5]:
            name = PORT_NOTES.get(port, ("غير معروف", ""))[0]
            detail.append("%d/%s ×%d" % (port, name, count))
        findings.append(finding("Medium", "بورتات وجهة غير معتادة",
                                ", ".join(detail),
                                "بورتات غريبة بين جهازين محليين عادةً خدمة قديمة أو backdoor، ولبره الشبكة "
                                "ممكن تكون C2 على بورت غير قياسي.",
                                "شوف صاحب الاتصال: netstat -ano على الجهاز، وحدد الـprocess",
                                "nonstandard_port"))

    # plaintext
    plain = [(port, dports[port]) for port in PLAINTEXT if dports.get(port, 0) >= 3]
    if plain:
        findings.append(finding("Medium", "بروتوكولات بتعدي بدون تشفير",
                                ", ".join("%s (%d) ×%d" % (PLAINTEXT[p], p, c) for p, c in sorted(plain)),
                                "أي حد على نفس الشبكة يقدر يقرا المحتوى - والباسوردات في FTP/Telnet بتظهر plain.",
                                "امنع الخدمات دي أو حطها جوه VPN/TLS، وابحث عن أي باسورد اتسرّب في الكابتشر",
                                "network_sniffing"))

    # one host touching many ports = scan
    per_pair = {}
    for (src, dst), entry in convos.items():
        if dst:
            per_pair.setdefault((src, dst), set()).update(entry["ports"].keys())
    scanners = [(k, len(v)) for k, v in per_pair.items() if len(v) >= 20]
    if scanners:
        scanners.sort(key=lambda kv: -kv[1])
        findings.append(finding("High", "مصدر بيلمس بورتات كتير على نفس الجهاز",
                                "; ".join("%s -> %s (%d بورت)" % (k[0], k[1], n) for k, n in scanners[:3]),
                                "ده شكل port scan. لو المصدر جهاز في شبكتك يبقى فيه أداة فحص شغالة (أو مصاب)، "
                                "ولو من بره يبقى حد بيستكشف الشبكة.",
                                "حدد الجهاز المصدر، وشوف إيه اللي شغال عليه، وراجع لوجات الفايروول",
                                "service_discovery"))

    if not findings:
        findings.append(finding("Info", "مفيش نمط هجومي واضح في الكابتشر",
                                "اتقرأ %d باكت" % len(packets),
                                "الكابتشر نضيف من ناحية الأنماط المعروفة - مش معناه إن مفيش حاجة، بس مفيش دليل هنا.",
                                "لو بتدور على حاجة معينة، وسّع مدة الكابتشر أو فلتر على الجهاز المشكوك فيه",
                                ""))
    return findings, notes


def run(cfg, path=None, max_packets=None):
    max_packets = int(max_packets or (cfg.get("pcap") or {}).get("max_packets") or 200000)
    src = str(path or "").strip()
    if not src:
        return "محتاج مسار ملف .pcap أو .pcapng.", build_case(cfg, "تحليل ترافيك", [])
    p = pathlib.Path(src).expanduser()
    if not p.exists():
        return "الملف مش موجود: %s" % src, build_case(cfg, "تحليل ترافيك", [])
    if p.stat().st_size == 0:
        return "الملف فاضي (0 بايت).", build_case(cfg, "تحليل ترافيك", [])

    packets, err = _read_packets(p, max_packets)
    if packets is None:
        case = build_case(cfg, "تحليل ترافيك", [finding("Info", "مقدرتش أقرا الكابتشر", err, "", err, "")])
        return err, case
    findings, notes = analyse_packets(packets, cfg)
    if err:
        notes.append("تحذير من tshark: %s" % err)
    notes.insert(0, "المصدر: %s (%s)" % (p.name, human_bytes(p.stat().st_size)))
    case = build_case(cfg, "تحليل ترافيك (pcap)", findings, tools=["tshark"], notes=notes)
    return "\n".join(notes) + "\n\n" + render_findings(findings), case
