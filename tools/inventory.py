# -*- coding: utf-8 -*-
"""Tool: plain inventory of his own lab subnet with nmap. Read-only, scope-limited.

This is the only tool that touches the network, and it refuses anything that is not
a private range listed in config/scope.txt. It does host discovery and a short port
list - no scripts, no version probing, no exploitation.
"""

import ipaddress
import re

from core import policy
from core.report import finding, build_case, render_findings
from tools._base import nmap_exe, run_cmd, PORT_NOTES

TOOL = {
    "name": "lab_inventory",
    "cli": "lab",
    "description": ("Plain inventory of his own lab subnet: which hosts are up and which of a short list of "
                    "ports are open. Only ranges listed in config/scope.txt, private addresses only. "
                    "No scripts, no exploitation."),
    "parameters": {"type": "object", "properties": {}, "required": []}
}

RISKY = {445: "High", 3389: "Medium", 5985: "High", 23: "High", 21: "Medium", 135: "Medium", 139: "Medium"}


def _valid_targets(cfg):
    allow_public = bool((cfg.get("inventory") or {}).get("allow_public_targets"))
    ranges = policy.load_scope()
    good, bad = [], []
    for item in ranges:
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            bad.append("%s (مش CIDR صحيح)" % item)
            continue
        if net.is_private or net.is_loopback:
            good.append(str(net))
        elif allow_public:
            good.append(str(net))
        else:
            bad.append("%s (مش شبكة خاصة - مرفوض)" % item)
    return good, bad


def _parse_grepable(text):
    hosts = {}
    for line in text.splitlines():
        if not line.startswith("Host:"):
            continue
        parts = line.split("\t")
        host = parts[0].split()[1] if len(parts[0].split()) > 1 else ""
        ports = []
        for chunk in parts:
            if chunk.startswith("Ports:"):
                for item in chunk[len("Ports:"):].split(","):
                    bits = item.split("/")
                    if len(bits) > 4 and bits[1] == "open":
                        ports.append((int(bits[0]), bits[4]))
        if host:
            hosts[host] = sorted(set(ports))
    return hosts


def run(cfg, **_):
    exe = nmap_exe()
    if not exe:
        msg = ("مش لاقي nmap. سطّبه من nmap.org/download.html (مجاني) واختار Npcap في الآخر، "
               "أو شيل الأداة دي واشتغل بالباقي.")
        return msg, build_case(cfg, "جرد شبكة اللاب", [finding("Info", "nmap مش مسطّب", msg, "", msg, "")])

    targets, rejected = _valid_targets(cfg)
    if not targets:
        msg = ("مفيش أي شبكة مسموح بيها في config/scope.txt. اكتب شبكة اللاب بتاعتك هناك، مثال:\n"
               "192.168.56.0/24\nوشوف شبكاتك بالأمر: ipconfig")
        return msg, build_case(cfg, "جرد شبكة اللاب", [finding("Info", "الـscope فاضي", msg, "", msg, "")])

    ports = (cfg.get("inventory") or {}).get("ports") or "22,80,135,139,443,445,3389,5985,8080"
    cmd = [exe, "-sT", "-Pn", "-T4", "--open", "-p", str(ports), "-oG", "-"] + targets
    rc, out, err = run_cmd(cmd, timeout=900)
    if rc != 0 and not out.strip():
        msg = "nmap فشل: %s" % (err.strip()[:400] or "rc=%s" % rc)
        return msg, build_case(cfg, "جرد شبكة اللاب", [finding("Info", "nmap فشل", msg, "", msg, "")])

    hosts = _parse_grepable(out)
    findings, notes = [], []
    notes.append("النطاقات المفحوصة: %s" % ", ".join(targets))
    notes.append("البورتات اللي بتتفحص: %s" % ports)
    if rejected:
        notes.append("نطاقات مرفوضة (مش خاصة أو مش CIDR): %s" % ", ".join(rejected))
    if not hosts:
        notes.append("مفيش أجهزة ردّت. اتأكد إن الـVMs شغالة وإن الشبكة في scope.txt صح "
                     "(VirtualBox Host-Only عادةً 192.168.56.0/24).")
        findings.append(finding("Info", "مفيش أجهزة ظاهرة", "0 host", "", "شغّل الـVM واتأكد من إعداد الشبكة", ""))
    else:
        notes.append("أجهزة ظاهرة: %d" % len(hosts))
        for host, plist in sorted(hosts.items()):
            if not plist:
                notes.append("- %s (مفيش بورتات من القايمة)" % host)
                continue
            notes.append("- %s: %s" % (host, ", ".join("%d/%s" % (p, s) for p, s in plist)))
        exposed = [(h, p, s) for h, plist in hosts.items() for p, s in plist if p in RISKY]
        for host, port, service in exposed:
            name, why = PORT_NOTES.get(port, (service, ""))
            findings.append(finding(RISKY[port], "%s مفتوح على %s" % (name, host),
                                    "بورت %d (%s) مفتوح" % (port, service),
                                    why or "بورت إداري مكشوف على الشبكة.",
                                    "لو الجهاز ده مش المفروض يقدم الخدمة دي: قفل البورت على الفايروول أو عطّل الخدمة",
                                    "service_discovery" if port in (445, 139) else "remote_services"))
        if not exposed:
            findings.append(finding("Info", "مفيش بورتات إدارية مكشوفة", "%d جهاز" % len(hosts),
                                    "اللي ظاهر من القايمة دي محتاج مراجعة عادية بس.",
                                    "كمّل: افتح Wireshark على نفس الشبكة وابص على الترافيك",
                                    ""))

    case = build_case(cfg, "جرد شبكة اللاب", findings, tools=["nmap"], notes=notes)
    return "\n".join(notes) + "\n\n" + render_findings(findings), case
