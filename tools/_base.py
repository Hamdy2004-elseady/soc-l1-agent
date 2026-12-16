# -*- coding: utf-8 -*-
"""Shared helpers for tool modules: finding the external programs and running them.

Every tool module in this folder uses these. Nothing here makes a policy decision
about what the agent may say - that lives in config/policy.md.
"""

import base64
import json
import os
import pathlib
import shutil
import subprocess

# ports a defender cares about, and why
PORT_NOTES = {
    21: ("FTP", "نص مكشوف (الباسورد بيعدي plain)"),
    22: ("SSH", "إدارة عن بعد - المفروض محصورة على السيرفرات"),
    23: ("Telnet", "نص مكشوف بالكامل - المفروض مقفول"),
    25: ("SMTP", "سيرفر ميل - لو مش مقصود يبقى مشكلة"),
    53: ("DNS", "لو مفتوح للكل ممكن يتستغل في amplification"),
    80: ("HTTP", "بدون تشفير - راجع هل المفروض HTTPS"),
    135: ("MSRPC", "بورت ويندوز إداري - مكشوف = سطح هجوم"),
    139: ("NetBIOS", "قديم - المفروض مقفول"),
    445: ("SMB", "أهم بورت للحركة الجانبية في الدومين (SMB relay / EternalBlue)"),
    1433: ("MSSQL", "قاعدة بيانات - المفروض مش مكشوفة على الشبكة"),
    3306: ("MySQL", "قاعدة بيانات - المفروض مش مكشوفة"),
    3389: ("RDP", "دخول ريموت - مكشوف = هدف تخمين باسورد"),
    5985: ("WinRM", "تنفيذ أوامر عن بعد - خطير لو مكشوف"),
    8080: ("HTTP-alt", "سيرفر ويب - راجع مين المفروض يوصل"),
}


def _exe(env_name, candidates, which_name):
    override = os.environ.get(env_name)
    if override:
        return override
    for c in candidates:
        if pathlib.Path(c).exists():
            return c
    return shutil.which(which_name)


def nmap_exe():
    return _exe("NMAP_EXE", [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"], "nmap")


def tshark_exe():
    return _exe("TSHARK_EXE", [r"C:\Program Files\Wireshark\tshark.exe",
                               r"C:\Program Files (x86)\Wireshark\tshark.exe"], "tshark")


def ps_exe():
    override = os.environ.get("PWSH_EXE")
    if override:
        return override
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    candidate = os.path.join(sysroot, r"System32\WindowsPowerShell\v1.0\powershell.exe")
    if pathlib.Path(candidate).exists():
        return candidate
    return shutil.which("powershell") or shutil.which("pwsh")


def run_cmd(cmd, timeout=300):
    """Run one program with an argument list. Never a shell string."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "", "not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % timeout
    except Exception as exc:
        return 1, "", str(exc)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def run_ps(script, timeout=240):
    """Run a fixed PowerShell script, passed encoded so quoting can never break it."""
    ps = ps_exe()
    if not ps:
        return 127, "", "PowerShell not found"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return run_cmd([ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-EncodedCommand", encoded], timeout)


def ps_json(script, timeout=240):
    rc, out, err = run_ps(script, timeout)
    if rc == 127:
        return None, err
    starts = [i for i in (out.find("{"), out.find("[")) if i >= 0]
    if not starts:
        return None, (err or out or "no output").strip()[:800]
    try:
        return json.loads(out[min(starts):]), ""
    except Exception as exc:
        return None, "could not parse PowerShell output: %s | %s" % (exc, out[:300])
