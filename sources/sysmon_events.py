# -*- coding: utf-8 -*-
"""Sysmon source: the events Sysmon writes (process create, network, DNS, registry).

Same normalised event as every other source, so the analysers and the detection
rules work on it without changes. Exported .evtx / .csv, or the live Sysmon log.
"""

import pathlib

from .windows_events import read_evtx, read_csv, read_live, normalise, pick

NAME = "sysmon"
DESCRIPTION = "Sysmon (Microsoft-Windows-Sysmon/Operational): process, network, DNS, registry, file"

# Sysmon event ids worth a name in the report
SYSMON_IDS = {
    1: "ProcessCreate", 2: "FileCreateTime", 3: "NetworkConnect", 5: "ProcessTerminate",
    6: "DriverLoad", 7: "ImageLoad", 8: "CreateRemoteThread", 9: "RawAccessRead",
    10: "ProcessAccess", 11: "FileCreate", 12: "RegistryCreateDelete", 13: "RegistrySetValue",
    14: "RegistryRename", 15: "FileCreateStreamHash", 17: "PipeCreated", 18: "PipeConnected",
    19: "WmiEventFilter", 20: "WmiEventConsumer", 21: "WmiEventConsumerToFilter",
    22: "DnsQuery", 23: "FileDelete", 25: "ProcessTampering", 26: "FileDeleteDetected",
}


def _fields(eid, pairs):
    fields = {"EventID": eid, "SysmonEvent": SYSMON_IDS.get(eid, "Unknown")}
    for key, names in (
        ("User", ("user", "المستخدم")),
        ("Image", ("image", "صورة")),
        ("CommandLine", ("commandline", "command line")),
        ("ParentImage", ("parentimage", "parent image")),
        ("ParentCommandLine", ("parentcommandline",)),
        ("DestinationIp", ("destinationip",)),
        ("DestinationPort", ("destinationport",)),
        ("DestinationHostname", ("destinationhostname",)),
        ("QueryName", ("queryname",)),
        ("TargetImage", ("targetimage",)),
        ("TargetObject", ("targetobject",)),
        ("Details", ("details",)),
        ("Hashes", ("hashes",)),
    ):
        value = pick(pairs, *names)
        if value:
            fields[key] = value
    return fields


def normalise_sysmon(eid, when, provider, level, message):
    event = normalise(eid, when, provider, level, message, source=NAME)
    event["fields"] = _fields(eid, event["pairs"])
    return event


def collect(cfg, target, max_events):
    notes = []
    src = str(target or "").strip()
    if src.lower() in ("live", "لايف"):
        rows, err = read_live(["Microsoft-Windows-Sysmon/Operational"], max_events)
        notes.append("المصدر: Sysmon log الحي على الجهاز")
        return [normalise_sysmon(*r) for r in rows], notes, err
    path = pathlib.Path(src).expanduser()
    if not path.exists():
        return [], notes, "الملف مش موجود: %s" % src
    notes.append("المصدر: %s (Sysmon)" % path.name)
    if path.suffix.lower() in (".evtx", ".evt"):
        rows, err = read_evtx(path, max_events)
    else:
        rows, err = read_csv(path, max_events)
    return [normalise_sysmon(*r) for r in rows], notes, err
