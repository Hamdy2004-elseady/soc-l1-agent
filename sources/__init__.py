# -*- coding: utf-8 -*-
"""Log sources. One file per source, all of them return the same normalised event.

Swapping the source is a config change: config/config.json -> "logs": {"source": "..."}
Available: auto | windows | sysmon | wazuh | syslog

A normalised event is a dict:
    id       EventID (int) or rule id (str)
    time     datetime or None
    provider who wrote it
    level    Information/Warning/Error/...
    message  the raw text
    pairs    every "Key: value" line found in the message (raw, for the analysers)
    fields   common names the detection rules match on (EventID, User, SourceIp, ...)
    source   which source produced it
"""

import importlib
import pkgutil
import pathlib

_SOURCES = None


def _load():
    global _SOURCES
    if _SOURCES is not None:
        return _SOURCES
    found = {}
    here = pathlib.Path(__file__).resolve().parent
    for info in sorted(pkgutil.iter_modules([str(here)]), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module("." + info.name, __name__)
        except Exception as exc:
            print("[!] تعذّر تحميل sources/%s.py: %s" % (info.name, exc))
            continue
        name = getattr(mod, "NAME", None)
        if name and hasattr(mod, "collect"):
            found[name] = mod
    _SOURCES = found
    return found


def names():
    return sorted(_load().keys())


def get(name):
    return _load().get((name or "").lower())


def auto_pick(target):
    """Guess the source from the file name. Config can always override this."""
    name = str(target or "").lower()
    if name in ("live", "لايف"):
        return "sysmon"      # Sysmon is the primary Windows source; it falls back to the raw Event Log
    if "sysmon" in name:
        return "sysmon"
    if "wazuh" in name or "alerts" in name and name.endswith(".json"):
        return "wazuh"
    if name.endswith((".evtx", ".evt")):
        return "windows"
    if name.endswith(".json"):
        return "wazuh"
    if any(word in name for word in ("auth.log", "syslog", "messages", "secure")):
        return "syslog"
    if name.endswith((".csv", ".tsv")):
        return "windows"
    if name.endswith(".log"):
        return "syslog"
    return "windows"
