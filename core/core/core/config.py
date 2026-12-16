# -*- coding: utf-8 -*-
"""Loads config/config.json. Everything tunable lives there, not in the code."""

import json
import os
import pathlib
import sys

ROOT = pathlib.Path(os.environ.get("AGENT_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
CONFIG_FILE = ROOT / "config" / "config.json"

DEFAULTS = {
    "model": "qwen3.5:4b",
    "ollama_host": "http://127.0.0.1:11434",
    "num_ctx": 8192,
    "temperature": 0.2,
    "keep_alive": "30m",
    "max_tool_steps": 6,
    "explain_with_model": True,
    "save_reports": True,
    "language": "ar",
    "logs": {"max_events": 2000},
    "pcap": {"max_packets": 200000, "large_transfer_mb": 10, "beacon_min_packets": 10},
    "inventory": {"ports": "22,23,53,80,135,139,443,445,3389,5985,8080", "allow_public_targets": False},
    "escalation": {
        "High": "Escalate to L2 - فيه دليل قوي على نشاط مش طبيعي",
        "Medium": "Escalate to L2 بعد ما تخلص الخطوات، أو اقفلها low priority لو مفيش تكرار",
        "Low": "Close as low priority - راجعها لو اتكررت",
        "Info": "Close as false positive - مفيش دليل على هجوم"
    }
}


def _merge(base, extra):
    out = dict(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load():
    cfg = dict(DEFAULTS)
    if not CONFIG_FILE.exists():
        print("[!] مفيش ملف config/config.json - هشتغل بالإعدادات الافتراضية.")
        return cfg
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        print("[!] config/config.json فيه غلطة في السطر %d: %s" % (exc.lineno, exc.msg))
        print("    صلّحه أو امسحه، وهشتغل بالإعدادات الافتراضية.")
        return cfg
    except Exception as exc:
        print("[!] مقدرتش أقرا config/config.json: %s" % exc)
        return cfg
    cfg = _merge(cfg, raw)
    env_model = os.environ.get("AGENT_MODEL")
    if env_model:
        cfg["model"] = env_model
    return cfg


def path(*parts):
    return ROOT.joinpath(*parts)


def ensure_dirs():
    for name in ("reports",):
        path(name).mkdir(parents=True, exist_ok=True)


def read_text(rel_path, fallback=""):
    p = path(rel_path)
    try:
        return p.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return fallback
    except Exception as exc:
        print("[!] مقدرتش أقرا %s: %s" % (rel_path, exc))
        return fallback


def reload_hint():
    return "عدّلت الإعدادات؟ شغّل الأمر تاني، مفيش حاجة محتاجة إعادة تشغيل."
