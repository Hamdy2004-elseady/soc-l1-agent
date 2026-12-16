# -*- coding: utf-8 -*-
"""The model chain: local Ollama first, then free cloud APIs if the local one fails.

The order and every provider live in config/config.json ("providers"), never here.
A provider with no key is skipped silently. With no internet the cloud entries are
skipped and he gets the local answer - or a plain message, never a stack trace.

Every answer says which model produced it.
"""

import json
import socket
import urllib.error
import urllib.request

from . import config, ollama

DEFAULT_ORDER = ["ollama", "groq", "google"]


def secrets(cfg):
    """Keys from config/secrets.json, then config.json, then the environment."""
    out = {}
    path = config.path("config/secrets.json")
    if path.exists():
        try:
            out.update(json.loads(path.read_text(encoding="utf-8-sig")))
        except Exception as exc:
            print("[!] config/secrets.json مش مقروء: %s" % exc)
    import os
    for env_name, key in (("GROQ_API_KEY", "groq_key"), ("GOOGLE_API_KEY", "google_key"),
                          ("VT_API_KEY", "virustotal_key"), ("ABUSEIPDB_KEY", "abuseipdb_key")):
        if os.environ.get(env_name):
            out.setdefault(key, os.environ[env_name])
    return out


def _online():
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return True
    except Exception:
        return False


def _post_json(url, payload, headers, timeout):
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 headers=dict({"Content-Type": "application/json"}, **headers),
                                 method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _groq(cfg, prov, system, prompt, timeout):
    key = prov.get("api_key") or ""
    if not key:
        return None, "Groq: مفيش مفتاح"
    body = {"model": prov.get("model"), "temperature": (cfg.get("temperature") or 0.2),
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]}
    data = _post_json((prov.get("base_url") or "https://api.groq.com/openai/v1").rstrip("/")
                      + "/chat/completions", body, {"Authorization": "Bearer " + key}, timeout)
    text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    return (text.strip() or None), "Groq: %s" % prov.get("model")


def _google(cfg, prov, system, prompt, timeout):
    key = prov.get("api_key") or ""
    if not key:
        return None, "Google: مفيش مفتاح"
    base = (prov.get("base_url") or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
    url = "%s/models/%s:generateContent" % (base, prov.get("model"))
    body = {"system_instruction": {"parts": [{"text": system}]},
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": (cfg.get("temperature") or 0.2)}}
    data = _post_json(url, body, {"x-goog-api-key": key}, timeout)
    candidates = data.get("candidates") or []
    parts = ((candidates[0] if candidates else {}).get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    return (text.strip() or None), "Google AI Studio: %s" % prov.get("model")


def explain(cfg, system, prompt):
    """Try each provider in the configured order. Returns (text, who_answered, notes)."""
    providers = cfg.get("providers") or {}
    order = providers.get("order") or DEFAULT_ORDER
    timeout = int(providers.get("timeout_seconds") or 120)
    local_timeout = int(providers.get("local_timeout_seconds") or 240)
    keys = secrets(cfg)
    notes = []
    online = None

    for name in order:
        name = str(name).lower()
        if name == "ollama":
            if not ollama.is_up(cfg):
                notes.append("المحلي: Ollama مش شغال")
                continue
            text = ollama.ask(cfg, system, prompt, timeout=local_timeout)
            if text:
                return text, "محلي (Ollama): %s" % ollama.resolve_model(cfg), notes
            notes.append("المحلي: مردّش أو أخد وقت أطول من %d ثانية" % local_timeout)
            continue

        prov = dict(providers.get(name) or {})
        if not prov:
            continue
        prov["api_key"] = prov.get("api_key") or keys.get("%s_key" % name, "")
        if not prov.get("api_key"):
            notes.append("%s: مفيش مفتاح - اتخطى" % name)
            continue
        if online is None:
            online = _online()
        if not online:
            notes.append("%s: مفيش إنترنت - اتخطى" % name)
            continue
        try:
            if name == "groq":
                text, label = _groq(cfg, prov, system, prompt, timeout)
            elif name == "google":
                text, label = _google(cfg, prov, system, prompt, timeout)
            else:
                notes.append("%s: مزوّد مش معروف - اتخطى" % name)
                continue
        except urllib.error.HTTPError as exc:
            notes.append("%s: خطأ %s %s" % (name, exc.code, exc.read().decode("utf-8", "replace")[:160]))
            continue
        except Exception as exc:
            notes.append("%s: %s" % (name, exc))
            continue
        if text:
            return text, label, notes
        notes.append("%s: رد فاضي" % name)
    return None, None, notes
