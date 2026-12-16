# -*- coding: utf-8 -*-
"""Talks to the local Ollama server. No internet, no API key, no account."""

import json
import urllib.error
import urllib.request


def _host(cfg):
    host = (cfg.get("ollama_host") or "http://127.0.0.1:11434").strip().rstrip("/")
    if not host.startswith("http"):
        host = "http://" + host
    return host


def _get(cfg, path, timeout=10):
    try:
        with urllib.request.urlopen(_host(cfg) + path, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None


def is_up(cfg):
    return _get(cfg, "/api/version") is not None


def models(cfg):
    data = _get(cfg, "/api/tags")
    if not data:
        return []
    return [m.get("name", "") for m in data.get("models", [])]


def _present(name, have):
    if not name:
        return False
    for got in have:
        if got == name or got.split(":")[0] == name.split(":")[0]:
            return True
    return False


def has_model(cfg, name=None):
    return _present(name or cfg.get("model"), models(cfg))


def resolve_model(cfg):
    """Primary model from config, else the lighter fallback, decided once per run."""
    if cfg.get("_model_active"):
        return cfg["_model_active"]
    want = (cfg.get("model") or "").strip()
    fallback = (cfg.get("model_fallback") or "").strip()
    have = models(cfg)
    active = want
    if have and want and not _present(want, have):
        if fallback and _present(fallback, have):
            print("[i] الموديل %s مش مسطّب - هستخدم البديل الأخف %s" % (want, fallback))
            active = fallback
        else:
            print("[!] الموديل %s مش مسطّب، ولا البديل %s. شغّل: ollama pull %s" % (want, fallback, want))
    cfg["_model_active"] = active
    return active


def chat(cfg, messages, tools=None, timeout=900, quiet=False):
    payload = {
        "model": resolve_model(cfg),
        "messages": messages,
        "stream": False,
        "keep_alive": cfg.get("keep_alive", "30m"),
        "options": {"temperature": cfg.get("temperature", 0.2), "num_ctx": cfg.get("num_ctx", 8192)},
    }
    if tools:
        payload["tools"] = tools
    req = urllib.request.Request(
        _host(cfg) + "/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:400]
        if not quiet:
            print("[!] الموديل رجّع خطأ %s: %s" % (exc.code, body))
            if exc.code == 404:
                print("    الموديل مش موجود. شغّل: ollama pull %s" % cfg.get("model"))
        return None
    except Exception as exc:
        if not quiet:
            print("[!] مش قادر أوصل لـ Ollama على %s (%s)" % (_host(cfg), exc))
            print("    افتح Ollama من قائمة ابدأ، أو شغّل: ollama serve")
        return None


def ask(cfg, system_prompt, user_prompt, timeout=900):
    """One-shot question. Returns text or None."""
    resp = chat(cfg, [{"role": "system", "content": system_prompt},
                      {"role": "user", "content": user_prompt}], timeout=timeout)
    if not resp:
        return None
    return ((resp.get("message") or {}).get("content") or "").strip() or None
