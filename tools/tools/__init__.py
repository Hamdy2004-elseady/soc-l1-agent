# -*- coding: utf-8 -*-
"""Tool registry.

A tool is one file in this folder. It needs two things:

    TOOL = {"name": "...", "description": "...", "parameters": {...}, "cli": "..."}
    def run(cfg, **kwargs) -> (text_for_the_model, case_dict)

The name and parameters are the JSON schema the model sees; "cli" is the word he
types (python agent.py <cli> ...). Everything else is discovered automatically, so
adding a file is the whole job - no list to edit, no import to add.
"""

import importlib
import pkgutil
import pathlib
import traceback

_MODULES = None


def _load():
    global _MODULES
    if _MODULES is not None:
        return _MODULES
    found = []
    here = pathlib.Path(__file__).resolve().parent
    for info in sorted(pkgutil.iter_modules([str(here)]), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module("." + info.name, __name__)
        except Exception as exc:
            print("[!] تعذّر تحميل tools/%s.py: %s" % (info.name, exc))
            continue
        if hasattr(mod, "TOOL") and hasattr(mod, "run"):
            found.append(mod)
    _MODULES = found
    return _MODULES


def modules():
    return _load()


def schemas():
    out = []
    for mod in _load():
        tool = dict(mod.TOOL)
        out.append({"type": "function", "function": tool})
    return out


def names():
    return [m.TOOL.get("name", "") for m in _load()]


def by_cli(word):
    for mod in _load():
        if (mod.TOOL.get("cli") or "").lower() == (word or "").lower():
            return mod
    return None


def by_name(name):
    for mod in _load():
        if mod.TOOL.get("name") == name:
            return mod
    return None


def dispatch(cfg, name, args):
    """Run a tool the model asked for. Never raises: a broken tool becomes a finding."""
    mod = by_name(name)
    if not mod:
        return "مفيش أداة بالاسم ده: %s. المتاح: %s" % (name, ", ".join(names())), None
    if not isinstance(args, dict):
        args = {}
    try:
        return mod.run(cfg, **args)
    except TypeError as exc:
        return "الأداة %s اتنادت بمعاملات غلط: %s" % (name, exc), None
    except Exception:
        return "الأداة %s وقعت:\n%s" % (name, traceback.format_exc(limit=3)), None
