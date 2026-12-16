#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
soc-l1-agent - a local SOC L1 analyst that runs on your own laptop.

Defensive only: it reads logs, reads pcaps, checks this machine's hardening, and
inventories your own lab subnet. It does not exploit anything and does not run
arbitrary commands.

    python agent.py                 menu (this is what run.bat opens)
    python agent.py check           hardening check of this Windows box
    python agent.py logs <file>     exported .evtx / .csv event log, or a syslog file
    python agent.py logs live       the local Security log (needs admin)
    python agent.py pcap <file>     .pcap / .pcapng
    python agent.py lab             plain inventory of the subnet in config/scope.txt
    python agent.py chat            talk to the analyst (it can call the tools)
    python agent.py doctor          is everything installed and running
    python agent.py tools           list the tools it knows
"""

import pathlib
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from core import config, llm, ollama, policy, report  # noqa: E402
from core import rules as rules_mod  # noqa: E402
from tools import by_cli, dispatch, modules, names, schemas  # noqa: E402

BAR = "=" * 62


# ------------------------------------------------------------------ output

def banner(cfg):
    print(BAR)
    print(" SOC L1 Agent - محلل أمني دفاعي محلي")
    print(" الموديل: %s   |   دفاعي فقط: بيقرا ويشرح، مش بيهاجم" % cfg.get("model"))
    print(BAR)


def print_case(cfg, case, evidence):
    print("\n---- الدليل اللي اتقرأ ----")
    print(evidence.strip() or "(مفيش)")
    print("\n---- الخلاصة ----")
    print("1) إيه اللي حصل: %d ملاحظة، أعلاها %s" % (len(case.get("findings") or []), case.get("severity")))
    print("2) الخطورة: %s" % case.get("severity"))
    print("3) الخطوات الجاية:")
    if case.get("next_steps"):
        for i, step in enumerate(case["next_steps"], 1):
            print("   %d. %s" % (i, step))
    else:
        print("   - مفيش خطوات مطلوبة")
    print("4) القرار: %s" % (case.get("decision") or "-"))
    if case.get("mitre"):
        print("   MITRE ATT&CK: %s" % ", ".join(case["mitre"]))


def explain(cfg, case, evidence):
    """Model chain: local Ollama, then the free cloud providers that have keys.

    Findings stand on their own if nothing answers - this only writes the narrative.
    """
    if not cfg.get("explain_with_model", True):
        return None
    prompt = policy.build_explain_prompt(cfg, case.get("title"), evidence)
    system = policy.build_system_prompt(cfg, names())
    print("\n[i] بيسأل الموديل يشرح...")
    text, who, notes = llm.explain(cfg, system, prompt)
    for note in notes:
        print("    - %s" % note)
    if text:
        print("[i] الشرح جاي من: %s" % who)
        case["answered_by"] = who
        return text
    print("[i] مفيش موديل رد (محلي ولا سحابي). التحليل فوق من الأدوات وكفاية - التقرير اتحفظ.")
    case["answered_by"] = "الأدوات فقط (مفيش موديل)"
    return None


def finish(cfg, case, evidence, analysis, tool_names):
    if case.get("answered_by"):
        print("\n[i] الرد من: %s" % case["answered_by"])
    if analysis:
        print("\n---- شرح المحلل ----")
        print(analysis.strip())
    path = report.save_report(cfg, case, evidence, analysis)
    if path:
        print("\n[i] التقرير اتحفظ: %s" % path)
    print("\n5) التذكرة جاهزة في التقرير (Problem / Analysis / Action / Result).")


def run_tool(cfg, module, kwargs):
    tool_name = module.TOOL.get("name")
    label = module.TOOL.get("cli")
    print("\n[i] بشغّل %s ..." % tool_name)
    evidence, case = module.run(cfg, **kwargs)
    if case is None:
        case = report.build_case(cfg, tool_name, [], tools=[tool_name])
    if not case.get("tools"):
        case["tools"] = [tool_name]
    print_case(cfg, case, evidence)
    analysis = explain(cfg, case, evidence)
    finish(cfg, case, evidence, analysis, [tool_name])
    return case


# ------------------------------------------------------------------ chat

def chat(cfg, first_message=None):
    banner(cfg)
    print("اكتب سؤالك، أو المسار لو عندك ملف. 'خروج' للخروج.\n")
    if not ollama.is_up(cfg):
        print("[!] Ollama مش شغال. افتحه من قائمة ابدأ أو شغّل: ollama serve")
        return
    system = policy.build_system_prompt(cfg, names())
    messages = [{"role": "system", "content": system}]
    pending = first_message
    while True:
        if pending:
            text, pending = pending, None
        else:
            try:
                text = input("انت> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return
        if not text:
            continue
        if text.lower() in ("خروج", "exit", "quit", "q"):
            return
        messages.append({"role": "user", "content": text})
        for _ in range(int(cfg.get("max_tool_steps") or 6)):
            resp = ollama.chat(cfg, messages, schemas())
            if not resp:
                break
            message = resp.get("message") or {}
            calls = message.get("tool_calls") or []
            content = (message.get("content") or "").strip()
            if not calls:
                print("\n%s\n" % (content or "(مفيش رد)"))
                messages.append({"role": "assistant", "content": content})
                break
            messages.append(message)
            for call in calls:
                fn = call.get("function") or {}
                name = fn.get("name") or ""
                args = fn.get("arguments")
                if isinstance(args, str):
                    try:
                        import json as _json
                        args = _json.loads(args)
                    except Exception:
                        args = {}
                print("[أداة] %s %s" % (name, args or ""))
                evidence, case = dispatch(cfg, name, args or {})
                if case:
                    print_case(cfg, case, evidence)
                    report.save_report(cfg, case, evidence, "")
                messages.append({"role": "tool", "tool_name": name, "content": (evidence or "")[:8000]})


# ------------------------------------------------------------------ doctor

def doctor(cfg):
    from tools._base import nmap_exe, ps_exe, tshark_exe
    banner(cfg)
    print("1) ملف الإعدادات: %s" % ("موجود" if config.CONFIG_FILE.exists() else "مش موجود (بيستخدم الافتراضي)"))
    print("2) الموديل في الإعدادات: %s" % cfg.get("model"))
    if ollama.is_up(cfg):
        have = ollama.models(cfg)
        print("   Ollama: شغال. الموديلات المسطبة: %s" % (", ".join(have) or "مفيش ولا واحد"))
        print("   الموديل الأساسي: %s (%s)" % (cfg.get("model"),
                                               "مسطّب" if ollama.has_model(cfg) else "مش مسطّب"))
        print("   البديل الأخف: %s (%s)" % (cfg.get("model_fallback"),
                                             "مسطّب" if ollama.has_model(cfg, cfg.get("model_fallback")) else "مش مسطّب"))
        if not ollama.has_model(cfg):
            print("   [!] شغّل: ollama pull %s" % cfg.get("model"))
    else:
        print("   [!] Ollama مش شغال. افتحه من قائمة ابدأ، أو شغّل: ollama serve")
    print("3) tshark: %s" % (tshark_exe() or "مش لاقيه - سطّب Wireshark"))
    print("4) nmap: %s" % (nmap_exe() or "مش لاقيه - سطّب nmap (اختياري، للجرد بس)"))
    print("5) PowerShell: %s" % (ps_exe() or "مش لاقيه"))
    scope = policy.load_scope()
    print("6) scope.txt: %s" % (", ".join(scope) if scope else "فاضي - اكتب شبكة اللاب بتاعتك"))
    print("7) الأدوات المتاحة: %s" % ", ".join(names()))
    print("   قواعد الكشف في rules/: %d قاعدة" % len(rules_mod.load_rules()))
    print("8) التقارير بتتحفظ في: %s" % config.path("reports"))
    print("\nلو كل حاجة فوق تمام: شغّل  python agent.py check")


# ------------------------------------------------------------------ menu

def menu(cfg):
    banner(cfg)
    print("1) فحص تحصين الويندوز على الجهاز ده        (check)")
    print("2) تحليل لوج ويندوز أو syslog                (logs)")
    print("3) تحليل كابتشر شبكة                         (pcap)")
    print("4) جرد شبكة اللاب                             (lab)")
    print("5) تطبيق قواعد الكشف على لوج                  (sigma)")
    print("6) فحص سمعة IP أو hash                        (intel)")
    print("7) اتكلم مع المحلل                            (chat)")
    print("8) فحص الإعدادات                              (doctor)")
    print("0) خروج")
    choice = input("\nاختار رقم: ").strip()
    if choice == "1":
        return run_tool(cfg, by_cli("check"), {})
    if choice in ("2", "3"):
        path = input("مسار الملف: ").strip().strip('"')
        if not path:
            return None
        return run_tool(cfg, by_cli("logs" if choice == "2" else "pcap"), {"source" if choice == "2" else "path": path})
    if choice == "4":
        return run_tool(cfg, by_cli("lab"), {})
    if choice == "5":
        path = input("مسار اللوج (أو list لعرض القواعد): ").strip().strip('"')
        return run_tool(cfg, by_cli("sigma"), {"path": path or "list"})
    if choice == "6":
        indicator = input("IP أو hash: ").strip()
        return run_tool(cfg, by_cli("intel"), {"indicator": indicator})
    if choice == "7":
        return chat(cfg)
    if choice == "8":
        return doctor(cfg)
    return None


# ------------------------------------------------------------------ main

def main(argv):
    cfg = config.load()
    args = [a for a in argv[1:] if a not in ("--no-model",)]
    if "--no-model" in argv:
        cfg["explain_with_model"] = False

    if not args:
        return menu(cfg)

    word = args[0].lower()
    rest = args[1:]

    if word in ("doctor", "doctors", "فحص"):
        return doctor(cfg)
    if word in ("tools", "list"):
        for mod in modules():
            print("%-10s %-20s %s" % (mod.TOOL.get("cli"), mod.TOOL.get("name"), mod.TOOL.get("description", "")[:90]))
        return None
    if word in ("chat", "شات"):
        return chat(cfg, " ".join(rest) if rest else None)
    if word in ("help", "-h", "--help"):
        print(__doc__)
        return None

    # a file path on its own -> pick the right tool by extension
    if word.endswith((".pcap", ".pcapng", ".cap")):
        return run_tool(cfg, by_cli("pcap"), {"path": args[0]})
    if word.endswith((".evtx", ".evt", ".csv", ".log", ".txt")):
        return run_tool(cfg, by_cli("logs"), {"source": args[0]})

    module = by_cli(word)
    if not module:
        print("أمر مش معروف: %s" % word)
        print("الأوامر: check | logs <file> | pcap <file> | lab | sigma <file|list> | intel <ip|hash> | chat | doctor | tools")
        return None

    cli = module.TOOL.get("cli")
    if cli == "logs":
        log_source = None
        if "--log-source" in rest:
            i = rest.index("--log-source")
            log_source = rest[i + 1] if len(rest) > i + 1 else None
            rest = rest[:i] + rest[i + 2:]
        return run_tool(cfg, module, {"source": rest[0] if rest else None, "log_source": log_source})
    if cli == "pcap":
        return run_tool(cfg, module, {"path": rest[0] if rest else None})
    if cli == "sigma":
        return run_tool(cfg, module, {"path": rest[0] if rest else "list"})
    if cli == "intel":
        return run_tool(cfg, module, {"indicator": rest[0] if rest else None})
    return run_tool(cfg, module, {})


if __name__ == "__main__":
    try:
        main(sys.argv)
    except KeyboardInterrupt:
        print("\nتمام، خرجت.")
