# -*- coding: utf-8 -*-
"""Builds the system prompt out of editable files: prompts/ + config/policy.md.

Nothing about what the agent may or may not say is written in Python. If you want
to change its behaviour, edit config/policy.md (rules) or prompts/*.md (persona and
answer shape). This module only glues them together.
"""

from . import config


def _section(title, body):
    body = (body or "").strip()
    if not body:
        return ""
    return "## %s\n%s\n" % (title, body)


def build_system_prompt(cfg, tool_names):
    persona = config.read_text("prompts/system.md")
    rules = config.read_text("config/policy.md")
    shape = config.read_text("prompts/analyst.md")
    parts = [_section("الدور", persona), _section("القواعد (من config/policy.md)", rules),
             _section("شكل الإجابة (من prompts/analyst.md)", shape)]
    facts = [
        "الموديل اللي بتشتغل عليه: %s (محلي، بدون إنترنت)." % cfg.get("model"),
        "الأدوات المتاحة لك: %s." % (", ".join(tool_names) if tool_names else "مفيش"),
        "لغة الإجابة الافتراضية: %s (لو المستخدم كتب بلغة تانية جاوبه بنفس لغته)." % cfg.get("language", "ar"),
        "لو ملف القواعد فوق فاضي، اشتغل بمبدأ واحد: دفاعي فقط، ومتقولش أي حاجة هجومية.",
    ]
    parts.append(_section("حقائق التشغيل", "\n".join("- " + f for f in facts)))
    return "\n".join(p for p in parts if p).strip()


def build_explain_prompt(cfg, case_title, findings_text, extra=""):
    template = config.read_text("prompts/explain.md")
    if not template.strip():
        template = ("اقرا نتايج الأدوات دي واكتب تحليل SOC L1 قصير: إيه اللي حصل، الخطورة وليه، "
                    "الخطوات الجاية، والقرار.\n\n{findings}")
    return template.replace("{title}", case_title or "").replace("{findings}", findings_text or "").replace("{extra}", extra or "")


def load_scope():
    """Reads config/scope.txt - the only ranges the inventory tool will ever touch."""
    text = config.read_text("config/scope.txt")
    ranges = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            ranges.append(line)
    return ranges
