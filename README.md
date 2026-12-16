# SOC L1 Agent

A local, offline SOC L1 analyst for Windows. It reads event logs, packet captures and the
machine's own security posture, then answers in the shape a tier-1 analyst actually writes:
what happened, how bad, what to check next, escalate or close, and the ticket.

Defensive only. It does not exploit anything, does not run commands the model asks for, and
does not touch a network it was not pointed at.

**Status, plainly:** the analysis engines are tested against fixture logs, captures and
machine output. The Windows-specific calls (the setup script, the live PowerShell queries,
the real `nmap` and `tshark` binaries) have **not** been run on a real Windows machine yet.
Treat the first run as a test run.

## What it does

- **Log analysis** - Windows Event Log, Sysmon, Wazuh alerts, or Linux syslog. Covers failed
  and successful logons (4625/4624), special privileges (4672), new accounts (4720), services
  installed (7045), log cleared (1102), process creation (4688). Detects brute force, password
  spray, success-after-failure, RDP use, services installed outside `C:\Windows`, and
  suspicious command lines.
- **Traffic analysis** - reads a `.pcap`/`.pcapng` with `tshark`: beaconing (regular callback
  intervals), DNS anomalies (long or random names, NXDOMAIN bursts, TXT queries), large
  transfers, unusual destination ports, plaintext protocols, one host touching many ports.
- **Hardening check** - SMBv1, SMB signing, open shares, local administrators, Defender
  status, firewall profiles, unsigned services, RDP, UAC, accounts with no password. Every
  finding carries the command that fixes it. Read-only; nothing is changed.
- **Lab inventory** - plain `nmap` inventory of the ranges listed in `config/scope.txt`,
  private addresses only.
- **Detection rules** - six Sigma-shaped rules in `rules/*.json`, applied to any log, with a
  tool that reports which rules matched and which did not.
- **Reputation lookup** - VirusTotal and AbuseIPDB for one IP or file hash, when API keys are
  present. Skipped cleanly when they are not.

Every finding carries a MITRE ATT&CK technique. The technique names live in
`config/attack.json` as data; the code refers to a key.

## How it answers

Findings and their numbers are produced by the code, deterministically. The language model
writes the narrative and the ticket, so a weak or offline model never changes the facts.
Every result follows five parts:

1. What happened, in plain language
2. Severity (Low / Medium / High) with the reason
3. What to check next, as concrete steps
4. Escalate to L2, or close as a false positive
5. The ticket: Problem / Analysis / Action taken / Result

## Requirements

- Windows 10 or 11, Python 3.9+ (standard library only - nothing to `pip install`)
- About 10 GB of disk, and a one-time internet connection of about 5 GB for the model
- Wireshark (free) for packet analysis; `nmap` (optional) for the inventory

## Install

1. Install Ollama once, from the official page: <https://ollama.com/download/windows>
   (one click, no account, no card). Setup never downloads or runs an installer for you.
2. Put this folder anywhere, e.g. `C:\soc-l1-agent`, and double-click **`setup.bat`**.
   It checks the machine, starts Ollama, pulls the local model (about 5 GB, once) and runs a
   self-test. It changes no Windows settings.
3. Double-click **`run.bat`** from then on.

Sysmon (recommended - it is the primary log source): download it from
<https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>, then in an administrator
PowerShell run `.\Sysmon64.exe -accepteula -i`. Details in `docs/sysmon.md`.

First command to run:

```
run.bat check
```

## Commands

| Command | What it does |
|---|---|
| `run.bat` | menu |
| `run.bat check` | hardening check of this machine |
| `run.bat logs <file>` | Sysmon / Event Log / Wazuh / syslog |
| `run.bat logs live` | the live local log (needs administrator) |
| `run.bat sigma <file>` | apply the rules in `rules/` to a log |
| `run.bat pcap <file>` | traffic analysis with tshark |
| `run.bat lab` | inventory of the ranges in `config/scope.txt` |
| `run.bat intel <ip\|hash>` | VirusTotal / AbuseIPDB lookup |
| `run.bat chat` | talk to the analyst; it can call the tools |
| `run.bat doctor` | check that everything is installed |
| `run.bat tools` | list the registered tools |

Reports are saved as Markdown in `reports/`.

## Example output

```
---- الدليل اللي اتقرأ ----
المصدر المستخدم: windows
المدى الزمني: 2026-12-16 10:01 -> 2026-12-16 10:21 (13 حدث)
الأحداث المهمة: 4625 Failed logon ×7, 4624 Successful logon ×1, 7045 Service installed ×1

[!!] High - 7 محاولة دخول فاشلة على ali في وقت قصير
     الدليل: الحساب ali من 192.168.56.10 - 7 محاولة، منها ٥+ خلال ١٠ دقايق
     MITRE ATT&CK: T1110 Brute Force
     الحل: راجع Account Lockout Policy، اقفل الحساب مؤقتًا، وامنع المصدر 192.168.56.10

1) إيه اللي حصل: 5 ملاحظة، أعلاها High
2) الخطورة: High
3) الخطوات الجاية: ...
4) القرار: Escalate to L2 - فيه دليل قوي على نشاط مش طبيعي
```

The findings, evidence, MITRE mapping and the five-part summary are generated by the code;
the model adds the written analysis and the ticket on top.

## Structure, and where the next thing goes

```
agent.py          command line, menu, the analyst loop
core/             config, policy loading, Ollama client, model chain, findings, rules engine
tools/            one file per tool - drop a file in, it is registered automatically
sources/          one file per log source, all returning the same normalised event
rules/            Sigma-shaped detection rules (JSON)
prompts/          system prompt, answer shape, explanation prompt
config/           config.json, policy.md, scope.txt, attack.json
docs/             Sysmon and Wazuh install notes
reports/          generated reports
```

- New tool: add `tools/mytool.py` with a `TOOL` dict and a `run(cfg, **kwargs)` function.
- New log source: add `sources/mysource.py` with `NAME` and `collect(...)`, then point
  `"logs": {"source": "mysource"}` at it.
- New detection rule: add a `.json` file in `rules/` (see `rules/README.md`).
- New technique: one line in `config/attack.json`.

## Model

Default `qwen3:8b`, lighter fallback `qwen3:4b`, both set in `config/config.json`, context
window pinned to 8192. On 16 GB of RAM and a 6 GB GPU the model is partly offloaded to system
RAM: it works, but it is slower than a hosted model - roughly 20 to 60 seconds per answer.

A model chain sits in front of the explanation step: local Ollama first, then Groq, then
Google AI Studio, in the order set in `config/config.json`. Any provider without a key is
skipped silently, and every answer states which model produced it. The cloud providers need
internet, so they work on a cafe connection and not outside it; with no internet the local
answer is used.

## Behaviour policy

What the agent will and will not say lives in `config/policy.md`, read verbatim into the
system prompt on every run. It is a plain text file: add a line, delete a line, reword a
rule, save, run again. Nothing in the Python encodes a policy.

The limits that are in code are structural rather than editorial: tools are fixed functions,
the model cannot ask for a shell command, `nmap` accepts only private ranges listed in
`config/scope.txt`, and every tool is read-only.

## Limitations

- A 4-8B model on a laptop is a decent writer and a poor reasoner. It ties findings together
  and writes the ticket; it will not solve a complex intrusion on its own.
- The Windows-specific paths are untested on real hardware, as stated at the top.
- Live log analysis needs administrator rights. Reading exported `.evtx` files does not.
- The inventory tool is an inventory: no full port scans, no NSE scripts, no exploitation.
- This is not a SIEM replacement. It is for one machine and for learning the workflow.

---

## النسخة العربية


محلل أمني دفاعي شغال محلي على لابتوبك. بدون إنترنت بعد تنزيل الموديل، بدون حساب، وبدون فلوس.

بيقرا **لوجات** (Sysmon / Windows Event Log / Wazuh / syslog)، بيقرا **كابتشر شبكة** بـtshark،
بيفحص **تحصين الجهاز**، وبيعمل **جرد لشبكة اللاب** بتاعتك. وكل نتيجة بتطلع بشكل تذكرة SOC:

> إيه اللي حصل ← الخطورة وليه ← الخطوات الجاية ← Escalate ولا Close ← التذكرة (Problem / Analysis / Action / Result)

**دفاعي فقط.** مش بيهاجم، مش بيعمل exploit، ومش بينفّذ أوامر من الموديل.

---

## المتطلبات

- ويندوز 10 أو 11، بايثون 3.9+ (مفيش أي مكتبة تتنزّل - كل حاجة من المكتبة القياسية)
- حوالي ١٠ جيجا مساحة، ونت مرة واحدة بحجم ~٥ جيجا
- Wireshark (مجاني) لتحليل الترافيك، و nmap (اختياري) للجرد

## التسطيب

1. نزّل Ollama مرة واحدة من الصفحة الرسمية: https://ollama.com/download/windows
   (دوسة واحدة، بدون حساب وبدون كارت). السكربت مش بينزّل ولا بيشغّل أي مثبّت بدالك.
2. حط الفولدر في أي مكان، مثلاً `C:\soc-l1-agent`، ودابل كليك على **`setup.bat`** واستنى.
   بيتأكد إن Ollama شغال، وينزّل الموديل `qwen3:8b` (حوالي ٥ جيجا مرة واحدة)، ويعمل فحص للنظام.
   مش بيغيّر أي إعداد في ويندوز.
3. دابل كليك على **`run.bat`** كل مرة.

**ملحوظة:** لو كنت مسطّب نسخة ١٤ ديسمبر القديمة، مش هتنزّل حاجة زيادة - نفس Ollama، وممكن تمسح
الفولدر القديم بعد ما تتأكد إن الجديد شغال.

## الموديل (اقرا ده، مهم)

الافتراضي **`qwen3:8b`** (حوالي ٥.٢ جيجا) وفي البديل الأخف **`qwen3:4b`** (٢.٥ جيجا).
الاتنين بيتغيّروا من سطر واحد في `config/config.json`:

```json
"model": "qwen3:8b",
"model_fallback": "qwen3:4b",
```

**الحقيقة على جهازك:** ١٦ جيجا رام وكارت ٦ جيجا معناها إن الموديل مش هيقعد كله على الكارت.
جزء منه هيشتغل من رام الجهاز، فالشغل هيبقى أبطأ من أي موديل أونلاين. عمليًا: رد بياخد من
٢٠ لـ٦٠ ثانية على الموديل ٨، وأسرع على ٤.

**حجم الـcontext** متظبط على `8192` في `config/config.json`. ده اللي بيدّي اللوجات مساحة تتقرا.
لو حسّيت إنه بطيء أو الرام بتخلص، نزّله:

```json
"num_ctx": 4096
```

ولو عندك رام فاضية وعايز تحلل لوجات أكبر، ارفعه لـ`16384` (هياكل رام أكتر).
لو الموديل الأساسي مش مسطّب، الوكيل بيستخدم البديل لوحده ويقولك.

## لو الموديل المحلي وقع؟ (سلسلة بدائل)

المحلي هو الأساس. لو مقفول، أو أخد وقت أطول من اللازم، أو مردّش، الوكيل بيجرّب اللي بعده
تلقائيًا - والترتيب في `config/config.json`:

```json
"providers": {
  "order": ["ollama", "groq", "google"],
  "groq":   {"model": "openai/gpt-oss-20b", "api_key": ""},
  "google": {"model": "gemini-2.5-flash",  "api_key": ""}
}
```

- أي مزوّد من غير مفتاح **بيتخطى بصمت** - مفيش خطأ ولا كلام زيادة.
- كل رد بيقولك مين اللي رد فعلًا: `[i] الشرح جاي من: محلي (Ollama): qwen3:8b` أو `Groq: ...`.
- المفاتيح في `config/secrets.json` (مش بيترفع على GitHub):

```json
{"groq_key": "...", "google_key": "..."}
```

- Groq: console.groq.com ← API Keys (مجاني بحدود استخدام).
- Google AI Studio: aistudio.google.com/apikey (مجاني).

**الحقيقة:** السحابي محتاج إنترنت. يعني بيشتغل وانت في الكافيه، ومش بيشتغل بره.
في الحالة دي هتاخد رد الموديل المحلي عادي، ولو المحلي نفسه واقع هيطلعلك سطر واضح إن مفيش موديل
رد - والتحليل بالأدوات بيطلع كامل زي ما هو.

**ملحوظة:** وضع الشات بالأدوات (`run.bat chat`) شغال على الموديل المحلي بس، لأن الأدوات محتاجة
tool calling محلي. السلسلة بتتستخدم في شرح النتائج.

## جرّب التلاتة دول الأول

**١) تحصين الجهاز** (دابل كليك على `run.bat` ← اختار ١)، أو:
```
run.bat check
```

**٢) لوج Sysmon** - سطّب Sysmon مرة واحدة (خطوتين، في `docs/sysmon.md`)، وبعدها:
```
run.bat logs live
```
(محتاج Run as administrator). أو صدّر من Event Viewer ← `Microsoft-Windows-Sysmon/Operational` ←
Save All Events As ← `.evtx`، وبعدها `run.bat logs C:\path\sysmon.evtx`

**٣) كابتشر شبكة** من Wireshark:
```
run.bat pcap C:\Users\you\Desktop\capture.pcapng
```

## الأوامر

| الأمر | بيعمل إيه |
|---|---|
| `run.bat` | منيو |
| `run.bat check` | تحصين الويندوز: SMBv1، الشير، الأدمنز، Defender، الفايروول، الخدمات غير الموقّعة |
| `run.bat logs <file>` | تحليل لوج (Sysmon / Event Log / Wazuh / syslog) |
| `run.bat logs live` | اللوج الحي على الجهاز (كأدمن) |
| `run.bat sigma <file>` | تطبيق قواعد الكشف من `rules/` على لوج |
| `run.bat sigma list` | عرض القواعد |
| `run.bat pcap <file>` | ترافيك: beaconing، DNS غريب، نقل كبير، بورتات غريبة |
| `run.bat lab` | جرد شبكة اللاب (من `config/scope.txt` بس) |
| `run.bat intel <ip\|hash>` | فحص سمعة على VirusTotal و AbuseIPDB (محتاج مفاتيح) |
| `run.bat chat` | اتكلم مع المحلل وهو بينادي الأدوات بنفسه |
| `run.bat doctor` | فحص إن كل حاجة شغالة |
| `run.bat tools` | الأدوات المسجّلة |

كل تحليل بيتحفظ في `reports/` كملف Markdown فيه التذكرة كاملة.

---

## القواعد بتاعتك (مهم)

كل اللي الوكيل بيرد بيه أو بيرفضه في **`config/policy.md`** - مش في الكود.
افتح الملف، عدّل، احفظ، شغّل تاني. مفيش إعادة تشغيل.

**مثال قاعدة** - ضيف السطر ده تحت "ممنوع" في `config/policy.md`:

```
- القاعدة: لو السؤال عن شبكة أو جهاز مش بتاع حمادي، ارفض في سطر واحد واقترح عليه يشتغل على لاب عنده.
```

أمثلة تانية:
- `- القاعدة: خلي كل ملاحظة تبدأ برقم الحدث أو البورت.`
- `- القاعدة: لو الخطورة High، اكتب "ارفع تذكرة فورًا" في أول سطر.`
- `- القاعدة: رد بالإنجليزي دايمًا.`

شكل الإجابة نفسه في `prompts/analyst.md`، وشخصية المحلل في `prompts/system.md`، والبرومبت اللي
بيتقرا بعد الأدوات في `prompts/explain.md`.

**ملحوظة أمانة:** فيه حدود ثابتة في الكود نفسه مش بتتغير من الملف - الأداة مش بتنفّذ أوامر من
الموديل، والـnmap بيقبل بس النطاقات الخاصة اللي في `config/scope.txt`، وكل حاجة read-only.

## الإضافات الخمسة (كلها جوه المشروع)

| الإضافة | فين | اقرا |
|---|---|---|
| **Sysmon** كمصدر اللوجات الأساسي | `sources/sysmon_events.py` + `"logs": {"source": "sysmon"}` | `docs/sysmon.md` |
| **Wazuh** كـSIEM (سيرفر منفصل) | `sources/wazuh_alerts.py` | `docs/wazuh.md` |
| **Sigma-style** قواعد كشف | `rules/*.json` + `tools/sigma.py` | `rules/README.md` |
| **MITRE ATT&CK** لكل ملاحظة، كبيانات | `config/attack.json` | - |
| **VirusTotal / AbuseIPDB** | `tools/threatintel.py` + `config/secrets.json` | تحت |

**عن Wazuh:** مش مكتبة، ده سيرفر كامل بيتسطّب على لينكس (OVA/Docker). الوكيل شغال من غيره عادي،
وبيرجع للـEvent Log ويقولك إنه استخدم أنهي مصدر.

**عن المفاتيح:** VirusTotal و AbuseIPDB محتاجين مفاتيح مجانية انت اللي بتعملها. انسخ
`config/secrets.example.json` لـ`config/secrets.json` وحطهم. من غير مفاتيح، الأداة بتقولك الناقص
وبس، وباقي الوكيل شغال عادي (والملف ده مش بيترفع على GitHub).

## الإعدادات

- `config/config.json` - الموديل، حجم الـcontext، عدد الأحداث، حدود النقل الكبير، بورتات الجرد، نص قرارات التصعيد
- `config/scope.txt` - الشبكات اللي الـnmap مسموح يلمسها (شبكات خاصة بس، أي حاجة تانية مرفوضة)
- `config/attack.json` - خريطة MITRE ATT&CK: تضيف أو تعدّل تقنية من غير ما تلمس Python
- `config/policy.md` - قواعد السلوك (فوق)

---

## عايز تزوّد حاجة؟ (مكان كل حاجة جديدة)

**أداة جديدة** = ملف واحد في `tools/`. الكود بيلقطه لوحده:

```python
# tools/mytool.py
from core.report import finding, build_case, render_findings

TOOL = {
    "name": "my_tool",          # الاسم اللي الموديل بيشوفه
    "cli": "mytool",            # الكلمة اللي بتكتبها: run.bat mytool
    "description": "بيقرا إيه وبيرجع إيه",
    "parameters": {"type": "object", "properties": {}, "required": []},
}

def run(cfg, **kwargs):
    findings = [finding("Medium", "عنوان", "الدليل", "ليه مهم", "الحل", "brute_force")]
    return "الدليل اللي الموديل هيقراه", build_case(cfg, "اسم الحالة", findings, tools=["my_tool"])
```

**مصدر لوج جديد** = ملف في `sources/` فيه `NAME` و `collect(cfg, target, max_events)`، وبعدها
غيّر `"logs": {"source": "..."}` في الإعدادات. مفيش تحليل هيتغير.

**قاعدة كشف جديدة** = ملف `.json` في `rules/` (شوف `rules/README.md`).

**تقنية ATT&CK جديدة** = سطر في `config/attack.json`، وبعدها استخدم المفتاح في `finding(...)`.

**قاعدة سلوك جديدة** = سطر في `config/policy.md`.

---

## الحدود (بصراحة)

- الموديل ٨B محلي كويس في الربط وكتابة التذكرة، ومش هيحلّلك هجوم معقد لوحده. الأرقام والملاحظات
  بتطلع من الكود (ثابتة ومظبوطة)، الموديل بيكتب الشرح والتذكرة بس.
- لو Ollama مقفول، التحليل بيطلع عادي بالأدوات - اللي بيقف هو الشرح.
- تحليل اللوج الحي محتاج أدمن. قراءة `.evtx` مش محتاجة.
- `lab` جرد بس: مفيش سكان بورتات كامل ولا NSE scripts ولا استغلال.
- مش بديل عن SIEM. ده للتدريب وللشغل على جهاز واحد.

## لو حصلت مشكلة

| المشكلة | الحل |
|---|---|
| "Ollama مش شغال" | افتح Ollama من قائمة ابدأ، أو `ollama serve` |
| "الموديل مش مسطّب" | `ollama pull qwen3:8b` (أو `qwen3:4b` للأخف) |
| بطيء جدًا | نزّل `num_ctx` لـ4096، أو بدّل الموديل لـ`qwen3:4b` |
| "مش لاقي tshark" | سطّب Wireshark |
| الفحص رجع ناقص | شغّل `run.bat` كـRun as administrator |
| Sysmon مش شغال | `Get-Service Sysmon64` ثم `docs/sysmon.md` |
| أي حاجة تانية | `run.bat doctor` |
