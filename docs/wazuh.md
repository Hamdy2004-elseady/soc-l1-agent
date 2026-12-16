# Wazuh كـSIEM (اختياري)

Wazuh مش مكتبة تتنزّل جوه المشروع - ده سيرفر كامل (indexer + manager + dashboard) بيتسطّب على لينكس.
على لابتوب ويندوز، الطريق العملي: تعمل virtual machine وتشغّل عليها الـOVA الجاهزة، وبعدها تسطّب
agent على VM الويندوز بتاعتك.

**مهم:** الوكيل شغال من غير Wazuh خالص. من غيره بيقرا الـEvent Log / Sysmon مباشرة. Wazuh بيبقى
إضافة لما تحب تقرا تنبيهات الـSIEM نفسها بدل اللوجات الخام.

## التسطيب (٤ خطوات)

**١) نزّل الـOVA** (حوالي ٣.٧ جيجا) من صفحة التسطيب الرسمية:
https://documentation.wazuh.com/current/installation-guide/index.html
← اختار "Virtual machine (OVA)".

**٢) افتحها في VirtualBox** (Import Appliance)، وشغّلها. هتاخد IP من الشبكة اللي مربوطة بيها -
خليه Host-Only أو Bridged عشان الـVM التانية تشوفه.

**٣) سطّب الـagent على VM الويندوز** من الـdashboard نفسه:
Dashboard ← Agents management ← **Deploy new agent** ← Windows.
الويزارد بيديك أمر MSI جاهز فيه IP السيرفر والتوكن - انسخه وشغّله في PowerShell كـAdmin.
(الطريقة دي أسهل وأأمن من إنك تكتب التوكن بإيدك.)

**٤) اتأكد إن التنبيهات بتوصل:** افتح الـdashboard ← Security events، لازم تلاقي أحداث من الـagent.

## ربط الوكيل بالتنبيهات

التنبيهات بتتخزن على السيرفر في:

```
/var/ossec/logs/alerts/alerts.json
```

(ملف JSON، كل تنبيه في سطر.)

انقل الملف للابتوب (SCP أو من الـdashboard)، وبعدها:

```
run.bat logs C:\path\alerts.json
```

الوكيل بيعرف من اسم الملف إنه Wazuh، أو حددها بنفسك:

```
run.bat logs C:\path\alerts.json --log-source wazuh
```

أو غيّر الافتراضي في `config/config.json`:

```json
"logs": {"source": "wazuh", "fallback": "sysmon"}
```

## الوكيل بيقرا إيه من التنبيه

| الحقل في Wazuh | بيستخدمه في |
|---|---|
| `rule.id` | رقم القاعدة (EventID) |
| `rule.level` | الخطورة: 12+ = High، 7-11 = Medium |
| `rule.description` | عنوان الملاحظة |
| `agent.name` / `agent.ip` | أنهي جهاز |
| `data.srcip` | عنوان المصدر |
| `rule.mitre.id` | تقنيات ATT&CK (بتظهر في التقرير زي ما هي) |

قاعدة `rules/005-wazuh-high-level.json` بتشتغل على التنبيهات دي لوحدها، وتقدر تضيف قواعد عليها بنفس الطريقة.
