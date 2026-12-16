# قواعد الكشف (Sigma-style, JSON)

كل ملف هنا قاعدة كشف. الكود بيقرا الفولدر كله، فأي ملف جديد بيشتغل على طول - مش محتاج تعديل في Python.

السبب إن الصيغة JSON مش YAML: مفيش PyYAML على الجهاز، وأنا مش عايز أضيف مكتبة.
الشكل نفسه هو شكل Sigma (logsource + detection.selection + condition + level + tags)،
فلو نزّلت قاعدة Sigma من الإنترنت، حوّل الـYAML لـJSON بنفس الحقول وهتشتغل.

## الحقول

| الحقل | معناه |
|---|---|
| `title` | اسم القاعدة |
| `id` | رقم زي soc-l1-006 |
| `logsource.service` | `windows` / `sysmon` / `wazuh` / `syslog` - القاعدة بتتطبق على المصدر ده بس |
| `detection.selection` | الحقول اللي بتتطابق (كلها لازم تتحقق مع بعض = AND) |
| `detection.condition` | `selection` (بس ده المدعوم دلوقتي) |
| `level` | critical / high / medium / low / informational |
| `description` | ليه القاعدة مهمة |
| `fix` | الحل المقترح |
| `tags` | `attack.<مفتاح من config/attack.json>` |
| `falsepositives` | أمثلة مشهورة للإنذارات الكاذبة |

## المعدّلات (modifiers) المدعومة

- `Field: value` - يساوي (مش حساس لحالة الحروف)
- `Field|contains: ["a","b"]` - فيه أي واحد منهم
- `Field|startswith` / `Field|endswith`
- `Field|re: "regex"`
- `Field|gt: 10` / `Field|lt: 5` (أرقام)

## الحقول المتاحة للتطابق

بتختلف حسب المصدر، وأشهرها: `EventID`, `User`, `SourceIp`, `LogonType`, `CommandLine`, `Image`,
`ParentImage`, `ServiceName`, `ImagePath`, `DestinationIp`, `DestinationPort`, `QueryName`,
`TargetImage`, `TargetObject`, `RuleLevel`, `RuleDescription`, `AgentName`.

## مثال سريع: قاعدة تكشف `whoami`

`006-whoami.json`:
```json
{
  "title": "whoami بعد دخول",
  "logsource": {"service": "sysmon"},
  "detection": {"selection": {"EventID": 1, "Image|endswith": "\\whoami.exe"}, "condition": "selection"},
  "level": "low",
  "tags": ["attack.service_discovery"]
}
```

القواعد اللي فيها عدّ (زي ١٠ محاولات دخول فاشلة في ١٠ دقايق) مكانها في `tools/logs.py`
لأنها محتاجة تجميع على الوقت، مش مطابقة حدث واحد.
