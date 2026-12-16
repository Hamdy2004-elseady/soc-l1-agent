# تسطيب Sysmon على الويندوز (المصدر الأساسي للوجات)

Sysmon هو اللي بيخلي اللوجات فيها حاجة تتقرا: عملية اتعملت بأي command line، اتصال شبكة من أنهي
process، استعلام DNS، تعديل ريجستري، درايفر اتحمّل. الـEvent Log العادي مبيعطيش ده كله.

## التسطيب (٣ خطوات، مرة واحدة)

**١) نزّل Sysmon** من الصفحة الرسمية:
https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

(ملف مضغوط صغير، حوالي ٣.٥ ميجا. فكّه في أي فولدر.)

**٢) افتح PowerShell كـAdministrator** في فولدر Sysmon، وشغّل:

```
.\Sysmon64.exe -accepteula -i
```

ده بيسطّب الخدمة والدرايفر بالإعداد الافتراضي، وبيبدأ يسجّل على طول.

**٣) اتأكد إنه شغال:**

```
Get-Service Sysmon64
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Select TimeCreated,Id
```

لو طلعت أحداث، خلاص. الوكيل هيقرا من اللوج ده على طول.

## أوامر لازم تعرفها

| الأمر | بيعمل إيه |
|---|---|
| `.\Sysmon64.exe -c` | يعرض الإعداد الحالي |
| `.\Sysmon64.exe -c config.xml` | يغيّر الإعداد |
| `.\Sysmon64.exe -u` | يشيل Sysmon |
| `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 50` | يشوف آخر ٥٠ حدث |

## تقليل الزحمة (اختياري)

الإعداد الافتراضي بيسجّل كل حاجة، وده كتير على جهاز واحد. لو عايز إعداد جاهز ومجرّب:

https://github.com/SwiftOnSecurity/sysmon-config

نزّل `sysmonconfig-export.xml` وشغّل:

```
.\Sysmon64.exe -c sysmonconfig-export.xml
```

## استخدامه من الوكيل

الوكيل بيقرا Sysmon كأول مصدر (في `config/config.json`: `"logs": {"source": "sysmon"}`).

- **اللوج الحي:** `run.bat logs live` (محتاج Run as administrator)
- **ملف مصدّر:** Event Viewer ← `Microsoft-Windows-Sysmon/Operational` ← Save All Events As ← `.evtx`، وبعدها
  `run.bat logs C:\path\sysmon.evtx`
- لو Sysmon مش مسطّب، الوكيل بيرجع تلقائيًا للـEvent Log العادي، **وبيقولك في أول سطر إنه استخدم أنهي مصدر**.
  تغيّر الترتيب من `"fallback"` في نفس الملف.

## أحداث Sysmon اللي الوكيل بيفهمها

| Event ID | معناه | الوكيل بيعمل بيه إيه |
|---|---|---|
| 1 | Process Create | command line مشبوه، عملية من Temp، أوفيس بيشغّل shell |
| 3 | Network Connect | اتصال على بورت غير معتاد |
| 6 | Driver Load | درايفر من بره مجلد drivers |
| 10 | Process Access | وصول لـlsass (قاعدة soc-l1-002) |
| 13 | Registry Set Value | تعديل على Run key (قاعدة soc-l1-004) |
| 22 | DNS Query | أسماء طويلة/عشوائية = DNS tunneling |
