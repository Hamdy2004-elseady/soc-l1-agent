# -*- coding: utf-8 -*-
"""Tool: hardening check of this Windows machine, with a fix for each finding.

Read-only PowerShell. SMBv1, SMB signing, open shares, local admins, Defender,
firewall profiles, unsigned services, RDP, UAC, accounts without a password.
Nothing is changed by the agent - every finding carries the command he can run.
"""

from core.report import finding, build_case, render_findings
from tools._base import ps_json

TOOL = {
    "name": "hardening_check",
    "cli": "check",
    "description": ("Check this Windows machine for the obvious weaknesses: SMBv1, SMB signing, open shares, "
                    "local administrators, Defender status, firewall profiles, unsigned services, RDP, UAC, "
                    "accounts with no password. Read-only, and every finding comes with the fix."),
    "parameters": {"type": "object", "properties": {}, "required": []}
}

SCRIPT = r"""
$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$r=[ordered]@{}
try { $s=Get-SmbServerConfiguration; $r.smb=@{smb1=[bool]$s.EnableSMB1Protocol; smb2=[bool]$s.EnableSMB2Protocol; signing=[bool]$s.RequireSecuritySignature; encrypt=[bool]$s.EncryptData} } catch { $r.smb=@{error="$($_.Exception.Message)"} }
try { $c=Get-SmbClientConfiguration; $r.smbclient=@{signing=[bool]$c.RequireSecuritySignature; smb1=[bool]$c.EnableSMB1Protocol} } catch {}
try { $r.shares=@(Get-SmbShare | Where-Object {-not $_.Special} | ForEach-Object { $n=$_.Name; [pscustomobject]@{name=$n; path="$($_.Path)"; access=@(Get-SmbShareAccess -Name $n | Select-Object AccountName,AccessControlType,AccessRight)} }) } catch {}
try { $g=Get-LocalGroup -SID 'S-1-5-32-544'; $r.local_admins=@(Get-LocalGroupMember -Group $g.Name | Select-Object Name,ObjectClass,PrincipalSource) } catch {}
try { $m=Get-MpComputerStatus; $r.defender=@{rtp=[bool]$m.RealTimeProtectionEnabled; av=[bool]$m.AntivirusEnabled; am=[bool]$m.AMServiceEnabled; sig_age=[int]((Get-Date)-$m.AntivirusSignatureLastUpdated).TotalDays; sig_version="$($m.AntivirusSignatureVersion)"} } catch { $r.defender=@{error="$($_.Exception.Message)"} }
try { $r.firewall=@(Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction) } catch {}
try { $r.rdp=@{deny=[int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections).fDenyTSConnections} } catch {}
try { $r.uac=@{enablelua=[int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA).EnableLUA; consent=[int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin).ConsentPromptBehaviorAdmin} } catch {}
try { $r.guest=@(Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Select-Object Name,Enabled) } catch {}
try { $r.users=@(Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,LastLogon) } catch {}
try {
  $svc=Get-CimInstance Win32_Service | Where-Object { $_.PathName -and ($_.PathName -notmatch '(?i)\\windows\\') -and $_.State -ne 'Stopped' }
  $list=@()
  foreach($x in $svc){
    $p=$x.PathName
    if($p -match '^\s*"([^"]+)"'){ $p=$matches[1] } else { $p=($p -split '\s+')[0] }
    $sig='missing'
    if(Test-Path -LiteralPath $p){ try { $sig="$((Get-AuthenticodeSignature -LiteralPath $p).Status)" } catch { $sig='unknown' } }
    $list += [pscustomobject]@{name=$x.Name; display="$($x.DisplayName)"; path="$($x.PathName)"; state="$($x.State)"; start="$($x.StartMode)"; account="$($x.StartName)"; signature=$sig}
  }
  $r.services=$list
} catch {}
$r | ConvertTo-Json -Depth 6 -Compress
"""

EVERYONE = ("everyone", "الكل", "anonymous logon", "guest")


def _evaluate(data):
    findings, notes = [], []
    smb = data.get("smb") or {}
    if smb.get("error"):
        notes.append("قراءة إعداد SMB محتاجة تشغيل كأدمن: %s" % smb["error"][:150])
    else:
        if smb.get("smb1"):
            findings.append(finding(
                "High", "SMBv1 شغال",
                "EnableSMB1Protocol = True",
                "SMBv1 بروتوكول قديم فيه ثغرات معروفة (WannaCry و EternalBlue اشتغلوا عليه) ومفيش داعي ليه.",
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force   (وكأدمن: "
                "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart)",
                "exploit_remote"))
        if smb.get("signing") is False:
            findings.append(finding(
                "Medium", "SMB signing مش إجباري",
                "RequireSecuritySignature = False",
                "من غير signing، أي حد على الشبكة يقدر يعمل SMB relay وياخد جلسة حد تاني من غير ما يعرف باسورده.",
                "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force   (وعلى الكلاينت: "
                "Set-SmbClientConfiguration -RequireSecuritySignature $true -Force)",
                "smb_relay"))
        if smb.get("encrypt") is False:
            findings.append(finding("Low", "SMB encryption مش مفعّل",
                                    "EncryptData = False",
                                    "الملفات بتعدي على الشبكة بدون تشفير - مقبول في لاب معزول، مش في شبكة مشتركة.",
                                    "Set-SmbServerConfiguration -EncryptData $true -Force",
                                    "network_sniffing"))

    for share in (data.get("shares") or []):
        loose = [a for a in (share.get("access") or [])
                 if str(a.get("AccountName", "")).lower() in EVERYONE
                 and str(a.get("AccessRight", "")).lower() in ("full", "change")]
        if loose:
            findings.append(finding(
                "High", "شير مفتوح للكل: %s" % share.get("name"),
                "%s - %s" % (share.get("path"), ", ".join(
                    "%s=%s" % (a.get("AccountName"), a.get("AccessRight")) for a in loose)),
                "شير بصلاحية تغيير للكل معناه أي جهاز في الشبكة يقدر يكتب ملفات - وده أسهل طريق "
                "لransomware ولـlateral movement.",
                "Revoke-SmbShareAccess -Name '%s' -AccountName 'Everyone' -Force  وبعدين ادي الصلاحية "
                "لجروب محدد: Grant-SmbShareAccess -Name '%s' -AccountName 'Domain Users' -AccessRight Read -Force"
                % (share.get("name"), share.get("name")),
                "smb_admin_shares"))

    admins = data.get("local_admins") or []
    if admins:
        names = [a.get("Name", "?") for a in admins]
        notes.append("أعضاء Administrators المحليين (%d): %s" % (len(names), ", ".join(names[:8])))
        if len(names) > 3:
            findings.append(finding(
                "Medium", "%d حساب في مجموعة Administrators المحلية" % len(names),
                ", ".join(names[:8]),
                "كل حساب زيادة بصلاحيات أدمن محلي = مساحة هجوم أكبر، خصوصًا لو حساب دومين عادي.",
                "راجع كل واحد فيهم: Remove-LocalGroupMember -Group Administrators -Member 'اسم الحساب'",
                "valid_accounts"))

    defender = data.get("defender") or {}
    if defender.get("error"):
        notes.append("قراءة حالة Defender فشلت: %s" % defender["error"][:150])
    else:
        if defender.get("rtp") is False:
            findings.append(finding("High", "الحماية اللحظية في Defender مقفولة",
                                    "RealTimeProtectionEnabled = False",
                                    "أي ملف بيتنزّل أو بيتفتح مش بيتفحص - أول حاجة malware بيعملها إنه يقفلها.",
                                    "Set-MpPreference -DisableRealtimeMonitoring $false",
                                    "disable_tools"))
        if defender.get("am") is False or defender.get("av") is False:
            findings.append(finding("High", "خدمة Defender مش شغالة",
                                    "AMServiceEnabled=%s / AntivirusEnabled=%s" % (defender.get("am"), defender.get("av")),
                                    "مفيش فحص شغال خالص على الجهاز.",
                                    "شغّل الخدمة: sc.exe config WinDefend start= auto && sc.exe start WinDefend",
                                    "disable_tools"))
        age = defender.get("sig_age")
        if isinstance(age, int) and age >= 7:
            findings.append(finding("Medium", "تعريفات Defender قديمة (%d يوم)" % age,
                                    "آخر تحديث للتعريفات من %d يوم" % age,
                                    "تعريفات قديمة = مش هيقفش التهديدات الجديدة.",
                                    "Update-MpSignature   (أو من Windows Update)",
                                    "disable_tools"))

    for profile in (data.get("firewall") or []):
        if str(profile.get("Enabled")).lower() in ("false", "0"):
            findings.append(finding("High", "فايروول الويندوز مقفول (%s)" % profile.get("Name"),
                                    "Enabled = False",
                                    "من غير فايروول كل بورت شغال على الجهاز مكشوف للشبكة.",
                                    "Set-NetFirewallProfile -Profile %s -Enabled True" % profile.get("Name"),
                                    "disable_firewall"))

    unsigned = [s for s in (data.get("services") or [])
                if str(s.get("signature", "")).lower() not in ("valid", "unknown")]
    if unsigned:
        findings.append(finding(
            "Medium", "%d خدمة بملف تنفيذي غير موقّع أو مش موجود" % len(unsigned),
            "; ".join("%s (%s)" % (s.get("name"), s.get("path")) for s in unsigned[:4]),
            "خدمة بتشتغل من مسار بره Windows بملف مش موقّع هي الشكل التقليدي لـpersistence.",
            "راجع كل واحدة: Get-AuthenticodeSignature '<path>' | Select Status,SignerCertificate - ولو مش معروفة عطّلها: Stop-Service '<name>'; Set-Service '<name>' -StartupType Disabled",
            "windows_service"))

    rdp = data.get("rdp") or {}
    if str(rdp.get("deny")) == "0":
        findings.append(finding("Medium", "RDP مفتوح على الجهاز",
                                "fDenyTSConnections = 0",
                                "RDP مفتوح = باب تخمين باسورد دائم، وهدف لأي scan على الشبكة.",
                                "اقفله لو مش محتاجه: Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1",
                                "rdp"))

    uac = data.get("uac") or {}
    if str(uac.get("enablelua")) == "0":
        findings.append(finding("High", "UAC مقفول",
                                "EnableLUA = 0",
                                "من غير UAC أي برنامج بيشتغل بصلاحياتك الكاملة من غير موافقة - وده بيلغي الحماية الأساسية.",
                                "EnableLUA = 1 ثم إعادة تشغيل (Registry: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System)",
                                "uac_bypass"))

    for user in (data.get("users") or []):
        if user.get("Enabled") and str(user.get("PasswordRequired")).lower() in ("false", "0"):
            findings.append(finding("High", "حساب من غير باسورد: %s" % user.get("Name"),
                                    "PasswordRequired = False و Enabled = True",
                                    "حساب محلي من غير باسورد = دخول مباشر لأي حد قاعد على الجهاز.",
                                    "net user %s *   (وحط باسورد) أو عطّله: net user %s /active:no" % (user.get("Name"), user.get("Name")),
                                    "valid_accounts_local"))

    for guest in (data.get("guest") or []):
        if str(guest.get("Enabled")).lower() in ("true", "1"):
            findings.append(finding("High", "حساب Guest مفعّل",
                                    "الحساب %s مفعّل" % guest.get("Name"),
                                    "Guest مفتوح للدخول المجهول - أول حاجة بتتقفل في أي هاردننج.",
                                    "net user guest /active:no",
                                    "valid_accounts_local"))

    if not findings:
        findings.append(finding("Info", "الوضع الأساسي كويس",
                                "مفيش حاجة من اللي بيتفحص طلعت ضعيفة",
                                "ده مش معناه إن الجهاز مؤمّن بالكامل - دي أشهر النقاط بس.",
                                "كمّل بالخطوات: تحديثات ويندوز، مراجعة الخدمات الشغالة، ومراجعة الحسابات",
                                ""))
    return findings, notes


def run(cfg, **_):
    data, err = ps_json(SCRIPT, timeout=300)
    if data is None:
        msg = ("مقدرتش أقرا إعدادات الجهاز. جرّب تشغّل run.bat كـRun as administrator، "
               "ولو لسه: %s" % (err or "مفيش خرج من PowerShell"))
        case = build_case(cfg, "فحص تحصين الويندوز",
                          [finding("Info", "الفحص محتاج PowerShell", msg, "", msg, "")], tools=["PowerShell"])
        return msg, case
    findings, notes = _evaluate(data)
    if not notes:
        notes.append("الفحص اتقرأ من PowerShell مباشرة (read-only، مفيش أي تغيير على الجهاز).")
    case = build_case(cfg, "فحص تحصين الويندوز", findings, tools=["PowerShell"], notes=notes)
    return "\n".join(notes) + "\n\n" + render_findings(findings), case
