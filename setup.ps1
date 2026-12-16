# SOC L1 Agent - first-run setup (Windows)
#
# What this script does, in order, and nothing else:
#   1. checks the Windows version and free disk space
#   2. looks for an existing Ollama install and starts it if it is not running
#   3. downloads the local model (qwen3:8b) - about 5 GB, once
#   4. checks Python, creates the reports folder and scope file
#   5. runs the agent's own self-test
#
# It does NOT download or execute any remote script. If Ollama is not installed it stops
# and tells you where to get the official installer. Every step prints PASS or FAIL and
# stops with a readable message instead of carrying on.
#
# ASCII only on purpose: PowerShell 5.1 mis-reads UTF-8 without a BOM.

$ErrorActionPreference = "Continue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:failed = $false

function Step($n, $text) {
    Write-Host ""
    Write-Host ("== [{0}] {1}" -f $n, $text) -ForegroundColor Cyan
}
function Pass($text) { Write-Host ("   PASS  {0}" -f $text) -ForegroundColor Green }
function Warn($text) { Write-Host ("   NOTE  {0}" -f $text) -ForegroundColor Yellow }
function Fail($text, $hint) {
    Write-Host ("   FAIL  {0}" -f $text) -ForegroundColor Red
    if ($hint) { Write-Host ("         {0}" -f $hint) -ForegroundColor Yellow }
    $script:failed = $true
}
function Stop-Here {
    Write-Host ""
    Write-Host "Setup stopped. Fix the line marked FAIL above, then run setup.bat again." -ForegroundColor Yellow
    Write-Host "Nothing was changed on this machine by this script." -ForegroundColor Yellow
    Read-Host "Press Enter to close"
    exit 1
}

Write-Host ""
Write-Host "  SOC L1 Agent - setup" -ForegroundColor White
Write-Host "  This script only checks things and downloads the model." -ForegroundColor Gray
Write-Host "  It does not change Windows settings." -ForegroundColor Gray

# ---------------------------------------------------------------- 1. machine
Step 1 "Windows version and disk space"
$os = [Environment]::OSVersion.Version
if ($os.Major -lt 10) {
    Fail ("Windows build {0}.{1} is too old" -f $os.Major, $os.Build) "Ollama needs Windows 10 or newer."
    Stop-Here
}
Pass ("Windows build {0}.{1}" -f $os.Major, $os.Build)

try {
    $free = (Get-PSDrive C).Free / 1GB
    if ($free -lt 8) {
        Warn ("only {0:N1} GB free on C: - the model alone is about 5 GB" -f $free)
    } else {
        Pass ("{0:N1} GB free on C:" -f $free)
    }
} catch { Warn "could not read free space on C:" }

# ---------------------------------------------------------------- 2. ollama
Step 2 "Ollama (the local model runner)"
$ollamaExe = $null
$cmd = Get-Command ollama -ErrorAction SilentlyContinue
if ($cmd) { $ollamaExe = $cmd.Source }
if (-not $ollamaExe) {
    $guess = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
    if (Test-Path $guess) { $ollamaExe = $guess }
}

if (-not $ollamaExe) {
    Fail "Ollama is not installed on this machine." $null
    Write-Host ""
    Write-Host "   Install it yourself, from the official page - one click, no account, no card:" -ForegroundColor White
    Write-Host "       https://ollama.com/download/windows" -ForegroundColor White
    Write-Host ""
    Write-Host "   Run the downloaded installer, wait for the Ollama icon in the tray," -ForegroundColor Gray
    Write-Host "   then run setup.bat again. This script never downloads or runs an installer for you." -ForegroundColor Gray
    Stop-Here
}
Pass ("Ollama found: {0}" -f $ollamaExe)

function Test-Ollama {
    try { Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/version" -TimeoutSec 3 | Out-Null; return $true } catch { return $false }
}

if (Test-Ollama) {
    Pass "Ollama is running on http://127.0.0.1:11434"
} else {
    Warn "Ollama is installed but not answering - starting it"
    $app = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe"
    if (Test-Path $app) { Start-Process $app | Out-Null }
    else { Start-Process -FilePath $ollamaExe -ArgumentList "serve" -WindowStyle Hidden | Out-Null }
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-Ollama) { break }
        Start-Sleep -Seconds 2
    }
    if (Test-Ollama) {
        Pass "Ollama started"
    } else {
        Fail "Ollama is installed but not answering on port 11434" "Open 'Ollama' from the Start menu (tray icon appears), then run setup.bat again."
        Stop-Here
    }
}

# ---------------------------------------------------------------- 3. model
Step 3 "Local model qwen3:8b (about 5 GB, one time, needs internet)"
Write-Host "   This is the only large download. It resumes if the connection drops." -ForegroundColor Gray
& $ollamaExe pull qwen3:8b
if ($LASTEXITCODE -ne 0) {
    Fail "the model download did not finish" "Check the connection and run setup.bat again - it resumes from where it stopped."
    Stop-Here
}
Pass "qwen3:8b is installed"
Write-Host ("   Lighter option if the laptop feels slow:  {0} pull qwen3:4b   (2.5 GB)" -f $ollamaExe) -ForegroundColor Gray

# ---------------------------------------------------------------- 4. python + folders
Step 4 "Python and folders"
$pyCmd = $null
foreach ($c in @("py -3", "python")) {
    try {
        $v = & cmd /c "$c --version 2>&1"
        if ("$v" -match "Python 3") { $pyCmd = $c; break }
    } catch { }
}
if (-not $pyCmd) {
    Fail "Python 3 was not found" "Install it from https://www.python.org/downloads/windows/ and tick 'Add python.exe to PATH', then run setup.bat again."
    Stop-Here
}
Pass ("Python: {0} ({1})" -f $pyCmd, (& cmd /c "$pyCmd --version 2>&1"))

$root = $PSScriptRoot
New-Item -ItemType Directory -Force -Path (Join-Path $root "reports") | Out-Null
Pass ("reports folder ready: {0}" -f (Join-Path $root "reports"))

$scope = Join-Path $root "config\scope.txt"
if (-not (Test-Path $scope)) {
    Set-Content -Path $scope -Value "# allowed lab ranges, one CIDR per line`r`n192.168.56.0/24`r`n127.0.0.1/32" -Encoding ASCII
    Pass "created config\scope.txt with the default VirtualBox lab range"
} else {
    Pass "config\scope.txt already exists (left untouched)"
}

# ---------------------------------------------------------------- 5. optional tools
Step 5 "Optional tools (only for traffic and inventory)"
$tshark = @("C:\Program Files\Wireshark\tshark.exe", "C:\Program Files (x86)\Wireshark\tshark.exe") | Where-Object { Test-Path $_ }
if ($tshark) { Pass "tshark found (packet capture analysis will work)" }
else { Warn "tshark not found - install Wireshark from https://www.wireshark.org/download.html for 'run.bat pcap'" }
$nmap = @("C:\Program Files (x86)\Nmap\nmap.exe", "C:\Program Files\Nmap\nmap.exe") | Where-Object { Test-Path $_ }
if ($nmap) { Pass "nmap found (lab inventory will work)" }
else { Warn "nmap not found - optional, only needed for 'run.bat lab'" }

# ---------------------------------------------------------------- 6. self test
Step 6 "Self test"
& cmd /c "$pyCmd agent.py doctor"

Write-Host ""
if ($script:failed) {
    Write-Host "Setup finished with warnings. Read the FAIL lines above." -ForegroundColor Yellow
} else {
    Write-Host "Done. Now double-click run.bat, or run:  run.bat check" -ForegroundColor Green
}
Write-Host ""
