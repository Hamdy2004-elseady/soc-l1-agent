# SOC L1 Agent - first-run setup (Windows)
# Installs Ollama (free, no account, no card), downloads the small local model,
# checks the rest, and runs a self-test. ASCII only on purpose: PowerShell 5.1
# mis-reads UTF-8 without a BOM.

$ErrorActionPreference = "Continue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Step($m) { Write-Host ""; Write-Host "== $m" -ForegroundColor Cyan }
function Pause-Exit($code) { Write-Host ""; Read-Host "Press Enter to close"; exit $code }

Step "Windows version"
$os = [Environment]::OSVersion.Version
Write-Host ("Build {0}.{1}" -f $os.Major, $os.Build)
if ($os.Major -lt 10) {
    Write-Host "Ollama needs Windows 10 or newer. Stop here." -ForegroundColor Red
    Pause-Exit 1
}

Step "Disk space on C:"
try {
    $free = (Get-PSDrive C).Free / 1GB
    Write-Host ("Free: {0:N1} GB (this needs about 8 GB in total)" -f $free)
    if ($free -lt 6) { Write-Host "Warning: tight space. The model alone is about 3.5 GB." -ForegroundColor Yellow }
} catch { }

Step "Ollama"
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
if (-not $ollamaCmd) {
    Write-Host "Not installed. Downloading the official installer from ollama.com ..."
    try {
        irm https://ollama.com/install.ps1 | iex
        $ErrorActionPreference = "Continue"
    } catch {
        Write-Host "Install failed: $_" -ForegroundColor Red
        Write-Host "Fallback: download OllamaSetup.exe from https://ollama.com/download/windows, run it, then run setup.bat again."
        Pause-Exit 1
    }
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "User") + ";" + [Environment]::GetEnvironmentVariable("Path", "Machine")
    $ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
}
if (-not $ollamaCmd) {
    $guess = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
    if (Test-Path $guess) { $ollamaCmd = Get-Item $guess }
}
if (-not $ollamaCmd) {
    Write-Host "Ollama installed but the command is not visible in this window." -ForegroundColor Yellow
    Write-Host "Close this window, open a new one, and run setup.bat again."
    Pause-Exit 1
}
$ollamaExe = $ollamaCmd.Source
Write-Host ("Using: {0}" -f $ollamaExe)

Step "Starting the Ollama server"
function Test-Ollama {
    try { Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/version" -TimeoutSec 3 | Out-Null; return $true } catch { return $false }
}
if (-not (Test-Ollama)) {
    $app = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe"
    if (Test-Path $app) { Start-Process $app | Out-Null }
    else { Start-Process -FilePath $ollamaExe -ArgumentList "serve" -WindowStyle Hidden | Out-Null }
    for ($i = 0; $i -lt 30; $i++) { if (Test-Ollama) { break }; Start-Sleep -Seconds 2 }
}
if (Test-Ollama) { Write-Host "Server is up on http://127.0.0.1:11434" }
else {
    Write-Host "Ollama is installed but not answering yet." -ForegroundColor Yellow
    Write-Host "Open 'Ollama' from the Start menu (tray icon), then run setup.bat again."
}

Step "Model qwen3:8b (about 5.2 GB, one time, needs internet)"
& $ollamaExe pull qwen3:8b
if ($LASTEXITCODE -ne 0) {
    Write-Host "Model download did not finish. Check the connection and run setup.bat again (it resumes)." -ForegroundColor Yellow
}
Write-Host "Lighter fallback model (optional, 2.5 GB) - run this only if the laptop feels slow:"
Write-Host ("    {0} pull qwen3:4b" -f $ollamaExe)

Step "Python"
$pyCmd = $null
foreach ($c in @("py -3", "python")) {
    try {
        $v = & cmd /c "$c --version 2>&1"
        if ("$v" -match "Python 3") { $pyCmd = $c; Write-Host ("Found: {0} ({1})" -f $c, $v); break }
    } catch { }
}
if (-not $pyCmd) {
    Write-Host "Python not found. Install it from https://www.python.org/downloads/windows/ (tick 'Add python.exe to PATH'), then run setup.bat again." -ForegroundColor Red
}

Step "Optional tools (only for the traffic and inventory tools)"
$tshark = @("C:\Program Files\Wireshark\tshark.exe") | Where-Object { Test-Path $_ }
if ($tshark) { Write-Host "tshark: found" } else { Write-Host "tshark: not found - install Wireshark from https://www.wireshark.org/download.html (needed for pcap analysis)" -ForegroundColor Yellow }
$nmap = @("C:\Program Files (x86)\Nmap\nmap.exe", "C:\Program Files\Nmap\nmap.exe") | Where-Object { Test-Path $_ }
if ($nmap) { Write-Host "nmap: found" } else { Write-Host "nmap: not found - optional, only for the lab inventory (https://nmap.org/download.html)" -ForegroundColor Yellow }

Step "Folders"
$root = $PSScriptRoot
New-Item -ItemType Directory -Force -Path (Join-Path $root "reports") | Out-Null
$scope = Join-Path $root "config\scope.txt"
if (-not (Test-Path $scope)) {
    Set-Content -Path $scope -Value "# allowed lab ranges, one CIDR per line`r`n192.168.56.0/24`r`n127.0.0.1/32" -Encoding ASCII
    Write-Host "Created config\scope.txt with the default VirtualBox lab range."
}
Write-Host ("Project folder: {0}" -f $root)

Step "Self test"
if ($pyCmd) { & cmd /c "$pyCmd agent.py doctor" }

Write-Host ""
Write-Host "Done. Now double-click run.bat, or run:  run.bat check" -ForegroundColor Green
