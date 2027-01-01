# Tunneler 클라이언트 설치 (Windows). 대시보드가 만들어 주는 명령을 관리자 PowerShell에서 실행한다.
param([string]$Token = $env:TUNNEL_TOKEN, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Origin   = '{{ORIGIN}}'
$App      = Join-Path $env:ProgramData 'Tunneler'
$TaskName = 'Tunneler Client'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run PowerShell as administrator. (PowerShell을 관리자 권한으로 여세요)' }

function Stop-Client {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -like "*$App\client.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
    Stop-Client
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $App -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Removed. (제거했습니다)' -ForegroundColor Green
    return
}
if ($Token -notmatch '^eyJ[A-Za-z0-9_-]{60,}$') { throw 'The token is not valid. (토큰이 올바르지 않습니다)' }

# Microsoft Store로 연결되는 가짜 python은 실행해 봐야 구분된다
function Find-Python {
    foreach ($candidate in @('py', '-3'), @('python')) {
        $exe, $rest = $candidate
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        $path = & { $ErrorActionPreference = 'SilentlyContinue'; & $exe @($rest | Where-Object { $_ }) -c 'import sys; print(sys.executable if sys.version_info >= (3, 9) else str())' 2>$null }
        if ($LASTEXITCODE -eq 0 -and $path) { return "$path".Trim() }
    }
}
$python = Find-Python
if (-not $python) {
    Write-Host 'Installing Python... (Python을 설치합니다)'
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'Install Python 3.9 or later from https://www.python.org and try again.' }
    & winget install --id Python.Python.3.13 --scope machine --silent --accept-source-agreements --accept-package-agreements | Out-Null
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    $python = Find-Python
    if (-not $python) { throw 'Python was installed. Open a new PowerShell window and run the command again.' }
}

Write-Host 'Installing the client... (클라이언트를 설치합니다)'
Stop-Client
New-Item -ItemType Directory -Path $App -Force | Out-Null
# 토큰이 들어 있으므로 관리자와 서비스 계정만 읽게 한다 (SID: SYSTEM, Administrators, LocalService)
& icacls $App /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
$zip = Join-Path $App 'client.zip'
Invoke-WebRequest -Uri "$Origin/client.zip" -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $App -Force
Remove-Item $zip
if (-not (Test-Path "$App\.venv\Scripts\python.exe")) { & $python -m venv "$App\.venv" }
& "$App\.venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r "$App\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw 'Could not install the Python packages. (Python 패키지를 설치하지 못했습니다)' }
[IO.File]::WriteAllText("$App\client.env", "TUNNEL_TOKEN=`"$Token`"`n")

# 로그인하지 않아도 켜지고, 권한이 낮은 LocalService 계정으로 실행된다
$log       = "$App\client.log"
Remove-Item $log -ErrorAction SilentlyContinue
$action    = New-ScheduledTaskAction -Execute "$App\.venv\Scripts\python.exe" -Argument "-u `"$App\client.py`" service --env-file `"$App\client.env`" --log-file `"$log`""
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\LOCAL SERVICE' -LogonType ServiceAccount -RunLevel Limited
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

foreach ($i in 1..30) {
    Start-Sleep -Milliseconds 500
    $text = if (Test-Path $log) { Get-Content $log -Raw -Encoding UTF8 } else { '' }
    if ($text -match '\[OK\]') {
        Write-Host 'Connected. Add routes in the dashboard. (연결되었습니다. 대시보드에서 경로를 추가하세요)' -ForegroundColor Green
        return
    }
    if ($text -match '\[ERR\]') { break }
}
Write-Host "Installed, but not connected yet. See $log (설치했지만 아직 연결되지 않았습니다)" -ForegroundColor Yellow
if ($text) { Write-Host $text }
