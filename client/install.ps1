# Tunneler 클라이언트 설치 (Windows). 대시보드가 만들어 주는 명령을 관리자 PowerShell에서 실행한다.
param([string]$Token = $env:TUNNEL_TOKEN, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # 진행 표시가 내려받기를 크게 늦춘다
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$App = Join-Path $env:ProgramFiles 'Tunneler'
$Log = Join-Path $env:ProgramData 'Tunneler\client.log'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run PowerShell as administrator. (PowerShell을 관리자 권한으로 여세요)' }

if ($Uninstall) {
    if (Test-Path "$App\uninstall.exe") { Start-Process "$App\uninstall.exe" -ArgumentList '/S', "_?=$App" -Wait; Remove-Item $App -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host 'Removed. (제거했습니다)' -ForegroundColor Green
    return
}
if ($Token -notmatch '^eyJ[A-Za-z0-9_-]{60,}$') { throw 'The token is not valid. (토큰이 올바르지 않습니다)' }

Write-Host 'Installing the client... (클라이언트를 설치합니다)'
$setup = Join-Path ([IO.Path]::GetTempPath()) ('TunnelerSetup-' + [Guid]::NewGuid().ToString('N') + '.exe')
Remove-Item $Log -ErrorAction SilentlyContinue
try {
    Invoke-WebRequest -Uri '{{ORIGIN}}/TunnelerSetup.exe' -OutFile $setup -UseBasicParsing
    $env:TUNNEL_TOKEN = $Token  # 설치 프로그램이 읽는다. 명령줄에 쓰면 다른 사용자에게 보인다
    $code = (Start-Process $setup -ArgumentList '/S' -Wait -PassThru).ExitCode
    if ($code -ne 0) { throw "Setup failed with code $code. (설치하지 못했습니다)" }
} finally {
    Remove-Item Env:\TUNNEL_TOKEN -ErrorAction SilentlyContinue
    Remove-Item $setup -ErrorAction SilentlyContinue
}

foreach ($i in 1..30) {
    Start-Sleep -Milliseconds 500
    $text = if (Test-Path $Log) { Get-Content $Log -Raw -Encoding UTF8 } else { '' }
    if ($text -match '\[OK\]') {
        Write-Host 'Connected. Add routes in the dashboard. (연결되었습니다. 대시보드에서 경로를 추가하세요)' -ForegroundColor Green
        return
    }
    if ($text -match '\[ERR\]') { break }
}
Write-Host "Installed, but not connected yet. Open Tunneler from the Start menu. (설치했지만 아직 연결되지 않았습니다. 시작 메뉴에서 Tunneler를 여세요)" -ForegroundColor Yellow
if ($text) { Write-Host $text }
