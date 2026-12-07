#requires -Version 5.1
<#  PERC H730P Manager - instalador local
    - cria a tarefa agendada "PERCManager Server" (SYSTEM, no boot) que roda server.ps1 em 127.0.0.1:8730
    - cria os atalhos "PERC H730P Manager.lnk" na Area de Trabalho Publica
    - inicia o servidor e testa /api/health
    Executar como Administrador:  powershell -NoProfile -ExecutionPolicy Bypass -File C:\PERCManager\install.ps1
#>
$ErrorActionPreference = 'Stop'
$Root = 'C:\PERCManager'
$Task = 'PERCManager Server'
Get-ChildItem $Root -File | Unblock-File -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $Root 'logs') | Out-Null

$ps  = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$act = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\server.ps1`"" -WorkingDirectory $Root
$trg = New-ScheduledTaskTrigger -AtStartup
$pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $Task -Action $act -Trigger $trg -Principal $pri -Settings $set -Force | Out-Null
# permite que usuarios comuns disparem a tarefa (o lancador faz schtasks /Run)
try {
  $svc = New-Object -ComObject 'Schedule.Service'; $svc.Connect()
  $t = $svc.GetFolder('\').GetTask($Task)
  $sd = $t.GetSecurityDescriptor(0xF)
  if ($sd -notmatch '\(A;;GRGX;;;AU\)') { $t.SetSecurityDescriptor($sd + '(A;;GRGX;;;AU)', 0) }
} catch { Write-Warning "ACL da tarefa: $($_.Exception.Message)" }

# Regra de Firewall do Windows para acesso na LAN (porta TCP 8730)
$fwName = 'PERC Manager (TCP 8730)'
try {
  $existingFw = Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue
  if ($existingFw) { Remove-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue }
  New-NetFirewallRule -DisplayName $fwName -Direction Inbound -Protocol TCP -LocalPort 8730 -Action Allow -Profile Any -RemoteAddress @('127.0.0.1', 'LocalSubnet') | Out-Null
  Write-Output "Firewall: Regra '$fwName' ativa para LAN (TCP 8730)"
} catch { Write-Warning "Firewall: $($_.Exception.Message)" }

$wsh = New-Object -ComObject WScript.Shell
foreach ($d in @('C:\Users\Public\Desktop')) {
  if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
  $lnk = $wsh.CreateShortcut((Join-Path $d 'PERC H730P Manager.lnk'))
  $lnk.TargetPath = "$env:SystemRoot\System32\wscript.exe"
  $lnk.Arguments = "`"$Root\launcher.vbs`""
  $lnk.WorkingDirectory = $Root
  $lnk.IconLocation = "$env:SystemRoot\System32\imageres.dll,30"
  $lnk.Description = 'PERC H730P Manager (substitui o MegaRAID Storage Manager)'
  $lnk.Save()
  Write-Output "Atalho: $(Join-Path $d 'PERC H730P Manager.lnk')"
}

Start-ScheduledTask -TaskName $Task
$ok = $false
for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
  Start-Sleep -Milliseconds 500
  try { $h = Invoke-RestMethod -Uri 'http://127.0.0.1:8730/api/health' -TimeoutSec 2; $ok = $true } catch { }
}
Write-Output ("Servidor: " + $(if ($ok) { 'OK ' + ($h | ConvertTo-Json -Compress) } else { 'NAO RESPONDEU - veja C:\PERCManager\logs\server.log' }))
