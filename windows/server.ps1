#requires -Version 5.1
<#
  PERC Manager - backend Windows (substitui o MegaRAID Storage Manager)
  Servidor HTTP leve (System.Net.HttpListener) em http://+:8730/ (acesso local + LAN)
  Le os dados reais do perccli64.exe (saida JSON "J") e serve a interface index.html.

  Autenticacao (Opcao A - Nativa do SO + Controle de Papeis estilo Proxmox VE):
    - Valida usuario e senha direto no Windows / Active Directory via Advapi32::LogonUser
    - Lista os usuarios cadastrados no sistema (Get-LocalUser)
    - Conta raiz (Administrador SID -500 e contas extras em PERC_SUPERADMINS) = 'admin' fixo (Super Admin)
    - Qualquer outro usuario do sistema entra por padrao como 'operator' (Operador: leitura + piscar LED)
      e so passa para 'admin' (alterar JBOD <-> UGood e gerenciar permissoes) se promovido por um Admin
      em roles.json.

  Endpoints:
    GET  /                 -> index.html
    GET  /api/health       -> {"ok":true,...} (publico p/ healthcheck)
    GET  /api/auth/me      -> estado da sessao atual
    POST /api/auth/login   -> {"username":"...","password":"..."}
    POST /api/auth/logout  -> encerra sessao atual
    GET  /api/users        -> lista usuarios do SO + papel no PERC Manager (requer login; edicao requer admin)
    POST /api/users/role   -> {"username":"...","role":"operator"|"admin"|"blocked"} (requer admin)
    GET  /api/status       -> controladora + discos + BBU (requer login)
    GET  /api/events       -> ultimos eventos da controladora (requer login)
    GET  /api/metrics      -> historico de temperaturas e erros (24h/7d/30d, requer login)
    POST /api/metrics/collect -> coleta uma amostra imediata para o historico (requer login)
    POST /api/locate       -> {"slot":3,"enclosure":null,"action":"start"|"stop"} (operador ou admin)
    POST /api/mode         -> {"slot":3,"enclosure":null,"target":"jbod"|"ugood","confirm":"SLOT 3"} (APENAS ADMIN)
    POST /api/shutdown     -> encerra o servidor (APENAS ADMIN)
#>
[CmdletBinding()]
param(
    [int]$Port = 8730,
    [string]$Root = '',
    [switch]$Demo,
    [switch]$LocalOnly
)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = $PSScriptRoot }
if (-not $Root) { $Root = Split-Path -Parent $MyInvocation.MyCommand.Path }

$Version     = '1.2.0'
$PercCli     = Join-Path $Root 'perccli64.exe'
$SampleFile  = Join-Path $Root 'sample_h730p.json'
$IndexFile   = Join-Path $Root 'index.html'
$RolesFile   = Join-Path $Root 'roles.json'
$LogDir      = Join-Path $Root 'logs'
$CliWorkDir  = Join-Path $LogDir 'perccli'
New-Item -ItemType Directory -Force -Path $LogDir, $CliWorkDir | Out-Null
$LogFile     = Join-Path $LogDir 'server.log'
$AuditFile   = Join-Path $LogDir 'acoes.log'
$MetricsFile = Join-Path $LogDir 'metrics.jsonl'
$Utf8        = New-Object System.Text.UTF8Encoding($false)

# ---------------------------------------------------------------- Win32 LogonUser
if (-not ([System.Management.Automation.PSTypeName]'PercWinAuth').Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class PercWinAuth {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(string lpszUsername, string lpszDomain, string lpszPassword,
        int dwLogonType, int dwLogonProvider, out IntPtr phToken);
    [DllImport("kernel32.dll", CharSet = CharSet.Auto)]
    public static extern bool CloseHandle(IntPtr handle);
}
"@
}

# ---------------------------------------------------------------- estado
$script:Stop           = $false
$script:StatusCache    = $null
$script:StatusTime     = [datetime]::MinValue
$script:EventsCache    = $null
$script:EventsTime     = [datetime]::MinValue
$script:DriveScope     = $null      # '/c0/eall/sall' ou '/c0/sall'
$script:Located        = @{}        # chave "e:s" -> horario de inicio
$script:DemoOverrides  = @{}        # modo demo: chave "e:s" -> estado simulado
$script:PcieInfo       = $null
$script:PcieTime       = [datetime]::MinValue
$script:Sessions       = @{}        # token -> @{ User; Role; Created; LastSeen; Ip }
$script:FailedLogins   = @{}        # ip -> @{ Count; FirstFail; LockedUntil }
$script:SessionTtlMin  = 30
$script:LastMetricsTime      = [datetime]::MinValue
$script:LastMetricsPrune     = [datetime]::MinValue
$script:MetricsIntervalSec   = 300   # 5 minutos
$script:MetricsRetentionDays = 30    # 30 dias de rotacao automatica

# Contas Super-Admin nativas (equivalente ao root@pam no Proxmox VE)
# Contas extras: variavel de ambiente PERC_SUPERADMINS (ex.: 'joao,maria'). 'root@pam' vira PERC_ROOT_USER.
$script:RootUser       = $(if ($env:PERC_ROOT_USER) { $env:PERC_ROOT_USER } else { 'Administrator' })
$script:SuperAdmins    = @('administrador', 'administrator', 'root@pam', $script:RootUser.ToLower()) + @(($env:PERC_SUPERADMINS -split ',') | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ })

# ---------------------------------------------------------------- log
function Write-Log {
    param([string]$Message, [switch]$Audit)
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    try {
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
            Move-Item $LogFile ($LogFile + '.1') -Force
        }
        [IO.File]::AppendAllText($LogFile, $line + "`r`n", $Utf8)
        if ($Audit) { [IO.File]::AppendAllText($AuditFile, $line + "`r`n", $Utf8) }
    } catch { }
    Write-Host $line
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-JsonString([string]$s) {
    if ($null -eq $s) { return 'null' }
    return (ConvertTo-Json -InputObject $s -Compress)
}

# ---------------------------------------------------------------- RBAC & Usuarios (OS + roles.json)
function Read-RolesMap {
    $map = @{}
    if (Test-Path $RolesFile) {
        try {
            $raw = [IO.File]::ReadAllText($RolesFile, $Utf8) | ConvertFrom-Json
            if ($raw) {
                foreach ($p in $raw.PSObject.Properties) {
                    $map[$p.Name.ToLower()] = [string]$p.Value
                }
            }
        } catch { Write-Log "Aviso ao ler roles.json: $($_.Exception.Message)" }
    }
    return $map
}

function Save-RolesMap([hashtable]$map) {
    $ordered = [ordered]@{}
    foreach ($k in ($map.Keys | Sort-Object)) { $ordered[$k] = $map[$k] }
    $json = ConvertTo-Json -InputObject $ordered
    [IO.File]::WriteAllText($RolesFile, $json, $Utf8)
}

function Normalize-UserName([string]$u) {
    if (-not $u) { return '' }
    $u = $u.Trim()
    if ($u -match '^[^\\]+\\(.+)$') { $u = $Matches[1] }
    if ($u -match '^(.+)@(pam|pve|local|win)$') {
        $base = $Matches[1]
        if ($u.ToLower() -ne 'root@pam') { $u = $base }
    }
    return $u
}

function Test-IsSuperAdmin([string]$u) {
    $norm = (Normalize-UserName $u).ToLower()
    if ($script:SuperAdmins -contains $norm) { return $true }
    try {
        $lu = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name.ToLower() -eq $norm } | Select-Object -First 1
        if ($lu -and $lu.SID.Value -like '*-500') { return $true }
    } catch { }
    return $false
}

function Get-EffectiveRole([string]$u) {
    $norm = (Normalize-UserName $u).ToLower()
    if (-not $norm) { return 'blocked' }
    if (Test-IsSuperAdmin $norm) { return 'admin' }
    $roles = Read-RolesMap
    if ($roles.ContainsKey($norm)) {
        $r = $roles[$norm].ToLower()
        if ($r -in @('admin', 'operator', 'blocked')) { return $r }
    }
    # Regra padrao corporativa: qualquer outro usuario do SO/PVE inicia como Operador (leitura + locate)
    return 'operator'
}

function Get-SystemUsersList {
    $roles = Read-RolesMap
    $list = New-Object System.Collections.ArrayList
    $seen = @{}
    try {
        $localUsers = Get-LocalUser -ErrorAction Stop
        foreach ($u in $localUsers) {
            # Ignora contas internas de sistema que nunca fazem login interativo
            if ($u.SID.Value -like '*-501' -or $u.SID.Value -like '*-503' -or $u.SID.Value -like '*-504') { continue }
            $nameLower = $u.Name.ToLower()
            $seen[$nameLower] = $true
            $super = Test-IsSuperAdmin $u.Name
            $effRole = Get-EffectiveRole $u.Name
            [void]$list.Add([ordered]@{
                username   = $u.Name
                realm      = $env:COMPUTERNAME
                enabled    = [bool]$u.Enabled
                superAdmin = [bool]$super
                role       = $effRole
                comment    = [string]$u.Description
            })
        }
    } catch {
        Write-Log "Erro em Get-LocalUser: $($_.Exception.Message)"
    }
    # Inclui eventuais usuarios de AD/PVE configurados manualmente em roles.json
    foreach ($k in $roles.Keys) {
        if (-not $seen.ContainsKey($k)) {
            [void]$list.Add([ordered]@{
                username   = $k
                realm      = 'custom'
                enabled    = $true
                superAdmin = (Test-IsSuperAdmin $k)
                role       = (Get-EffectiveRole $k)
                comment    = 'Configurado em roles.json'
            })
        }
    }
    return $list
}

# ---------------------------------------------------------------- Autenticacao & Sessoes
function Get-ClientIp($ctx) {
    try { return $ctx.Request.RemoteEndPoint.Address.ToString() } catch { return 'unknown' }
}

function Test-RateLimit([string]$ip) {
    if (-not $script:FailedLogins.ContainsKey($ip)) { return $true }
    $entry = $script:FailedLogins[$ip]
    if ($entry.LockedUntil -and (Get-Date) -lt $entry.LockedUntil) { return $false }
    if ((Get-Date) -gt $entry.FirstFail.AddMinutes(10)) {
        $script:FailedLogins.Remove($ip)
    }
    return $true
}

function Register-LoginFailure([string]$ip) {
    $now = Get-Date
    if (-not $script:FailedLogins.ContainsKey($ip)) {
        $script:FailedLogins[$ip] = @{ Count = 1; FirstFail = $now; LockedUntil = $null }
    } else {
        $e = $script:FailedLogins[$ip]
        $e.Count++
        if ($e.Count -ge 5) {
            $e.LockedUntil = $now.AddMinutes(5)
            Write-Log "SECURITY IP $ip bloqueado temporariamente por 5 min apos $($e.Count) falhas de login." -Audit
        }
    }
}

function Clear-LoginFailures([string]$ip) {
    if ($script:FailedLogins.ContainsKey($ip)) { $script:FailedLogins.Remove($ip) }
}

function Invoke-OsAuthenticate([string]$rawUser, [string]$password) {
    if (-not $rawUser -or -not $password) {
        return @{ Ok = $false; Message = 'Informe usuário e senha.' }
    }
    $domain = '.'
    $user = $rawUser.Trim()
    if ($user -match '^([^\\]+)\\(.+)$') {
        $domain = $Matches[1]
        $user   = $Matches[2]
    } elseif ($user -match '^(.+)@(.+)$') {
        $uPart = $Matches[1]
        $dPart = $Matches[2]
        if ($dPart.ToLower() -in @('pam', 'pve', 'local', 'localhost', $env:COMPUTERNAME.ToLower())) {
            $user = $(if ($uPart.ToLower() -eq 'root') { $script:RootUser } else { $uPart })
            $domain = '.'
        } else {
            $user = $rawUser
            $domain = $null
        }
    }

    # Verifica se existe usuario local com esse nome para obter a grafia exata
    $canonical = $user
    try {
        $lu = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name.ToLower() -eq $user.ToLower() } | Select-Object -First 1
        if ($lu) {
            $canonical = $lu.Name
            if (-not $lu.Enabled) {
                return @{ Ok = $false; Message = "A conta '$canonical' está desativada no Windows." }
            }
        }
    } catch { }

    $token = [IntPtr]::Zero
    try {
        # LOGON32_LOGON_NETWORK = 3, LOGON32_PROVIDER_DEFAULT = 0
        $ok = [PercWinAuth]::LogonUser($user, $domain, $password, 3, 0, [ref]$token)
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    } finally {
        if ($token -ne [IntPtr]::Zero) { [void][PercWinAuth]::CloseHandle($token) }
    }

    if (-not $ok) {
        if ($err -eq 1327) {
            return @{ Ok = $false; Message = "O Windows bloqueia login em rede para contas com senha em branco (erro 1327). Defina uma senha para '$canonical'." }
        }
        return @{ Ok = $false; Message = 'Usuário ou senha inválidos.' }
    }

    $role = Get-EffectiveRole $canonical
    if ($role -eq 'blocked') {
        return @{ Ok = $false; Message = "Acesso ao PERC Manager bloqueado para o usuário '$canonical'. Contate um Administrador." }
    }

    return @{ Ok = $true; Username = $canonical; Role = $role; SuperAdmin = (Test-IsSuperAdmin $canonical) }
}

function New-SessionToken([string]$username, [string]$role, [bool]$superAdmin, [string]$ip) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $tok = [BitConverter]::ToString($bytes).Replace('-', '').ToLower()
    $now = Get-Date
    $script:Sessions[$tok] = @{
        Token      = $tok
        Username   = $username
        Role       = $role
        SuperAdmin = $superAdmin
        Ip         = $ip
        Created    = $now
        LastSeen   = $now
    }
    return $tok
}

function Get-RequestToken($ctx) {
    $req = $ctx.Request
    $hdr = [string]$req.Headers['X-PERC-Session']
    if ($hdr) { return $hdr.Trim() }
    $auth = [string]$req.Headers['Authorization']
    if ($auth -match '^Bearer\s+(.+)$') { return $Matches[1].Trim() }
    $cookieHdr = [string]$req.Headers['Cookie']
    if ($cookieHdr -match '(?:^|;\s*)perc_session=([0-9a-fA-F]{32,128})') {
        return $Matches[1].ToLower()
    }
    return $null
}

function Get-ActiveSession($ctx) {
    $tok = Get-RequestToken $ctx
    if (-not $tok -or -not $script:Sessions.ContainsKey($tok)) { return $null }
    $s = $script:Sessions[$tok]
    $now = Get-Date
    if (($now - $s.LastSeen).TotalMinutes -gt $script:SessionTtlMin) {
        $script:Sessions.Remove($tok)
        return $null
    }
    # Revalida o papel em tempo real caso um admin tenha alterado permissoes
    $currentRole = Get-EffectiveRole $s.Username
    if ($currentRole -eq 'blocked') {
        $script:Sessions.Remove($tok)
        return $null
    }
    $s.Role = $currentRole
    $s.SuperAdmin = (Test-IsSuperAdmin $s.Username)
    $s.LastSeen = $now
    return $s
}

# ---------------------------------------------------------------- perccli
function Invoke-Perc {
    param([string]$Arguments, [int]$TimeoutSec = 90)
    if (-not (Test-Path $PercCli)) { throw "perccli64.exe nao encontrado em $PercCli" }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $PercCli
    $psi.Arguments              = $Arguments
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.CreateNoWindow         = $true
    $psi.WorkingDirectory       = $CliWorkDir
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = [Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        throw "perccli64 $Arguments excedeu ${TimeoutSec}s"
    }
    $p.WaitForExit()
    $out = $outTask.Result
    Write-Verbose ("perccli64 {0} -> exit {1} ({2} ms)" -f $Arguments, $p.ExitCode, $sw.ElapsedMilliseconds)
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Out = $out; Err = $errTask.Result; Ms = $sw.ElapsedMilliseconds }
}

function Get-JsonBlock([string]$text) {
    if (-not $text) { return $null }
    $a = $text.IndexOf('{'); $b = $text.LastIndexOf('}')
    if ($a -lt 0 -or $b -le $a) { return $null }
    return $text.Substring($a, $b - $a + 1)
}

function Test-PercSuccess([string]$json) {
    if (-not $json) { return $false }
    return ($json -match '"Command Status"\s*:\s*\{[^}]*"Status"\s*:\s*"Success"')
}

function Get-PercDescription([string]$json) {
    if ($json -match '"Command Status"\s*:\s*\{[^}]*"Description"\s*:\s*"([^"]*)"') { return $Matches[1] }
    return ''
}

# ---------------------------------------------------------------- PCIe (via Windows PnP)
function Get-PcieInfo {
    if ($script:PcieInfo -and ((Get-Date) - $script:PcieTime).TotalMinutes -lt 10) { return $script:PcieInfo }
    $info = [ordered]@{}
    try {
        $dev = Get-PnpDevice -PresentOnly -ErrorAction Stop |
               Where-Object { $_.InstanceId -like 'PCI\VEN_1000&DEV_005D*' } | Select-Object -First 1
        if ($dev) {
            $info.instanceId   = $dev.InstanceId
            $info.friendlyName = $dev.FriendlyName
            $info.pnpStatus    = [string]$dev.Status
            foreach ($k in 'CurrentLinkSpeed', 'CurrentLinkWidth', 'MaxLinkSpeed', 'MaxLinkWidth') {
                try {
                    $v = (Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName ("DEVPKEY_PciDevice_" + $k) -ErrorAction Stop).Data
                    if ($null -ne $v) { $info[$k] = [int]$v }
                } catch { }
            }
        }
    } catch { $info.error = $_.Exception.Message }
    $script:PcieInfo = $info
    $script:PcieTime = Get-Date
    return $info
}

# ---------------------------------------------------------------- caminho do disco
function Get-DrivePath($enclosure, [int]$slot) {
    if ($null -eq $enclosure -or "$enclosure" -eq '' -or "$enclosure" -eq '-1') { return "/c0/s$slot" }
    return "/c0/e$([int]$enclosure)/s$slot"
}
function Get-DriveKey($enclosure, [int]$slot) {
    if ($null -eq $enclosure -or "$enclosure" -eq '' -or "$enclosure" -eq '-1') { return ":$slot" }
    return "$([int]$enclosure):$slot"
}

function Use-DemoMode { return ($Demo -or -not (Test-Path $PercCli)) }

function Read-Sample {
    if (-not (Test-Path $SampleFile)) { return $null }
    return [IO.File]::ReadAllText($SampleFile, [Text.Encoding]::UTF8)
}

function Get-LocatedJson {
    $keys = @($script:Located.Keys | ForEach-Object { [string]$_ })
    return (ConvertTo-Json -InputObject $keys -Compress)
}
function Get-OverridesJson {
    if ($script:DemoOverrides.Count -eq 0) { return '{}' }
    return (ConvertTo-Json -InputObject $script:DemoOverrides -Compress)
}

# ---------------------------------------------------------------- /api/status
function Get-StatusJson([bool]$force) {
    if (-not $force -and $script:StatusCache -and ((Get-Date) - $script:StatusTime).TotalSeconds -lt 3) {
        return $script:StatusCache
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $errors = New-Object System.Collections.ArrayList
    $ts = (Get-Date).ToString('o')
    $hostName = ConvertTo-JsonString $env:COMPUTERNAME
    $common = '"version":' + (ConvertTo-JsonString $Version) + ',"host":' + $hostName + ',"timestamp":' + (ConvertTo-JsonString $ts) +
              ',"admin":' + ($(if (Test-IsAdmin) { 'true' } else { 'false' }))

    if (-not (Use-DemoMode)) {
        $ctrl = $null; $drives = $null; $bbu = $null
        try {
            $r = Invoke-Perc '/c0 show all J'
            $ctrl = Get-JsonBlock $r.Out
            if (-not (Test-PercSuccess $ctrl)) { [void]$errors.Add('/c0 show all: ' + (Get-PercDescription $ctrl) + ' ' + $r.Err) }
        } catch { [void]$errors.Add('/c0 show all: ' + $_.Exception.Message) }

        if ($ctrl -and (Test-PercSuccess $ctrl)) {
            $scopes = @('/c0/eall/sall', '/c0/sall')
            if ($script:DriveScope) { $scopes = @($script:DriveScope) + @($scopes | Where-Object { $_ -ne $script:DriveScope }) }
            foreach ($sc in $scopes) {
                try {
                    $r = Invoke-Perc "$sc show all J"
                    $j = Get-JsonBlock $r.Out
                    if ((Test-PercSuccess $j) -and ($j -match '"Drive /c0')) { $drives = $j; $script:DriveScope = $sc; break }
                    if (-not $drives) { $drives = $j }
                } catch { [void]$errors.Add("$sc show all: " + $_.Exception.Message) }
            }
            foreach ($b in @('/c0/bbu', '/c0/cv')) {
                try {
                    $r = Invoke-Perc "$b show all J"
                    $j = Get-JsonBlock $r.Out
                    if (Test-PercSuccess $j) { $bbu = $j; break }
                    if (-not $bbu) { $bbu = $j }
                } catch { [void]$errors.Add("$b show all: " + $_.Exception.Message) }
            }
            $pcie = ConvertTo-Json -InputObject (Get-PcieInfo) -Compress
            $errJson = ConvertTo-Json -InputObject @($errors | ForEach-Object { [string]$_ }) -Compress
            $json = '{"ok":true,"source":"live",' + $common +
                    ',"driveScope":' + (ConvertTo-JsonString $script:DriveScope) +
                    ',"durationMs":' + $sw.ElapsedMilliseconds +
                    ',"located":' + (Get-LocatedJson) + ',"overrides":{}' +
                    ',"pcie":' + $pcie + ',"errors":' + $errJson +
                    ',"controller":' + (ConvertTo-JsonString $ctrl) +
                    ',"drives":' + (ConvertTo-JsonString $drives) +
                    ',"bbu":' + (ConvertTo-JsonString $bbu) + '}'
            $script:StatusCache = $json; $script:StatusTime = Get-Date
            if (((Get-Date) - $script:LastMetricsTime).TotalSeconds -ge $script:MetricsIntervalSec) {
                try { [void](Save-MetricsSnapshot $ctrl $drives $bbu) } catch { Write-Log "Aviso ao gravar metrica: $($_.Exception.Message)" }
            }
            return $json
        }
        if (-not (Test-IsAdmin)) { [void]$errors.Add('O servidor NAO esta rodando como Administrador - o perccli64 precisa de privilegio elevado.') }
        Write-Log ('Falha ao ler controladora: ' + ($errors -join ' | '))
    }

    $sample = Read-Sample
    $src = $(if (Use-DemoMode) { 'demo' } else { 'demo-fallback' })
    if (-not (Test-Path $PercCli)) { [void]$errors.Add("perccli64.exe nao encontrado em $Root") }
    $errJson = ConvertTo-Json -InputObject @($errors | ForEach-Object { [string]$_ }) -Compress
    if (-not $sample) {
        return '{"ok":false,"source":"none",' + $common + ',"errors":' + $errJson + '}'
    }
    $json = '{"ok":true,"source":"' + $src + '",' + $common + ',"durationMs":' + $sw.ElapsedMilliseconds +
            ',"located":' + (Get-LocatedJson) + ',"overrides":' + (Get-OverridesJson) +
            ',"errors":' + $errJson + ',"sample":' + $sample + '}'
    $script:StatusCache = $json; $script:StatusTime = Get-Date
    return $json
}

# ---------------------------------------------------------------- /api/events
function Get-EventsJson([bool]$force, [int]$count) {
    if ($count -lt 10) { $count = 10 }; if ($count -gt 2000) { $count = 2000 }
    if (-not $force -and $script:EventsCache -and ((Get-Date) - $script:EventsTime).TotalSeconds -lt 30) { return $script:EventsCache }

    if (-not (Use-DemoMode)) {
        $text = $null; $err = ''
        try {
            $r = Invoke-Perc "/c0 show events type=latest=$count" 120
            $text = $r.Out
            if ($text -notmatch 'seqNum') {
                $r = Invoke-Perc '/c0 show events' 180
                $full = $r.Out
                $idx = New-Object System.Collections.ArrayList
                foreach ($m in [regex]::Matches($full, '(?m)^seqNum:')) { [void]$idx.Add($m.Index) }
                if ($idx.Count -gt $count) { $text = $full.Substring($idx[$idx.Count - $count]) } else { $text = $full }
            }
        } catch { $err = $_.Exception.Message }
        if ($text -and $text -match 'seqNum') {
            $json = '{"ok":true,"source":"live","timestamp":' + (ConvertTo-JsonString (Get-Date).ToString('o')) +
                    ',"error":' + (ConvertTo-JsonString $err) + ',"text":' + (ConvertTo-JsonString $text) + '}'
            $script:EventsCache = $json; $script:EventsTime = Get-Date
            return $json
        }
        if (-not $err) { $err = 'Nenhum evento retornado. ' + ($text -replace '\s+', ' ') }
        Write-Log "Falha eventos: $err"
        if (-not (Read-Sample)) {
            return '{"ok":false,"source":"live","error":' + (ConvertTo-JsonString $err) + ',"text":""}'
        }
    }
    $evText = ''
    try { $evText = [string]((Read-Sample | ConvertFrom-Json).events) } catch { }
    return '{"ok":true,"source":"demo","timestamp":' + (ConvertTo-JsonString (Get-Date).ToString('o')) +
           ',"error":"","text":' + (ConvertTo-JsonString $evText) + '}'
}

# ---------------------------------------------------------------- /api/metrics (historico em logs/metrics.jsonl)
function Get-EpochSeconds {
    return [int64]([datetime]::UtcNow - [datetime]'1970-01-01T00:00:00Z').TotalSeconds
}

function Prune-MetricsFile {
    if (-not (Test-Path $MetricsFile)) { return }
    if (((Get-Date) - $script:LastMetricsPrune).TotalHours -lt 6) { return }
    $script:LastMetricsPrune = Get-Date
    try {
        $cutoff = (Get-EpochSeconds) - ($script:MetricsRetentionDays * 86400)
        $lines = [IO.File]::ReadAllLines($MetricsFile, $Utf8)
        if ($lines.Count -le 10) { return }
        $kept = New-Object System.Collections.Generic.List[string]
        foreach ($ln in $lines) {
            if (-not $ln) { continue }
            if ($ln -match '^\{"ts":(\d+)') {
                if ([int64]$Matches[1] -ge $cutoff) { $kept.Add($ln) }
            }
        }
        if ($kept.Count -lt $lines.Count) {
            $tmp = $MetricsFile + '.tmp'
            [IO.File]::WriteAllLines($tmp, $kept.ToArray(), $Utf8)
            Move-Item $tmp $MetricsFile -Force
        }
    } catch {
        Write-Log "Aviso Prune-MetricsFile: $($_.Exception.Message)"
    }
}

function Save-MetricsSnapshot([string]$ctrlJson, [string]$drivesJson, [string]$bbuJson) {
    if (-not $ctrlJson -or -not $drivesJson) { return $null }
    $now = Get-Date
    $ts  = Get-EpochSeconds
    $iso = $now.ToString('o')

    $roc = $null; $ctrlT = $null
    if ($ctrlJson -match '"ROC temperature\(Degree Celsius\)"\s*:\s*(-?\d+)') { $roc = [int]$Matches[1] }
    if ($ctrlJson -match '"Ctrl temperature\(Degree Celsius\)"\s*:\s*(-?\d+)') { $ctrlT = [int]$Matches[1] }

    $bbuT = $null; $bbuChg = $null
    if ($bbuJson) {
        if ($bbuJson -match '"Property"\s*:\s*"Temperature"\s*,\s*"Value"\s*:\s*"(-?\d+)\s*C"') { $bbuT = [int]$Matches[1] }
        if ($bbuJson -match '"Property"\s*:\s*"Relative State of Charge"\s*,\s*"Value"\s*:\s*"(\d+)\s*%"') { $bbuChg = [int]$Matches[1] }
    }

    $drvEntries = [ordered]@{}
    try {
        $dRoot = ($drivesJson | ConvertFrom-Json).Controllers[0].'Response Data'
        if ($dRoot) {
            foreach ($p in $dRoot.PSObject.Properties) {
                if ($p.Name -match '^Drive /c\d+(?:/e(\d+))?/s(\d+)$') {
                    $slot = [string][int]$Matches[2]
                    $base = $p.Name
                    $row  = if ($p.Value -and $p.Value.Count -gt 0) { $p.Value[0] } else { $null }
                    $det  = $dRoot."$base - Detailed Information"
                    $stO  = if ($det) { $det."$base State" } else { $null }
                    $atO  = if ($det) { $det."$base Device attributes" } else { $null }

                    $temp = $null
                    if ($stO -and $stO.'Drive Temperature' -match '(-?\d+)\s*C') { $temp = [int]$Matches[1] }
                    $mErr = if ($stO -and $null -ne $stO.'Media Error Count') { [int]$stO.'Media Error Count' } else { 0 }
                    $oErr = if ($stO -and $null -ne $stO.'Other Error Count') { [int]$stO.'Other Error Count' } else { 0 }
                    $pErr = if ($stO -and $null -ne $stO.'Predictive Failure Count') { [int]$stO.'Predictive Failure Count' } else { 0 }
                    $sn   = if ($atO -and $atO.SN) { ([string]$atO.SN).Trim() } else { '' }
                    $st   = if ($row -and $row.State) { ([string]$row.State).Trim() } else { '' }

                    $drvEntries[$slot] = [ordered]@{
                        t  = $temp
                        m  = $mErr
                        o  = $oErr
                        p  = $pErr
                        sn = $sn
                        st = $st
                    }
                }
            }
        }
    } catch {
        Write-Log "Aviso parse drives em Save-MetricsSnapshot: $($_.Exception.Message)"
    }

    $snap = [ordered]@{
        ts        = $ts
        iso       = $iso
        roc       = $roc
        ctrl      = $ctrlT
        bbu       = $bbuT
        bbuCharge = $bbuChg
        drives    = $drvEntries
    }
    $line = ConvertTo-Json -InputObject $snap -Compress -Depth 5
    [IO.File]::AppendAllText($MetricsFile, $line + "`r`n", $Utf8)
    $script:LastMetricsTime = $now
    Prune-MetricsFile
    return $line
}

function Invoke-MetricsCollect([bool]$force) {
    if (-not $force -and ((Get-Date) - $script:LastMetricsTime).TotalSeconds -lt $script:MetricsIntervalSec) {
        return $null
    }
    if (Use-DemoMode) {
        $sRaw = Read-Sample
        if (-not $sRaw) { return $null }
        $sObj = $sRaw | ConvertFrom-Json
        $cJ = ConvertTo-Json -InputObject $sObj.controller -Compress -Depth 10
        $dJ = ConvertTo-Json -InputObject $sObj.drives -Compress -Depth 10
        $bJ = ConvertTo-Json -InputObject $sObj.bbu -Compress -Depth 10
        return (Save-MetricsSnapshot $cJ $dJ $bJ)
    }
    $rC = Invoke-Perc '/c0 show all J'
    $ctrl = Get-JsonBlock $rC.Out
    if (-not (Test-PercSuccess $ctrl)) { return $null }
    $drives = $null
    $scopes = @('/c0/eall/sall', '/c0/sall')
    if ($script:DriveScope) { $scopes = @($script:DriveScope) + @($scopes | Where-Object { $_ -ne $script:DriveScope }) }
    foreach ($sc in $scopes) {
        try {
            $rD = Invoke-Perc "$sc show all J"
            $j = Get-JsonBlock $rD.Out
            if ((Test-PercSuccess $j) -and ($j -match '"Drive /c0')) { $drives = $j; $script:DriveScope = $sc; break }
            if (-not $drives) { $drives = $j }
        } catch { }
    }
    $bbu = $null
    foreach ($b in @('/c0/bbu', '/c0/cv')) {
        try {
            $rB = Invoke-Perc "$b show all J"
            $j = Get-JsonBlock $rB.Out
            if (Test-PercSuccess $j) { $bbu = $j; break }
        } catch { }
    }
    return (Save-MetricsSnapshot $ctrl $drives $bbu)
}

function Get-MetricsJson([string]$range) {
    if (-not $range) { $range = '24h' }
    $range = $range.ToLower()
    $winSec = switch ($range) {
        '7d'  { 7 * 86400 }
        '30d' { 30 * 86400 }
        default { $range = '24h'; 86400 }
    }
    if (-not (Test-Path $MetricsFile)) {
        try { [void](Invoke-MetricsCollect $true) } catch { }
    }
    $nowTs = Get-EpochSeconds
    $cutoffRange = $nowTs - $winSec
    $cutoff24h   = $nowTs - 86400

    $allLines = @()
    if (Test-Path $MetricsFile) {
        try { $allLines = [IO.File]::ReadAllLines($MetricsFile, $Utf8) } catch { $allLines = @() }
    }

    $inRange = New-Object System.Collections.Generic.List[string]
    $in24h   = New-Object System.Collections.Generic.List[string]
    $totalValid = 0

    foreach ($ln in $allLines) {
        if (-not $ln) { continue }
        if ($ln -match '^\{"ts":(\d+)') {
            $totalValid++
            $t = [int64]$Matches[1]
            if ($t -ge $cutoffRange) { $inRange.Add($ln) }
            if ($t -ge $cutoff24h)   { $in24h.Add($ln) }
        }
    }

    # Downsample para no maximo 360 pontos no grafico se for 7d/30d, preservando o primeiro e o ultimo
    $maxPts = 360
    $sampled = New-Object System.Collections.Generic.List[string]
    if ($inRange.Count -le $maxPts) {
        $sampled = $inRange
    } else {
        $step = [double]($inRange.Count - 1) / [double]($maxPts - 1)
        for ($i = 0; $i -lt $maxPts; $i++) {
            $idx = [int][Math]::Round($i * $step)
            if ($idx -ge $inRange.Count) { $idx = $inRange.Count - 1 }
            $sampled.Add($inRange[$idx])
        }
    }

    $ptsJson   = '[' + ($sampled.ToArray() -join ',') + ']'
    $pts24Json = if ($range -eq '24h') { $ptsJson } else { '[' + ($in24h.ToArray() -join ',') + ']' }

    return '{"ok":true,"range":' + (ConvertTo-JsonString $range) +
           ',"intervalSec":' + $script:MetricsIntervalSec +
           ',"retentionDays":' + $script:MetricsRetentionDays +
           ',"totalSamples":' + $totalValid +
           ',"rangeSamples":' + $inRange.Count +
           ',"points":' + $ptsJson +
           ',"points24h":' + $pts24Json + '}'
}

# ---------------------------------------------------------------- validacao de corpo
function Get-SlotArgs($body) {
    if ($null -eq $body.slot) { throw 'slot ausente' }
    $slot = [int]$body.slot
    if ($slot -lt 0 -or $slot -gt 31) { throw 'slot invalido' }
    $enc = $null
    if ($null -ne $body.enclosure -and "$($body.enclosure)" -ne '') {
        $enc = [int]$body.enclosure
        if ($enc -lt 0 -or $enc -gt 255) { throw 'enclosure invalido' }
    }
    return @{ Slot = $slot; Enclosure = $enc; Path = (Get-DrivePath $enc $slot); Key = (Get-DriveKey $enc $slot) }
}

function Get-PercResultJson($r) {
    $j = Get-JsonBlock $r.Out
    $ok = Test-PercSuccess $j
    $desc = Get-PercDescription $j
    $detail = ''
    if ($j -match '"ErrMsg"\s*:\s*"([^"]*)"') { $detail = $Matches[1] }
    return @{ Ok = $ok; Description = $desc; Detail = $detail; Raw = $j }
}

# ---------------------------------------------------------------- /api/locate
function Stop-LocateJob([string]$key) {
    $jobName = "PERCLocate_$key"
    try {
        Get-Job -Name $jobName -ErrorAction SilentlyContinue | Stop-Job -PassThru -ErrorAction SilentlyContinue | Remove-Job -Force -ErrorAction SilentlyContinue
    } catch { }
}

function Start-ActivityLocate([string]$drivePath, [string]$key) {
    $rInfo = Invoke-Perc "$drivePath show all J" 30
    $sn = ''
    if ($rInfo.Out -match '"SN"\s*:\s*"([^"]+)"') { $sn = $Matches[1].Trim() }
    if (-not $sn) { return $null }
    $disk = Get-Disk | Where-Object { $_.SerialNumber -and $_.SerialNumber.Trim() -eq $sn } | Select-Object -First 1
    if (-not $disk) { return $null }
    Stop-LocateJob $key
    $diskNum = [int]$disk.Number
    $diskSize = [int64]$disk.Size
    $jobName = "PERCLocate_$key"
    [void](Start-Job -Name $jobName -ScriptBlock {
        param($num, $size)
        $fs = $null
        try {
            $fs = [System.IO.File]::Open("\\.\PhysicalDrive$num", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $buf = New-Object byte[] 65536
            $rng = New-Object System.Random
            $maxBlocks = [int64]($size / 65536) - 16
            if ($maxBlocks -lt 100) { $maxBlocks = 100 }
            $until = (Get-Date).AddMinutes(3)
            while ((Get-Date) -lt $until) {
                $sw = [Diagnostics.Stopwatch]::StartNew()
                while ($sw.ElapsedMilliseconds -lt 300) {
                    $blk = [int64]($rng.NextDouble() * $maxBlocks)
                    [void]$fs.Seek(($blk * 65536), [System.IO.SeekOrigin]::Begin)
                    [void]$fs.Read($buf, 0, $buf.Length)
                }
                Start-Sleep -Milliseconds 350
            }
        } catch {
        } finally {
            if ($fs) { try { $fs.Close() } catch { } }
        }
    } -ArgumentList $diskNum, $diskSize)
    return @{ DiskNumber = $diskNum; Serial = $sn; Model = $disk.FriendlyName }
}

function Invoke-Locate($body, $actor) {
    $a = Get-SlotArgs $body
    $action = [string]$body.action
    if ($action -ne 'start' -and $action -ne 'stop') { throw 'action deve ser start ou stop' }
    if (Use-DemoMode) {
        if ($action -eq 'start') { $script:Located[$a.Key] = (Get-Date).ToString('o') } else { $script:Located.Remove($a.Key) }
        $script:StatusCache = $null
        Write-Log "[$actor] DEMO locate $action $($a.Path)" -Audit
        return '{"ok":true,"simulated":true,"message":"Modo demonstracao: LED simulado.","located":' + (Get-LocatedJson) + '}'
    }
    $r = Invoke-Perc "$($a.Path) $action locate J" 60
    $res = Get-PercResultJson $r
    $msg = ($res.Description + ' ' + $res.Detail).Trim()
    $fallbackUsed = $false

    if ($action -eq 'start') {
        if ($res.Ok) {
            $script:Located[$a.Key] = (Get-Date).ToString('o')
        } elseif ($res.Detail -match 'Operation not allowed') {
            $fb = Start-ActivityLocate $a.Path $a.Key
            if ($fb) {
                $res.Ok = $true
                $fallbackUsed = $true
                $script:Located[$a.Key] = (Get-Date).ToString('o')
                $msg = "LED de atividade piscando via PhysicalDrive$($fb.DiskNumber) (SN $($fb.Serial) - modo HBA sem backplane SES)."
            }
        }
    } else {
        Stop-LocateJob $a.Key
        $hadLoc = $script:Located.ContainsKey($a.Key)
        $script:Located.Remove($a.Key)
        if (-not $res.Ok -and ($hadLoc -or $res.Detail -match 'Operation not allowed')) {
            $res.Ok = $true
            $fallbackUsed = $true
            $msg = "Piscar LED encerrado em $($a.Path)."
        }
    }

    $script:StatusCache = $null
    Write-Log ("[{0}] LOCATE {1} {2} -> {3} (fallback={4}) {5}" -f $actor, $action, $a.Path, $(if ($res.Ok) { 'OK' } else { 'FALHA' }), $fallbackUsed, $msg) -Audit
    return '{"ok":' + $(if ($res.Ok) { 'true' } else { 'false' }) +
           ',"fallback":' + $(if ($fallbackUsed) { 'true' } else { 'false' }) +
           ',"message":' + (ConvertTo-JsonString $msg) +
           ',"located":' + (Get-LocatedJson) + ',"raw":' + (ConvertTo-JsonString $res.Raw) + '}'
}

# ---------------------------------------------------------------- /api/mode
function Invoke-Mode($body, $actor) {
    $a = Get-SlotArgs $body
    $target = ([string]$body.target).ToLower()
    if ($target -ne 'jbod' -and $target -ne 'ugood') { throw 'target deve ser jbod ou ugood' }
    $expected = "SLOT $($a.Slot)"
    if (([string]$body.confirm).Trim().ToUpper() -ne $expected) { throw "confirmacao invalida (digite '$expected')" }

    if (Use-DemoMode) {
        $script:DemoOverrides[$a.Key] = $(if ($target -eq 'jbod') { 'JBOD' } else { 'UGood' })
        $script:StatusCache = $null
        Write-Log "[$actor] DEMO mode $target $($a.Path)" -Audit
        return '{"ok":true,"simulated":true,"message":"Modo demonstracao: alteracao simulada (nenhum comando enviado)."}'
    }

    $r = Invoke-Perc "$($a.Path) show J" 60
    $j = Get-JsonBlock $r.Out
    if (-not (Test-PercSuccess $j)) { throw ("nao foi possivel ler o disco $($a.Path): " + (Get-PercDescription $j)) }
    $state = ''
    if ($j -match '"State"\s*:\s*"([^"]+)"') { $state = $Matches[1].Trim() }
    if ($j -match '"DG"\s*:\s*(\d+)') { throw "o disco $($a.Path) pertence ao Drive Group $($Matches[1]) - operacao bloqueada" }

    if ($target -eq 'jbod') {
        if ($state -eq 'JBOD') { return '{"ok":true,"message":"O disco ja esta em JBOD."}' }
        if ($state -ne 'UGood') { throw "estado atual '$state' - so e possivel converter para JBOD a partir de UGood" }
        $cmd = "$($a.Path) set jbod J"
    } else {
        if ($state -eq 'UGood') { return '{"ok":true,"message":"O disco ja esta em UGood."}' }
        if ($state -ne 'JBOD') { throw "estado atual '$state' - so e possivel converter para UGood a partir de JBOD" }
        $cmd = "$($a.Path) set good force J"
    }
    $r = Invoke-Perc $cmd 120
    $res = Get-PercResultJson $r
    $msg = ($res.Description + ' ' + $res.Detail).Trim()
    if (-not $res.Ok -and $res.Detail -match 'Operation not allowed') {
        $rp = Invoke-Perc '/c0 show personality J' 30
        if ($rp.Out -match '"Current Personality"[^}]*"Value"\s*:\s*"HBA') {
            $msg = "Bloqueado pelo firmware: a PERC H730P esta em HBA-Mode (todos os discos ficam fixos em JBOD). Para usar UGood/RAID, altere a controladora para RAID-Mode (perccli64 /c0 set personality=RAID + reboot)."
        }
    }
    $script:StatusCache = $null
    Write-Log ("[{0}] MODE {1} ({2} -> {3}) -> {4} {5}" -f $actor, $a.Path, $state, $target, $(if ($res.Ok) { 'OK' } else { 'FALHA' }), $msg) -Audit
    return '{"ok":' + $(if ($res.Ok) { 'true' } else { 'false' }) +
           ',"previous":' + (ConvertTo-JsonString $state) +
           ',"message":' + (ConvertTo-JsonString $msg) +
           ',"raw":' + (ConvertTo-JsonString $res.Raw) + '}'
}

# ---------------------------------------------------------------- HTTP
function Send-Bytes($ctx, [int]$code, [string]$contentType, [byte[]]$bytes, [string]$cookie = $null) {
    $res = $ctx.Response
    $res.StatusCode = $code
    $res.ContentType = $contentType
    $res.Headers['Cache-Control'] = 'no-store'
    $res.Headers['X-Content-Type-Options'] = 'nosniff'
    $res.Headers['X-Frame-Options'] = 'DENY'
    if ($cookie) { $res.Headers['Set-Cookie'] = $cookie }
    $res.ContentLength64 = $bytes.Length
    $res.OutputStream.Write($bytes, 0, $bytes.Length)
}
function Send-Json($ctx, [int]$code, [string]$json, [string]$cookie = $null) {
    Send-Bytes $ctx $code 'application/json; charset=utf-8' ($Utf8.GetBytes($json)) $cookie
}
function Send-Error($ctx, [int]$code, [string]$msg, [string]$errCode = '') {
    $extra = $(if ($errCode) { ',"code":' + (ConvertTo-JsonString $errCode) } else { '' })
    Send-Json $ctx $code ('{"ok":false,"message":' + (ConvertTo-JsonString $msg) + $extra + '}')
}

function Read-Body($ctx) {
    $req = $ctx.Request
    if ($req.ContentLength64 -gt 65536) { throw 'corpo muito grande' }
    $sr = New-Object IO.StreamReader($req.InputStream, $Utf8)
    $txt = $sr.ReadToEnd(); $sr.Close()
    if (-not $txt) { return New-Object psobject }
    return ($txt | ConvertFrom-Json)
}

function Invoke-Request($ctx) {
    $req = $ctx.Request
    $path = $req.Url.AbsolutePath.ToLower()
    $method = $req.HttpMethod
    $ip = Get-ClientIp $ctx
    $hostHdr = ([string]$req.Headers['Host']).ToLower()

    if ($method -eq 'POST') {
        if (-not $req.Headers['X-PERC-Client'] -or ([string]$req.ContentType) -notlike 'application/json*') {
            Send-Error $ctx 403 'Requisicao recusada (cabecalho X-PERC-Client / JSON obrigatorio)'; return
        }
        $origin = ([string]$req.Headers['Origin']).ToLower()
        if ($origin -and $hostHdr -and ($origin -ne "http://$hostHdr" -and $origin -ne "https://$hostHdr")) {
            Send-Error $ctx 403 'Origem cruzada (CSRF) nao permitida'; return
        }
    }

    # Rotas publicas (HTML estatico, healthcheck e autenticacao)
    switch -Exact ("$method $path") {
        'GET /' {
            if (-not (Test-Path $IndexFile)) { Send-Error $ctx 404 'index.html nao encontrado'; return }
            Send-Bytes $ctx 200 'text/html; charset=utf-8' ([IO.File]::ReadAllBytes($IndexFile)); return
        }
        'GET /index.html' {
            Send-Bytes $ctx 200 'text/html; charset=utf-8' ([IO.File]::ReadAllBytes($IndexFile)); return
        }
        'GET /favicon.ico' { $ctx.Response.StatusCode = 204; return }
        'GET /api/health' {
            Send-Json $ctx 200 ('{"ok":true,"app":"PERC Manager","version":' + (ConvertTo-JsonString $Version) +
                ',"authRequired":true,"backend":"windows","host":' + (ConvertTo-JsonString $env:COMPUTERNAME) +
                ',"demo":' + $(if (Use-DemoMode) { 'true' } else { 'false' }) +
                ',"admin":' + $(if (Test-IsAdmin) { 'true' } else { 'false' }) + '}')
            return
        }
        'GET /api/auth/me' {
            $sess = Get-ActiveSession $ctx
            if (-not $sess) {
                Send-Json $ctx 200 ('{"ok":true,"authenticated":false,"backend":"windows","host":' + (ConvertTo-JsonString $env:COMPUTERNAME) + '}')
                return
            }
            Send-Json $ctx 200 ('{"ok":true,"authenticated":true,"backend":"windows","host":' + (ConvertTo-JsonString $env:COMPUTERNAME) +
                ',"username":' + (ConvertTo-JsonString $sess.Username) +
                ',"role":' + (ConvertTo-JsonString $sess.Role) +
                ',"superAdmin":' + $(if ($sess.SuperAdmin) { 'true' } else { 'false' }) + '}')
            return
        }
        'POST /api/auth/login' {
            if (-not (Test-RateLimit $ip)) {
                Send-Error $ctx 429 'Muitas tentativas incorretas. Aguarde 5 minutos antes de tentar novamente.' 'RATE_LIMIT'; return
            }
            $body = Read-Body $ctx
            $u = [string]$body.username
            $p = [string]$body.password
            $res = Invoke-OsAuthenticate $u $p
            if (-not $res.Ok) {
                Register-LoginFailure $ip
                Write-Log ("AUTH FALHA ip={0} user='{1}': {2}" -f $ip, $u, $res.Message) -Audit
                Send-Error $ctx 401 $res.Message 'AUTH_FAILED'; return
            }
            Clear-LoginFailures $ip
            $tok = New-SessionToken $res.Username $res.Role $res.SuperAdmin $ip
            $cookie = "perc_session=$tok; HttpOnly; SameSite=Strict; Path=/"
            Write-Log ("AUTH LOGIN OK ip={0} user='{1}' role={2}" -f $ip, $res.Username, $res.Role) -Audit
            Send-Json $ctx 200 ('{"ok":true,"authenticated":true,"token":' + (ConvertTo-JsonString $tok) +
                ',"username":' + (ConvertTo-JsonString $res.Username) +
                ',"role":' + (ConvertTo-JsonString $res.Role) +
                ',"superAdmin":' + $(if ($res.SuperAdmin) { 'true' } else { 'false' }) + '}') $cookie
            return
        }
        'POST /api/auth/logout' {
            $tok = Get-RequestToken $ctx
            if ($tok -and $script:Sessions.ContainsKey($tok)) {
                $s = $script:Sessions[$tok]
                Write-Log ("AUTH LOGOUT ip={0} user='{1}'" -f $ip, $s.Username) -Audit
                $script:Sessions.Remove($tok)
            }
            $cookie = 'perc_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'
            Send-Json $ctx 200 '{"ok":true,"authenticated":false}' $cookie
            return
        }
    }

    # Daqui em diante, exige sessao autenticada!
    $sess = Get-ActiveSession $ctx
    if (-not $sess) {
        Send-Error $ctx 401 'Sessão expirada ou não autenticada. Faça login.' 'AUTH_REQUIRED'; return
    }
    $actor = "$($sess.Username)($($sess.Role))@$ip"

    switch -Exact ("$method $path") {
        'GET /sample_h730p.json' {
            if (-not (Test-Path $SampleFile)) { Send-Error $ctx 404 'sample nao encontrado'; return }
            Send-Bytes $ctx 200 'application/json; charset=utf-8' ([IO.File]::ReadAllBytes($SampleFile)); return
        }
        'GET /api/status' {
            Send-Json $ctx 200 (Get-StatusJson ($req.QueryString['force'] -eq '1')); return
        }
        'GET /api/events' {
            $n = 200; if ($req.QueryString['count']) { [void][int]::TryParse($req.QueryString['count'], [ref]$n) }
            Send-Json $ctx 200 (Get-EventsJson ($req.QueryString['force'] -eq '1') $n); return
        }
        'GET /api/metrics' {
            $rng = [string]$req.QueryString['range']
            Send-Json $ctx 200 (Get-MetricsJson $rng); return
        }
        'POST /api/metrics/collect' {
            try {
                $ln = Invoke-MetricsCollect $true
                if (-not $ln) { Send-Error $ctx 500 'Nao foi possivel coletar amostra da controladora.'; return }
                Write-Log ("[$actor] METRICS COLLECT manual") -Audit
                Send-Json $ctx 200 ('{"ok":true,"message":"Amostra coletada e gravada em metrics.jsonl.","sample":' + $ln + '}')
            } catch {
                Send-Error $ctx 500 $_.Exception.Message
            }
            return
        }
        'GET /api/users' {
            $users = Get-SystemUsersList
            $uJson = ConvertTo-Json -InputObject @($users) -Compress
            if (-not $uJson.StartsWith('[')) { $uJson = "[$uJson]" }
            Send-Json $ctx 200 ('{"ok":true,"backend":"windows","host":' + (ConvertTo-JsonString $env:COMPUTERNAME) +
                ',"canEdit":' + $(if ($sess.Role -eq 'admin') { 'true' } else { 'false' }) +
                ',"users":' + $uJson + '}')
            return
        }
        'POST /api/users/role' {
            if ($sess.Role -ne 'admin') {
                Write-Log "[$actor] USERS/ROLE negado (apenas admin)" -Audit
                Send-Error $ctx 403 'Permissão negada: apenas Administradores podem alterar o nível de permissão dos usuários.' 'FORBIDDEN'; return
            }
            $body = Read-Body $ctx
            $targetUser = Normalize-UserName ([string]$body.username)
            $newRole = ([string]$body.role).Trim().ToLower()
            if (-not $targetUser) { Send-Error $ctx 400 'Usuário inválido.'; return }
            if ($newRole -notin @('admin', 'operator', 'blocked')) {
                Send-Error $ctx 400 "Papel inválido (use 'operator', 'admin' ou 'blocked')."; return
            }
            if (Test-IsSuperAdmin $targetUser) {
                Send-Error $ctx 400 "A conta raiz/administrador principal ('$targetUser') possui permissão fixa de Super Admin e não pode ser rebaixada."; return
            }
            $map = Read-RolesMap
            $oldRole = Get-EffectiveRole $targetUser
            $map[$targetUser.ToLower()] = $newRole
            Save-RolesMap $map
            Write-Log ("[{0}] ROLE CHANGE user='{1}' {2} -> {3}" -f $actor, $targetUser, $oldRole, $newRole) -Audit
            Send-Json $ctx 200 ('{"ok":true,"username":' + (ConvertTo-JsonString $targetUser) +
                ',"previousRole":' + (ConvertTo-JsonString $oldRole) +
                ',"role":' + (ConvertTo-JsonString $newRole) +
                ',"message":' + (ConvertTo-JsonString "Permissão de '$targetUser' alterada para '$newRole'.") + '}')
            return
        }
        'POST /api/locate' {
            try { Send-Json $ctx 200 (Invoke-Locate (Read-Body $ctx) $actor) } catch { Send-Error $ctx 400 $_.Exception.Message }
            return
        }
        'POST /api/mode' {
            if ($sess.Role -ne 'admin') {
                Write-Log "[$actor] MODE negado (usuario e apenas Operador)" -Audit
                Send-Error $ctx 403 'Permissão negada: seu perfil é Operador (somente leitura e piscar LED). Solicite a um Administrador para converter discos entre JBOD e UGood.' 'FORBIDDEN'
                return
            }
            try { Send-Json $ctx 200 (Invoke-Mode (Read-Body $ctx) $actor) } catch {
                Write-Log ("[$actor] MODE recusado: " + $_.Exception.Message) -Audit
                Send-Error $ctx 400 $_.Exception.Message
            }
            return
        }
        'POST /api/shutdown' {
            if ($sess.Role -ne 'admin') {
                Send-Error $ctx 403 'Apenas Administradores podem encerrar o servico.' 'FORBIDDEN'; return
            }
            Write-Log "[$actor] SHUTDOWN solicitado" -Audit
            Send-Json $ctx 200 '{"ok":true,"message":"encerrando"}'
            $script:Stop = $true; return
        }
        default { Send-Error $ctx 404 "rota nao encontrada: $method $path" }
    }
}

# ---------------------------------------------------------------- main
try { $mutex = New-Object System.Threading.Mutex($false, 'Global\PERCManagerServer') }
catch { $mutex = New-Object System.Threading.Mutex($false, 'Local\PERCManagerServer') }
$haveMutex = $false
try { $haveMutex = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $haveMutex = $true }
if (-not $haveMutex) { Write-Log 'Outra instancia do servidor ja esta rodando - saindo.'; exit 0 }

$listener = New-Object System.Net.HttpListener
$bindMode = 'LAN (+)'
if ($LocalOnly -or -not (Test-IsAdmin)) {
    $listener.Prefixes.Add("http://127.0.0.1:$Port/")
    try { $listener.Prefixes.Add("http://localhost:$Port/") } catch { }
    $bindMode = '127.0.0.1'
} else {
    $listener.Prefixes.Add("http://+:$Port/")
}

try {
    $listener.Start()
} catch {
    Write-Log "Aviso ao abrir http://+:${Port}/ ($($_.Exception.Message)) - tentando fallback 127.0.0.1..."
    try {
        $listener = New-Object System.Net.HttpListener
        $listener.Prefixes.Add("http://127.0.0.1:$Port/")
        $listener.Start()
        $bindMode = '127.0.0.1 (fallback)'
    } catch {
        Write-Log "ERRO ao abrir a porta ${Port}: $($_.Exception.Message)"
        $mutex.ReleaseMutex(); exit 1
    }
}

Write-Log ("PERC Manager {0} ouvindo em porta {1} [{2}] (admin={3}, demo={4}, root={5})" -f $Version, $Port, $bindMode, (Test-IsAdmin), (Use-DemoMode), $Root)
if (-not (Test-IsAdmin)) { Write-Log 'AVISO: sem privilegio de Administrador - o perccli64 pode falhar (cairia no modo demo).' }

# Coleta a primeira amostra de metricas logo ao iniciar o servico
try {
    $initSnap = Invoke-MetricsCollect $true
    if ($initSnap) { Write-Log 'Metricas: amostra inicial gravada em logs/metrics.jsonl.' }
} catch {
    Write-Log ("Aviso na coleta inicial de metricas: " + $_.Exception.Message)
}

try {
    while ($listener.IsListening -and -not $script:Stop) {
        $ar = $listener.BeginGetContext($null, $null)
        while (-not $ar.AsyncWaitHandle.WaitOne(500)) {
            if ($script:Stop) { break }
            if (((Get-Date) - $script:LastMetricsTime).TotalSeconds -ge $script:MetricsIntervalSec) {
                try { [void](Invoke-MetricsCollect $false) } catch { Write-Log ("Aviso coleta periodica metricas: " + $_.Exception.Message) }
            }
        }
        if ($script:Stop) { break }
        $ctx = $null
        try {
            $ctx = $listener.EndGetContext($ar)
            Invoke-Request $ctx
        } catch {
            Write-Log ("ERRO na requisicao: " + $_.Exception.Message)
            try { if ($ctx) { Send-Error $ctx 500 $_.Exception.Message } } catch { }
        } finally {
            try { if ($ctx) { $ctx.Response.Close() } } catch { }
        }
    }
} finally {
    if (-not (Use-DemoMode)) {
        foreach ($k in @($script:Located.Keys)) {
            Stop-LocateJob $k
            $parts = $k.Split(':')
            try { [void](Invoke-Perc ("{0} stop locate" -f (Get-DrivePath $parts[0] ([int]$parts[1]))) 30) } catch { }
        }
    }
    try { $listener.Stop(); $listener.Close() } catch { }
    try { $mutex.ReleaseMutex() } catch { }
    Write-Log 'Servidor encerrado.'
}
