#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Запускается задачей «WG-LeakGuard network» при подключении к сети и отключении от неё,
  а также при запуске и остановке туннеля. Ничего не делает, если защита выключена.
    1. Доверенная Wi-Fi сеть (по умолчанию InnoWarsaw): пока компьютер к ней подключён,
       весь исходящий трафик с её адреса разрешён. При уходе из сети разрешение снимается.
    2. Cloudflare WARP: при поднятом туннеле отключается. Сам не включается никогда —
       включайте его вручную, защита его не блокирует.
    3. Следит, чтобы адреса VPN-сервера были в hosts — иначе туннель не поднимется.
    4. Если туннель поднят — делает его основным подключением для DNS и сбрасывает
       DNS-кэш, чтобы сайты не выдавали NAME_NOT_RESOLVED.
  Журнал: C:\ProgramData\WG-LeakGuard\network-events.log
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ConfigPath,
    [string]$TunnelName,

    # Доверенные Wi-Fi сети через запятую (имя сети, как в Windows)
    [string]$TrustedWifi = '',

    # Отключать Cloudflare WARP при поднятом туннеле
    [switch]$ManageWarp
)

$ErrorActionPreference = 'Continue'
$Group     = 'WG-LeakGuard'
$StateDir  = Join-Path $env:ProgramData 'WG-LeakGuard'
$StateFile = Join-Path $StateDir 'state.json'
$LogFile   = Join-Path $StateDir 'network-events.log'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$HostsUpdater = Join-Path $ScriptDir 'Update-WgEndpointHosts.ps1'
$WarpCli   = Join-Path $env:ProgramFiles 'Cloudflare\Cloudflare WARP\warp-cli.exe'
$TrustedRule = 'WG-LeakGuard-TrustedWifi'

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $line
    try { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 } catch { }
}

function Test-TunnelUp {
    if (-not $TunnelName) { return $false }
    return (Get-Service -Name "WireGuardTunnel`$$TunnelName" -ErrorAction SilentlyContinue).Status -eq 'Running'
}

# ---------------------------------------------------------------------------
function Get-WifiSsids {
    # Настоящие имена Wi-Fi сетей, к которым подключён компьютер.
    # В новых версиях Windows без разрешения на геолокацию netsh может их не отдать —
    # тогда список пуст, и используется имя сетевого профиля.
    $ssids = @()
    try {
        foreach ($l in @(netsh wlan show interfaces 2>$null)) {
            if ($l -match '^\s*SSID\s*:\s*(.+?)\s*$') { $ssids += $Matches[1] }
        }
    }
    catch { }
    return $ssids
}

function Update-TrustedNetwork {
    $trusted = @($TrustedWifi -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $addrs = @(); $netName = $null

    if ($trusted.Count) {
        # Только настоящие Wi-Fi адаптеры, чтобы не спутать с туннелем или другим VPN
        $wifi = @(Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -eq 'Up' -and ($_.PhysicalMediaType -match '802\.11' -or $_.NdisPhysicalMedium -eq 9) } |
            Select-Object -ExpandProperty ifIndex)
        $ssids = @(Get-WifiSsids)
        $profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $wifi -contains $_.InterfaceIndex })

        foreach ($p in $profiles) {
            $match = $null
            foreach ($n in $trusted) {
                # Имя профиля: «InnoWarsaw», а если имя уже занято (например, туннелем) — «InnoWarsaw 2»
                if ($p.Name -match ('^' + [regex]::Escape($n) + '( \d+)?$')) { $match = $n }
                # Настоящее имя сети (SSID), если Windows его отдаёт и Wi-Fi подключение одно
                elseif ($profiles.Count -eq 1 -and $ssids -contains $n) { $match = $n }
            }
            $ssidText = if ($ssids.Count) { $ssids -join ', ' } else { 'неизвестен' }
            if ($match) {
                $netName = $match
                $addrs += @(Get-NetIPAddress -InterfaceIndex $p.InterfaceIndex -ErrorAction SilentlyContinue |
                    Where-Object { $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -notlike '169.254.*' } |
                    Select-Object -ExpandProperty IPAddress)
            }
            elseif (-not (Get-NetFirewallRule -Name $TrustedRule -ErrorAction SilentlyContinue)) {
                Write-Log "Wi-Fi: профиль '$($p.Name)', SSID: $ssidText — не доверенная сеть."
            }
        }
    }

    $existing = Get-NetFirewallRule -Name $TrustedRule -ErrorAction SilentlyContinue
    if ($addrs.Count) {
        $cur = if ($existing) { @(($existing | Get-NetFirewallAddressFilter).LocalAddress) } else { @() }
        if (-not $existing -or (Compare-Object $cur $addrs)) {
            if ($existing) { Remove-NetFirewallRule -Name $TrustedRule }
            # Разрешение привязано к адресу, полученному в доверенной сети: в любой другой сети
            # адрес будет другим, и правило не сработает, даже если ещё не успело удалиться.
            New-NetFirewallRule -Group $Group -Name $TrustedRule -DisplayName "WG-LeakGuard: доверенная сеть $netName" `
                -Direction Outbound -Action Allow -Profile Any -Enabled True -LocalAddress $addrs | Out-Null
            Write-Log "Доверенная сеть $netName ($($addrs -join ', ')): защита трафик не блокирует."
        }
    }
    elseif ($existing) {
        Remove-NetFirewallRule -Name $TrustedRule
        Write-Log 'Доверенная сеть больше не подключена: защита снова блокирует трафик мимо туннеля.'
    }
}

# ---------------------------------------------------------------------------
function Get-WarpService {
    $svc = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.PathName -like '*warp-svc.exe*' } | Select-Object -First 1
    return $svc
}

function Test-WarpConnected {
    if (-not (Test-Path -LiteralPath $WarpCli)) { return $false }
    $out = (& $WarpCli --accept-tos status 2>&1 | Out-String)
    return ($out -match 'Status update:\s*Connect(ed|ing)')
}

function Update-Warp([bool]$TunnelUp) {
    # Только отключаем WARP при поднятом туннеле. Сами никогда не включаем.
    if (-not $TunnelUp) { return }
    $svc = Get-WarpService
    if (-not $svc -or $svc.State -ne 'Running' -or -not (Test-Path -LiteralPath $WarpCli)) { return }
    if (Test-WarpConnected) {
        & $WarpCli --accept-tos disconnect 2>&1 | Out-Null
        Write-Log 'Туннель поднят: Cloudflare WARP отключён.'
    }
}
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $StateFile)) { exit 0 }   # защита выключена

# Журнал не должен расти бесконечно
if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB) {
    # Сначала читаем хвост целиком, потом пишем: чтение и запись одного файла в конвейере
    # конфликтуют («файл занят»)
    $tail = @(Get-Content -LiteralPath $LogFile -Tail 2000)
    Set-Content -LiteralPath $LogFile -Value $tail -Encoding UTF8
}

Start-Sleep -Seconds 3   # даём сети и туннелю устояться

# --- 1. Доверенная Wi-Fi сеть ---
try { Update-TrustedNetwork } catch { Write-Log "Доверенная сеть: ошибка: $_" }

# --- 2. Cloudflare WARP ---
$tunnelUp = Test-TunnelUp
if ($ManageWarp) {
    try { Update-Warp $tunnelUp } catch { Write-Log "WARP: ошибка: $_" }
}

# --- 3. Адреса сервера в hosts ---
try {
    # -Width: иначе длинная строка с адресами переносится по ширине консоли и рвёт журнал
    $out = (& $HostsUpdater -ConfigPath $ConfigPath -AllowTempDns *>&1 | Out-String -Width 4096).Trim()
    Write-Log "hosts: $out"
}
catch { Write-Log "hosts: ошибка: $_" }

# --- 4. DNS через туннель ---
if (-not $tunnelUp) {
    Clear-DnsClientCache
    Write-Log 'Туннель не поднят: DNS-кэш очищен.'
    exit 0
}

# Туннель — единственное подключение с наивысшим приоритетом: Windows спрашивает его DNS первым.
# Другие VPN-адаптеры (Radmin, Tailscale, WARP) часто ставят себе такой же приоритет
# и свои DNS-серверы — опускаем их ниже туннеля.
Set-NetIPInterface -InterfaceAlias $TunnelName -InterfaceMetric 1 -ErrorAction SilentlyContinue
Get-NetIPInterface -ConnectionState Connected -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -ne $TunnelName -and $_.InterfaceAlias -notlike 'Loopback*' -and $_.InterfaceMetric -lt 10 } |
    ForEach-Object {
        Set-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily $_.AddressFamily -InterfaceMetric 10 -ErrorAction SilentlyContinue
        Write-Log "Приоритет подключения $($_.InterfaceAlias) ($($_.AddressFamily)) понижен: $($_.InterfaceMetric) -> 10."
    }

# Заново применяем DNS-серверы туннеля: так Windows забывает,
# что эти серверы «не отвечали», пока DNS был закрыт
$srv = (Get-DnsClientServerAddress -InterfaceAlias $TunnelName -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
if ($srv) {
    Set-DnsClientServerAddress -InterfaceAlias $TunnelName -ServerAddresses $srv -ErrorAction SilentlyContinue
}

for ($i = 1; $i -le 6; $i++) {
    Clear-DnsClientCache
    try {
        Resolve-DnsName -Name 'www.google.com' -Type A -DnsOnly -ErrorAction Stop | Out-Null
        Write-Log "Туннель поднят, DNS работает (попытка $i)."
        exit 0
    }
    catch { Start-Sleep -Seconds 5 }
}
Write-Log 'Туннель поднят, но DNS не отвечает уже 30 секунд.'
