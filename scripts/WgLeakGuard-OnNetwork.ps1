#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Запускается задачей «WG-LeakGuard network» при подключении к сети и отключении от неё,
  а также при запуске и остановке туннеля. Ничего не делает, если защита выключена.
    1. Доверенная Wi-Fi сеть (по умолчанию InnoWarsaw): пока компьютер к ней подключён,
       весь исходящий трафик с её адреса разрешён. При уходе из сети разрешение снимается.
       Туннель в доверенной сети опускается (там он не нужен, а из офисной сети может и не
       соединяться). Поднятый вручную (Activate в WireGuard) — не трогается, пока вы в этой
       сети. При переходе в другую сеть туннель поднимается снова, если был поднят до прихода.
       Отключить: -KeepTunnelOnTrustedWifi.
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
    [switch]$ManageWarp,

    # Не опускать туннель в доверенной сети
    [switch]$KeepTunnelOnTrustedWifi,

    # Управлять полным доступом WSL в интернет (правило брандмауэра Hyper-V WG-LeakGuard-WSL-Out)
    [switch]$ManageWsl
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
# Метка «туннель опущен, потому что компьютер в доверенной сети» (её читают сторож и Disable)
$TrustedTunnelFile = Join-Path $StateDir 'trusted-tunnel.json'
$WgGui     = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$DpapiConf = Join-Path $env:ProgramFiles "WireGuard\Data\Configurations\$TunnelName.conf.dpapi"
$SvcName   = "WireGuardTunnel`$$TunnelName"

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $line
    try { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 } catch { }
}

function Update-WslAccess {
    # Полный доступ WSL в интернет — только пока туннель поднят или пока он опущен нами в
    # доверенной сети (то же условие, что у сторожа; сторож проверяет его каждую секунду,
    # здесь — подстраховка на случай, если сторож не работает).
    $svc  = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    $want = ($svc -and [string]$svc.Status -eq 'Running') -or
            (-not $svc -and (Test-Path -LiteralPath $TrustedTunnelFile))
    $name = 'WG-LeakGuard-WSL-Out'
    $r = Get-NetFirewallHyperVRule -Name $name -ErrorAction SilentlyContinue
    if ($want -and -not $r) {
        New-NetFirewallHyperVRule -Name $name -DisplayName 'WG-LeakGuard: WSL' -Direction Outbound `
            -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Action Allow -Enabled True -ErrorAction Stop | Out-Null
        Write-Log 'WSL: доступ в интернет открыт (туннель поднят или доверенная сеть).'
    }
    elseif (-not $want -and $r) {
        $r | Remove-NetFirewallHyperVRule -ErrorAction Stop
        Write-Log 'WSL: доступ в интернет закрыт (туннель не поднят).'
    }
}

function Test-TunnelUp {
    if (-not $TunnelName) { return $false }
    return (Get-Service -Name $SvcName -ErrorAction SilentlyContinue).Status -eq 'Running'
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
    # Адреса, полученные в доверенной сети (пусто — компьютер не в доверенной сети)
    return $addrs
}

# ---------------------------------------------------------------------------
function Read-TrustedTunnelState {
    if (-not (Test-Path -LiteralPath $TrustedTunnelFile)) { return $null }
    try { return (Get-Content -LiteralPath $TrustedTunnelFile -Raw | ConvertFrom-Json) }
    catch { return $null }   # файл повреждён — считаем, что метки нет
}

function Save-TrustedTunnelState($State) {
    # Сначала во временный файл, потом подмена: при сбое старая метка остаётся целой
    $tmp = "$TrustedTunnelFile.tmp"
    $State | ConvertTo-Json | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $TrustedTunnelFile -Force
}

function Get-UplinkAddresses {
    # IPv4-адреса настоящих адаптеров (Wi-Fi, Ethernet, USB-модем), через которые есть выход
    # в интернет. Виртуальные адаптеры (туннель, Radmin, Tailscale, VMware, WSL) не считаются.
    $phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty ifIndex)
    if (-not $phys.Count) { return @() }
    $routed = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $phys -contains $_.ifIndex } | Select-Object -ExpandProperty ifIndex -Unique)
    foreach ($i in $routed) {
        Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress
    }
}

function Stop-TunnelInTrusted {
    # То же, что кнопка Deactivate в клиенте WireGuard: служба туннеля удаляется.
    # Поэтому туннель не поднимется сам и после перезагрузки, а Activate в клиенте работает как обычно.
    if (-not (Test-Path -LiteralPath $WgGui)) { return $false }
    if (Get-Service -Name $SvcName -ErrorAction SilentlyContinue) {
        Start-Process -FilePath $WgGui -ArgumentList '/uninstalltunnelservice', "`"$TunnelName`"" -Wait -WindowStyle Hidden
        for ($i = 0; $i -lt 60 -and (Get-Service -Name $SvcName -ErrorAction SilentlyContinue); $i++) {
            Start-Sleep -Milliseconds 250
        }
    }
    return (-not (Get-Service -Name $SvcName -ErrorAction SilentlyContinue))
}

function Start-TunnelAfterTrusted {
    # То же, что кнопка Activate: служба ставится из конфигурации, сохранённой в клиенте
    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Running') { try { Start-Service -Name $SvcName -ErrorAction Stop } catch { } }
    }
    elseif ((Test-Path -LiteralPath $DpapiConf) -and (Test-Path -LiteralPath $WgGui)) {
        Start-Process -FilePath $WgGui -ArgumentList '/installtunnelservice', "`"$DpapiConf`"" -Wait -WindowStyle Hidden
    }
    else { return $false }
    for ($i = 0; $i -lt 40; $i++) {
        if (Test-TunnelUp) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Update-TunnelInTrusted([string[]]$TrustedAddrs) {
    $st = Read-TrustedTunnelState
    $up = Test-TunnelUp

    if ($TrustedAddrs.Count) {
        if (-not $st) {
            # Только что пришли в доверенную сеть
            if ($KeepTunnelOnTrustedWifi) { return }
            if ($up -and -not (Stop-TunnelInTrusted)) {
                Write-Log "Доверенная сеть: не удалось опустить туннель $TunnelName — попробую при следующем событии сети."
                return
            }
            Save-TrustedTunnelState ([pscustomobject]@{
                Tunnel     = $TunnelName
                Since      = (Get-Date).ToString('s')
                WasUp      = [bool]$up
                UserRaised = $false
                Addresses  = @($TrustedAddrs)
            })
            if ($up) {
                Write-Log "Доверенная сеть: туннель $TunnelName опущен — здесь он не нужен. Поднять вручную: Activate в клиенте WireGuard (опускать снова не буду). При уходе из этой сети туннель поднимется сам."
            }
            else {
                Write-Log "Доверенная сеть: туннель $TunnelName и так опущен — при уходе из сети поднимать его не буду."
            }
            return
        }
        # Всё ещё в доверенной сети: туннель не трогаем, только запоминаем адреса и ручной подъём
        $changed = $false
        foreach ($a in $TrustedAddrs) {
            if (@($st.Addresses) -notcontains $a) { $st.Addresses = @($st.Addresses) + $a; $changed = $true }
        }
        if ($up -and -not $st.UserRaised) {
            $st.UserRaised = $true; $changed = $true
            Write-Log "Туннель $TunnelName поднят вручную в доверенной сети — не трогаю его, пока вы здесь."
        }
        if ($changed) { Save-TrustedTunnelState $st }
        return
    }

    if (-not $st) { return }
    # Ушли ли мы из доверенной сети? Только если есть выход в интернет с адресом, которого в
    # доверенной сети не было. Обрыв Wi-Fi (нет сети) и переподключение к той же сети (тот же
    # адрес, Windows ещё определяет сеть) уходом не считаются.
    # Отдельный случай: доверенных сетей в настройках больше нет (ярлык запущен с -TrustedWifi "")
    # — метка устарела, туннель возвращаем сразу, хотя адрес прежний.
    if (@($TrustedWifi -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }).Count) {
        $other = @(Get-UplinkAddresses | Where-Object { @($st.Addresses) -notcontains $_ })
        if (-not $other.Count) { return }
        $why = "Ушли из доверенной сети ($($other -join ', '))"
    }
    else {
        $why = 'Доверенные сети отключены в настройках'
    }

    Remove-Item -LiteralPath $TrustedTunnelFile -Force -ErrorAction SilentlyContinue
    if (-not $st.WasUp) {
        Write-Log "${why}: туннель был опущен ещё до неё — не поднимаю."
    }
    elseif (Test-TunnelUp) {
        Write-Log "${why}: туннель уже поднят."
    }
    elseif (Start-TunnelAfterTrusted) {
        Write-Log "${why}: туннель $TunnelName снова поднят."
    }
    else {
        Write-Log "${why}: туннель $TunnelName поднять не удалось — поднимите его в клиенте WireGuard (Activate)."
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
$trustedAddrs = @()
try { $trustedAddrs = @(Update-TrustedNetwork | Where-Object { $_ -is [string] }) }
catch { Write-Log "Доверенная сеть: ошибка: $_" }

# --- 1a. Туннель в доверенной сети ---
if ($TunnelName) {
    try { Update-TunnelInTrusted $trustedAddrs } catch { Write-Log "Туннель в доверенной сети: ошибка: $_" }
}

# --- 1b. WSL: полный доступ в интернет только при поднятом туннеле ---
if ($ManageWsl -and $TunnelName) {
    try { Update-WslAccess } catch { Write-Log "WSL: ошибка: $_" }
}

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
