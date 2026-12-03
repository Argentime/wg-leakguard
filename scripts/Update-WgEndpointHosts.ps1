#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Записывает IP-адреса VPN-сервера (из строки Endpoint конфига) в файл hosts,
  чтобы WireGuard мог подключиться без DNS-запросов, пока включена защита.

  Порядок:
    1. резолвит имя через DNS (мимо hosts);
    2. если DNS недоступен — берёт последние известные адреса из кэша
       (C:\ProgramData\WG-LeakGuard\endpoint-cache.json), это работает и без сети;
    3. если кэша нет и задан -AllowTempDns — на несколько секунд разрешает только
       DNS-запросы, узнаёт адреса и сразу закрывает DNS.
  Удачно полученные адреса всегда сохраняются в кэш. Адреса записываются по порядку,
  поэтому hosts переписывается, только когда набор адресов действительно изменился.
  Одновременно hosts меняет только один экземпляр скрипта (остальные ждут очереди).

.EXAMPLE
  .\Update-WgEndpointHosts.ps1 -ConfigPath "C:\Scripts\tunnel.conf"
.EXAMPLE
  .\Update-WgEndpointHosts.ps1 -ConfigPath "C:\Scripts\tunnel.conf" -AllowTempDns
.EXAMPLE
  .\Update-WgEndpointHosts.ps1 -Remove
#>
[CmdletBinding(DefaultParameterSetName = 'Update')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [string]$ConfigPath,

    # Разрешить кратковременно открыть DNS, если адресов нет ни в DNS, ни в кэше
    [Parameter(ParameterSetName = 'Update')]
    [switch]$AllowTempDns,

    # Удалить запись из hosts (кэш адресов остаётся)
    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$Group     = 'WG-LeakGuard'
$HostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$StateDir  = Join-Path $env:ProgramData 'WG-LeakGuard'
$CacheFile = Join-Path $StateDir 'endpoint-cache.json'
$LockFile  = Join-Path $StateDir 'hosts.lock'
$Begin     = '# >>> WG-LeakGuard endpoint'
$End       = '# <<< WG-LeakGuard endpoint'
$TempDnsRules = @('WG-LeakGuard-TempDNS-UDP', 'WG-LeakGuard-TempDNS-TCP')

function Enter-HostsLock {
    # Скрипт запускают служба раз в 15 минут и при смене сети, а также скрипт включения — иногда
    # одновременно. Файл, открытый без общего доступа, служит очередью: второй экземпляр
    # ждёт, пока первый закончит. Блокировка снимается и при аварийном завершении процесса.
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    for ($i = 0; $i -lt 60; $i++) {
        try {
            return [System.IO.File]::Open($LockFile, [System.IO.FileMode]::OpenOrCreate,
                [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        }
        catch [System.IO.IOException] { Start-Sleep -Milliseconds 500 }
        catch { break }
    }
    Write-Warning 'Не дождался очереди на изменение hosts — продолжаю без неё.'
    return $null
}

function Get-HostsWithoutBlock {
    $text = [System.IO.File]::ReadAllText($HostsPath)
    $re   = '(?ms)^' + [regex]::Escape($Begin) + '.*?' + [regex]::Escape($End) + '[^\S\n]*\r?\n?'
    return @{ Original = $text; Clean = ([regex]::Replace($text, $re, '')).TrimEnd() }
}

function Save-Hosts([string]$Original, [string]$New) {
    if ($New -ceq $Original) { return $false }
    # hosts иногда ненадолго занят (антивирус, служба DNS) — повторяем запись
    for ($i = 1; ; $i++) {
        try {
            [System.IO.File]::WriteAllText($HostsPath, $New, [System.Text.Encoding]::ASCII)
            break
        }
        catch [System.IO.IOException] {
            if ($i -ge 10) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
    ipconfig /flushdns | Out-Null
    return $true
}

function Test-HostsEntry {
    return [bool](Select-String -LiteralPath $HostsPath -SimpleMatch $Begin -Quiet)
}

function Write-HostsBlock([string]$Name, [string[]]$Ips) {
    $h     = Get-HostsWithoutBlock
    $block = @($Begin) + ($Ips | ForEach-Object { "$_`t$Name" }) + @($End)
    $new   = $h.Clean + "`r`n`r`n" + ($block -join "`r`n") + "`r`n"
    return (Save-Hosts $h.Original $new)
}

function Get-SortedIps([string[]]$Ips) {
    # DNS отдаёт адреса в случайном порядке; без сортировки hosts переписывался бы почти
    # при каждом запуске (и каждый раз сбрасывался DNS-кэш)
    return @($Ips | Where-Object { $_ } | Select-Object -Unique |
        Sort-Object { $v = $_ -as [version]; if ($v) { $v } else { [version]'0.0' } }, { $_ })
}

function Resolve-Endpoint([string]$Name, [int]$Tries = 3) {
    for ($try = 1; $try -le $Tries; $try++) {
        try {
            $ips = @(
                Resolve-DnsName -Name $Name -Type A -DnsOnly -NoHostsFile -ErrorAction Stop |
                    Where-Object { $_.Type -eq 'A' } |
                    Select-Object -ExpandProperty IPAddress -Unique
            )
            if ($ips.Count) { return (Get-SortedIps $ips) }
        }
        catch { }
        if ($try -lt $Tries) { Start-Sleep -Seconds 2 }
    }
    return @()
}

function Remove-StaleTempDns {
    # Если процесс был прерван, пока DNS был временно открыт (лимит времени задачи,
    # выключение питания), правило осталось бы навсегда — убираем его
    $stale = @(Get-NetFirewallRule -Name $TempDnsRules -ErrorAction SilentlyContinue)
    if ($stale.Count) {
        $stale | Remove-NetFirewallRule
        Write-Warning 'Удалено оставшееся с прошлого раза правило временного DNS.'
    }
}

function Remove-HostsEntry {
    if (-not (Test-HostsEntry)) { Write-Host 'Записи в hosts не было.'; return }
    $h = Get-HostsWithoutBlock
    if (Save-Hosts $h.Original ($h.Clean + "`r`n")) { Write-Host 'Запись удалена из hosts.' }
}

function Update-HostsEntry {
    # --- Имя сервера из конфига ---
    $endpointHost = $null
    foreach ($raw in Get-Content -LiteralPath $ConfigPath) {
        $line = ($raw -replace '#.*$', '').Trim()
        if ($line -match '^Endpoint\s*=\s*(.+):\d+$') { $endpointHost = $Matches[1].Trim().Trim('[', ']') }
    }
    if (-not $endpointHost) { throw 'В конфиге не найдена строка Endpoint.' }
    if ($endpointHost -as [System.Net.IPAddress]) {
        Write-Host 'Endpoint уже задан IP-адресом, hosts не нужен.'
        return
    }

    Remove-StaleTempDns

    # --- 1. DNS ---
    $ips = @(Resolve-Endpoint $endpointHost)
    $source = 'DNS'

    # --- 2. Кэш последних известных адресов ---
    $cached = @()
    if (Test-Path -LiteralPath $CacheFile) {
        try {
            $c = Get-Content -LiteralPath $CacheFile -Raw | ConvertFrom-Json
            if ($c.Host -eq $endpointHost) { $cached = @(Get-SortedIps @($c.Ips)) }
        }
        catch { Write-Warning "Кэш адресов сервера не читается: $($_.Exception.Message)" }
    }
    if (-not $ips.Count -and $cached.Count) {
        if (Test-HostsEntry) {
            Write-Host 'DNS недоступен (нет сети или туннель опущен). В hosts уже есть адреса, оставляю их.'
            return
        }
        $ips = $cached
        $source = 'кэш'
    }

    # --- 3. Кратковременно открыть DNS ---
    if (-not $ips.Count -and $AllowTempDns -and -not (Test-HostsEntry)) {
        Write-Host 'Адресов сервера нет ни в hosts, ни в кэше. Открываю DNS на несколько секунд...' -ForegroundColor Yellow
        try {
            foreach ($proto in 'UDP', 'TCP') {
                New-NetFirewallRule -Group $Group -Name "WG-LeakGuard-TempDNS-$proto" -DisplayName "WG-LeakGuard: временный DNS ($proto)" `
                    -Direction Outbound -Action Allow -Profile Any -Enabled True `
                    -Program "$env:SystemRoot\System32\svchost.exe" -Service Dnscache -Protocol $proto -RemotePort 53 | Out-Null
            }
            Clear-DnsClientCache
            $ips = @(Resolve-Endpoint $endpointHost)
            $source = 'DNS (временно открыт)'
        }
        finally {
            Remove-NetFirewallRule -Name $TempDnsRules -ErrorAction SilentlyContinue
            Write-Host 'DNS снова закрыт.'
        }
    }

    if (-not $ips.Count) {
        if (Test-HostsEntry) {
            Write-Host "Не удалось отрезолвить $endpointHost. Оставляю прежние адреса в hosts."
        }
        else {
            Write-Warning "Адреса $endpointHost неизвестны: нет сети, и кэша ещё нет. Туннель не сможет подключиться, пока не появится сеть."
        }
        return
    }

    # --- Запись в hosts и кэш ---
    if ($source -ne 'кэш') {
        New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
        [pscustomobject]@{ Host = $endpointHost; Ips = $ips; Updated = (Get-Date).ToString('s') } |
            ConvertTo-Json | Set-Content -LiteralPath $CacheFile -Encoding UTF8
    }

    if (Write-HostsBlock $endpointHost $ips) { Write-Host "hosts обновлён ($source): $endpointHost -> $($ips -join ', ')" }
    else { Write-Host "Адреса не изменились: $($ips -join ', ')" }
}

$lock = Enter-HostsLock
try {
    if ($Remove) { Remove-HostsEntry } else { Update-HostsEntry }
}
finally {
    if ($lock) { $lock.Dispose() }
}
