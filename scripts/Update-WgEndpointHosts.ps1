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
  Удачно полученные адреса всегда сохраняются в кэш.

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
$Begin     = '# >>> WG-LeakGuard endpoint'
$End       = '# <<< WG-LeakGuard endpoint'

function Get-HostsWithoutBlock {
    $text = [System.IO.File]::ReadAllText($HostsPath)
    $re   = '(?ms)^' + [regex]::Escape($Begin) + '.*?' + [regex]::Escape($End) + '[^\S\n]*\r?\n?'
    return @{ Original = $text; Clean = ([regex]::Replace($text, $re, '')).TrimEnd() }
}

function Save-Hosts([string]$Original, [string]$New) {
    if ($New -ne $Original) {
        [System.IO.File]::WriteAllText($HostsPath, $New, [System.Text.Encoding]::ASCII)
        ipconfig /flushdns | Out-Null
        return $true
    }
    return $false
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

function Resolve-Endpoint([string]$Name, [int]$Tries = 3) {
    for ($try = 1; $try -le $Tries; $try++) {
        try {
            $ips = @(
                Resolve-DnsName -Name $Name -Type A -DnsOnly -NoHostsFile -ErrorAction Stop |
                    Where-Object { $_.Type -eq 'A' } |
                    Select-Object -ExpandProperty IPAddress -Unique
            )
            if ($ips.Count) { return $ips }
        }
        catch { }
        if ($try -lt $Tries) { Start-Sleep -Seconds 2 }
    }
    return @()
}

if ($Remove) {
    $h = Get-HostsWithoutBlock
    if (Save-Hosts $h.Original ($h.Clean + "`r`n")) { Write-Host 'Запись удалена из hosts.' }
    else { Write-Host 'Записи в hosts не было.' }
    exit 0
}

# --- Имя сервера из конфига ---
$endpointHost = $null
foreach ($raw in Get-Content -LiteralPath $ConfigPath) {
    $line = ($raw -replace '#.*$', '').Trim()
    if ($line -match '^Endpoint\s*=\s*(.+):\d+$') { $endpointHost = $Matches[1].Trim().Trim('[', ']') }
}
if (-not $endpointHost) { throw 'В конфиге не найдена строка Endpoint.' }
if ($endpointHost -as [System.Net.IPAddress]) {
    Write-Host 'Endpoint уже задан IP-адресом, hosts не нужен.'
    exit 0
}

# --- 1. DNS ---
$ips = @(Resolve-Endpoint $endpointHost)
$source = 'DNS'

# --- 2. Кэш последних известных адресов ---
$cached = @()
if (Test-Path -LiteralPath $CacheFile) {
    try {
        $c = Get-Content -LiteralPath $CacheFile -Raw | ConvertFrom-Json
        if ($c.Host -eq $endpointHost) { $cached = @($c.Ips) }
    }
    catch { }
}
if (-not $ips.Count -and $cached.Count) {
    if (Test-HostsEntry) {
        Write-Host "DNS недоступен (нет сети или туннель опущен). В hosts уже есть адреса, оставляю их."
        exit 0
    }
    $ips = $cached
    $source = 'кэш'
}

# --- 3. Кратковременно открыть DNS ---
if (-not $ips.Count -and $AllowTempDns -and -not (Test-HostsEntry)) {
    Write-Host 'Адресов сервера нет ни в hosts, ни в кэше. Открываю DNS на несколько секунд...' -ForegroundColor Yellow
    $tmp = @('WG-LeakGuard-TempDNS-UDP', 'WG-LeakGuard-TempDNS-TCP')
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
        Remove-NetFirewallRule -Name $tmp -ErrorAction SilentlyContinue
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
    exit 0
}

# --- Запись в hosts и кэш ---
if ($source -ne 'кэш') {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    [pscustomobject]@{ Host = $endpointHost; Ips = $ips; Updated = (Get-Date).ToString('s') } |
        ConvertTo-Json | Set-Content -LiteralPath $CacheFile -Encoding UTF8
}

if (Write-HostsBlock $endpointHost $ips) { Write-Host "hosts обновлён ($source): $endpointHost -> $($ips -join ', ')" }
else { Write-Host "Адреса не изменились: $($ips -join ', ')" }
