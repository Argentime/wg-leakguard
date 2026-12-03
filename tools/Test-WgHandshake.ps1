#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Проверяет, с какими адресами VPN-сервера туннель может соединиться из текущей сети,
  и собирает данные, почему не может (журнал WireGuard, захват пакетов, журнал брандмауэра).

.DESCRIPTION
  Запускать при ПОДНЯТОМ туннеле, от имени администратора. Скрипт:
    1. Ставит на паузу сторожа (задача «WG-LeakGuard watchdog»), чтобы он не перезапускал
       туннель во время теста. В конце запускает его снова.
    2. По очереди направляет туннель на каждый адрес сервера (wg set ... endpoint — только
       в памяти, конфиг не меняется), гонит через туннель ping и смотрит, был ли handshake,
       пришли ли байты и не сменился ли адрес сервера (так WireGuard реагирует на ответ,
       пришедший с другого адреса).
    3. Параллельно пишет захват UDP-пакетов (pktmon) по порту сервера и порту туннеля.
    4. Возвращает исходный адрес сервера, сохраняет всё в папку и ZIP рядом со скриптом.
  Приватный ключ туннеля не читается и не сохраняется.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File C:\Scripts\Test-WgHandshake.ps1
#>
[CmdletBinding()]
param(
    [string]$TunnelName = 'InnoWarsaw',
    # Сколько секунд пробовать каждый адрес (WireGuard повторяет handshake раз в 5 с)
    [int]$SecondsPerEndpoint = 12,
    # Без захвата пакетов (если pktmon занят или не нужен)
    [switch]$NoCapture
)

$ErrorActionPreference = 'Continue'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$StateDir  = Join-Path $env:ProgramData 'WG-LeakGuard'
$CacheFile = Join-Path $StateDir 'endpoint-cache.json'
$WgExe     = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$WgGui     = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$DogTask   = 'WG-LeakGuard watchdog'
$SvcName   = "WireGuardTunnel`$$TunnelName"
$FwLog     = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'

$stamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$OutDir = Join-Path $ScriptDir "wg-hs_$stamp"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$Report = Join-Path $OutDir 'report.txt'

function Write-Report([string]$Text, [string]$Color) {
    if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
    Add-Content -LiteralPath $Report -Value $Text -Encoding UTF8
}

function Get-WgPeer {
    # Строка пира из «wg show dump» (первая строка — интерфейс с приватным ключом, её не трогаем)
    $out = @(& $WgExe show $TunnelName dump 2>$null)
    if ($out.Count -lt 2) { return $null }
    $f = $out[1] -split "`t"
    [pscustomobject]@{
        PublicKey = $f[0]
        Endpoint  = $f[2]
        Handshake = [long]$f[4]
        Rx        = [long]$f[5]
        Tx        = [long]$f[6]
    }
}

function Get-WgListenPort {
    $out = @(& $WgExe show $TunnelName listen-port 2>$null)
    if ($out.Count) { return [int]($out[0].Trim()) }
    return 0
}

function Get-UnixNow { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

# ---------------------------------------------------------------------------
Write-Report "Проверка handshake WireGuard, $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), туннель $TunnelName"

if (-not (Test-Path -LiteralPath $WgExe)) { Write-Warning "Не найден $WgExe"; exit 1 }
$svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') {
    Write-Warning "Туннель $TunnelName не поднят. Поднимите его в WireGuard и запустите скрипт снова."
    Remove-Item -LiteralPath $OutDir -Recurse -Force -ErrorAction SilentlyContinue
    exit 1
}
$peer0 = Get-WgPeer
if (-not $peer0) { Write-Warning 'wg show не вернул данных о сервере.'; exit 1 }
$port = ($peer0.Endpoint -split ':')[-1]
$listenPort = Get-WgListenPort

# Адреса сервера: кэш защиты, иначе текущий
$ips = @()
if (Test-Path -LiteralPath $CacheFile) {
    try { $ips = @((Get-Content -LiteralPath $CacheFile -Raw | ConvertFrom-Json).Ips) } catch { }
}
$curIp = ($peer0.Endpoint -split ':')[0]
if ($ips -notcontains $curIp) { $ips = @($curIp) + $ips }

# Сеть
$wifi = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notlike "$TunnelName*" } |
    ForEach-Object { "$($_.InterfaceAlias): профиль '$($_.Name)'" }
Write-Report "Сеть: $($wifi -join '; ')"
Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway } | ForEach-Object {
    Write-Report ("  {0}: {1}, шлюз {2}" -f $_.InterfaceAlias, ($_.IPv4Address.IPAddress -join ','), ($_.IPv4DefaultGateway.NextHop -join ','))
}
Write-Report "Сервер сейчас: $($peer0.Endpoint), порт туннеля: $listenPort, адреса для проверки: $($ips -join ', ')"
foreach ($ip in $ips) {
    $r = Find-NetRoute -RemoteIPAddress $ip -ErrorAction SilentlyContinue
    $src = ($r | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
    $ifc = ($r | Where-Object { $_.InterfaceAlias } | Select-Object -First 1).InterfaceAlias
    Write-Report "  маршрут к ${ip}: через $ifc, адрес отправителя $src"
}
& $WgExe show $TunnelName 2>&1 | Out-File -LiteralPath (Join-Path $OutDir 'wg-show-before.txt') -Encoding UTF8

# --- Пауза сторожа ---
$dogWasRunning = $false
$t = Get-ScheduledTask -TaskName $DogTask -ErrorAction SilentlyContinue
if ($t -and $t.State -eq 'Running') {
    Stop-ScheduledTask -TaskName $DogTask
    $dogWasRunning = $true
    Write-Report 'Сторож поставлен на паузу на время теста.'
}

# --- Захват пакетов ---
$etl = Join-Path $OutDir 'capture.etl'
$capturing = $false
if (-not $NoCapture -and (Get-Command pktmon.exe -ErrorAction SilentlyContinue)) {
    $existing = @(pktmon filter list 2>&1 | Where-Object { $_ -match '^\s*\d+\s' })
    if ($existing.Count) {
        Write-Report 'pktmon: уже есть чужие фильтры — захват пропущен (чтобы их не стереть).'
    }
    else {
        pktmon filter add WgServer -t UDP -p $port | Out-Null
        if ($listenPort) { pktmon filter add WgLocal -t UDP -p $listenPort | Out-Null }
        pktmon start --capture --pkt-size 256 --file-name $etl 2>&1 | Out-File -LiteralPath (Join-Path $OutDir 'pktmon-start.txt') -Encoding UTF8
        $capturing = $true
    }
}

$testStart = Get-Date
$results = @()
$pinger = New-Object System.Net.NetworkInformation.Ping
try {
    foreach ($ip in $ips) {
        $ep = "${ip}:$port"
        & $WgExe set $TunnelName peer $peer0.PublicKey endpoint $ep 2>&1 | Out-Null
        $before = Get-WgPeer
        $t0 = Get-UnixNow
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $hsAt = $null; $pings = 0; $pongs = 0
        while ($sw.Elapsed.TotalSeconds -lt $SecondsPerEndpoint) {
            # Трафик через туннель заставляет WireGuard слать handshake
            try { $pings++; if ($pinger.Send('1.1.1.1', 800).Status -eq 'Success') { $pongs++ } } catch { }
            $p = Get-WgPeer
            if ($p -and $p.Handshake -ge $t0 -and -not $hsAt) { $hsAt = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
            Start-Sleep -Milliseconds 200
        }
        $after = Get-WgPeer
        $res = [pscustomobject]@{
            Address     = $ep
            Handshake   = if ($hsAt -ne $null) { "да, через $hsAt с" } else { 'нет' }
            RxBytes     = $after.Rx - $before.Rx
            TxBytes     = $after.Tx - $before.Tx
            Ping        = "$pongs/$pings"
            EndpointNow = $after.Endpoint
        }
        $results += $res
        $color = if ($hsAt -ne $null) { 'Green' } else { 'Yellow' }
        $roam = if ($after.Endpoint -ne $ep) { " (!) адрес сервера сменился на $($after.Endpoint)" } else { '' }
        if ($hsAt -eq $null -and @($results | Where-Object { $_.Handshake -ne 'нет' }).Count) {
            # Сессия от прошлого адреса ещё жива — нового handshake не будет, смотреть на принятые байты
            $roam += ' (сессия от предыдущего адреса: смотрите на принятые байты)'
        }
        Write-Report ("  {0,-22} handshake: {1,-16} принято {2} байт, ping {3}{4}" -f $ep, $res.Handshake, $res.RxBytes, $res.Ping, $roam) $color
    }
}
finally {
    # Возвращаем исходный адрес сервера и сторожа
    & $WgExe set $TunnelName peer $peer0.PublicKey endpoint $peer0.Endpoint 2>&1 | Out-Null
    Write-Report "Адрес сервера возвращён: $($peer0.Endpoint)"
    if ($capturing) {
        pktmon stop 2>&1 | Out-File -LiteralPath (Join-Path $OutDir 'pktmon-stop.txt') -Encoding UTF8
        pktmon filter remove | Out-Null
    }
    if ($dogWasRunning) {
        Start-ScheduledTask -TaskName $DogTask
        Write-Report 'Сторож снова запущен.'
    }
}

$results | Format-Table -AutoSize | Out-String -Width 200 | Out-File -LiteralPath (Join-Path $OutDir 'results.txt') -Encoding UTF8
& $WgExe show $TunnelName 2>&1 | Out-File -LiteralPath (Join-Path $OutDir 'wg-show-after.txt') -Encoding UTF8

# --- Журнал WireGuard за время теста (+2 мин до) ---
try {
    $since = $testStart.AddMinutes(-2)
    # wireguard.exe — оконное приложение: его вывод надо перенаправлять в файл, а не читать конвейером
    $raw = Join-Path $OutDir 'wireguard-log-full.tmp'
    Start-Process -FilePath $WgGui -ArgumentList '/dumplog' -RedirectStandardOutput $raw -Wait -NoNewWindow
    $all = @(Get-Content -LiteralPath $raw -ErrorAction SilentlyContinue)
    Remove-Item -LiteralPath $raw -Force -ErrorAction SilentlyContinue
    $sel = $all | Where-Object {
        $d = [datetime]::MinValue
        ($_.Length -ge 19) -and [datetime]::TryParse($_.Substring(0, 19), [ref]$d) -and $d -ge $since
    }
    $sel | Out-File -LiteralPath (Join-Path $OutDir 'wireguard-log.txt') -Encoding UTF8
    Write-Report "Журнал WireGuard: $(@($sel).Count) строк."
}
catch { Write-Report "Журнал WireGuard: ошибка: $_" }

# --- Журнал брандмауэра: отброшенные UDP-пакеты сервера/туннеля за время теста ---
try {
    if (Test-Path -LiteralPath $FwLog) {
        $ports = @("$port"); if ($listenPort) { $ports += "$listenPort" }
        $fw = Get-Content -LiteralPath $FwLog -Tail 20000 | Where-Object {
            $c = $_ -split ' '
            $c.Count -ge 8 -and $c[3] -eq 'UDP' -and ($ports -contains $c[6] -or $ports -contains $c[7]) -and
                ([datetime]("$($c[0]) $($c[1])") -ge $testStart.AddMinutes(-1))
        }
        $fw | Out-File -LiteralPath (Join-Path $OutDir 'firewall-drops.txt') -Encoding UTF8
        Write-Report "Брандмауэр отбросил за время теста UDP-пакетов сервера/туннеля: $(@($fw).Count)."
    }
}
catch { Write-Report "Журнал брандмауэра: ошибка: $_" }

# --- Разбор захвата ---
if ($capturing -and (Test-Path -LiteralPath $etl)) {
    $txt = Join-Path $OutDir 'capture.txt'
    pktmon etl2txt $etl --out $txt 2>&1 | Out-Null
    pktmon etl2pcap $etl --out (Join-Path $OutDir 'capture.pcapng') 2>&1 | Out-Null
    if (Test-Path -LiteralPath $txt) {
        $flows = @{}
        $drops = 0
        foreach ($l in [IO.File]::ReadLines($txt)) {
            if ($l -match 'Drop') { $drops++ }
            if ($l -match '(\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+): UDP, length (\d+)') {
                $k = "$($Matches[1]):$($Matches[2]) > $($Matches[3]):$($Matches[4]) длина $($Matches[5])"
                $flows[$k] = 1 + [int]$flows[$k]
            }
        }
        Write-Report 'Захват пакетов (каждый пакет виден на нескольких уровнях стека, числа — появления):'
        foreach ($k in ($flows.Keys | Sort-Object)) { Write-Report ("  {0}  ×{1}" -f $k, $flows[$k]) }
        if (-not $flows.Count) { Write-Report '  пакетов не найдено (или формат pktmon другой — см. capture.txt)' }
        Write-Report "  строк с отбрасыванием (Drop): $drops"
    }
}

# --- Итог ---
$ok = @($results | Where-Object { $_.Handshake -ne 'нет' })
Write-Report ''
if ($ok.Count) {
    Write-Report "Соединение получилось с адресами: $(($ok | ForEach-Object Address) -join ', ')" 'Green'
}
else {
    Write-Report 'Ни с одним адресом сервера соединиться не удалось.' 'Yellow'
}
$zip = "$OutDir.zip"
try { Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip -Force; Write-Report "Результаты: $zip" 'Green' }
catch { Write-Report "Результаты: $OutDir" 'Green' }
