#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Наблюдает за туннелем WireGuard в фоне и записывает каждый обрыв.
  Каждые IntervalSec секунд проверяет: работает ли служба туннеля, проходит ли ping
  через туннель, свежий ли handshake, растёт ли принятый трафик.
  При обрыве (2 неудачные проверки подряд) сохраняет диагностику в папку incident_*:
  лог WireGuard, отброшенные брандмауэром пакеты, состояние сети, hosts, правила.
  В конце (по истечении Hours или по Ctrl+C) всё упаковывается в ZIP для отправки.

.EXAMPLE
  .\Watch-WgTunnel.ps1                 # 8 часов
.EXAMPLE
  .\Watch-WgTunnel.ps1 -Hours 24
#>
[CmdletBinding()]
param(
    [string]$TunnelName = 'InnoWarsaw',
    [int]$IntervalSec   = 5,
    [double]$Hours      = 8,
    [string]$PingTarget = '1.1.1.1',
    [string]$OutDir
)

$ErrorActionPreference = 'Continue'
if (-not $OutDir) {
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $OutDir = Join-Path $base ('wg-watch_{0:yyyyMMdd_HHmmss}' -f (Get-Date))
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$CsvPath = Join-Path $OutDir 'timeline.csv'
$WgExe   = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$WgGui   = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$FwLog   = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
$SvcName = "WireGuardTunnel`$$TunnelName"

function Get-WgPeer {
    $out = @(& $WgExe show $TunnelName dump 2>$null)
    if ($out.Count -lt 2) { return $null }
    $f  = $out[1] -split "`t"
    $hs = [long]$f[4]
    [pscustomobject]@{
        Endpoint     = $f[2]
        HandshakeAge = if ($hs) { [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $hs) } else { -1 }
        Rx           = [long]$f[5]
    }
}

function Test-Ping([string]$Target) {
    if (-not $Target) { return $null }
    $p = [System.Net.NetworkInformation.Ping]::new()
    try {
        $r = $p.Send($Target, 1500)
        if ($r.Status -eq 'Success') { return [int]$r.RoundtripTime }
    }
    catch { }
    finally { $p.Dispose() }
    return $null
}

function Get-Uplink {
    # Физическое подключение: маршрут по умолчанию с реальным шлюзом (у туннелей шлюза нет)
    try {
        $r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop |
            Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne $TunnelName } |
            Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
            Select-Object -First 1
        if (-not $r) { return [pscustomobject]@{ Text = 'нет'; Gateway = $null } }
        $ip = (Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop |
            Select-Object -First 1).IPAddress
        return [pscustomobject]@{ Text = "$($r.InterfaceAlias) $ip"; Gateway = $r.NextHop }
    }
    catch {
        # Бывает, когда в этот момент удаляется или пересоздаётся сетевой адаптер
        return [pscustomobject]@{ Text = "смена адаптеров ($($_.Exception.Message))"; Gateway = $null }
    }
}

function Save-Incident([string]$Reason) {
    $dir = Join-Path $OutDir ('incident_{0:yyyyMMdd_HHmmss}' -f (Get-Date))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $Reason | Set-Content -LiteralPath (Join-Path $dir 'reason.txt') -Encoding UTF8

    & $WgExe show $TunnelName 2>&1 | Out-File (Join-Path $dir 'wg-show.txt') -Encoding UTF8
    try {
        Start-Process -FilePath $WgGui -ArgumentList '/dumplog' -NoNewWindow -Wait `
            -RedirectStandardOutput (Join-Path $dir 'wireguard-log.txt')
    }
    catch { }
    if (Test-Path -LiteralPath $FwLog) {
        Get-Content -LiteralPath $FwLog -Tail 1000 -ErrorAction SilentlyContinue |
            Select-String 'DROP' | Out-File (Join-Path $dir 'firewall-drops.txt') -Encoding UTF8
    }
    ipconfig /all | Out-File (Join-Path $dir 'ipconfig.txt') -Encoding UTF8
    route print   | Out-File (Join-Path $dir 'route.txt') -Encoding UTF8
    Get-Content (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') |
        Out-File (Join-Path $dir 'hosts.txt') -Encoding UTF8
    Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Format-List |
        Out-File (Join-Path $dir 'nrpt.txt') -Encoding UTF8
    Get-NetFirewallRule -Group 'WG-LeakGuard' -ErrorAction SilentlyContinue |
        Select-Object Name, Enabled, Direction | Format-Table -AutoSize |
        Out-File (Join-Path $dir 'fw-rules.txt') -Encoding UTF8
    return $dir
}

# Журнал отброшенных пакетов брандмауэра (на время наблюдения)
$fwPrev = Get-NetFirewallProfile -PolicyStore PersistentStore |
    Select-Object Name, LogBlocked, LogMaxSizeKilobytes
Set-NetFirewallProfile -Profile Domain, Private, Public -LogBlocked True -LogMaxSizeKilobytes 32767

$deadline   = (Get-Date).AddHours($Hours)
$failStreak = 0
$down       = $false
$downSince  = $null
$prevRx     = $null
$lastBeat   = Get-Date
$incidents  = [System.Collections.Generic.List[object]]::new()
$incidentDir = $null

Write-Host "Наблюдение за туннелем $TunnelName до $($deadline.ToString('HH:mm dd.MM')). Окно можно свернуть."
Write-Host "Остановить досрочно: Ctrl+C (не закрывайте окно крестиком, иначе отчёт не соберётся)."
Write-Host "Папка с результатами: $OutDir`n"

try {
    while ((Get-Date) -lt $deadline) {
        $t      = Get-Date
        $svcUp  = (Get-Service -Name $SvcName -ErrorAction SilentlyContinue).Status -eq 'Running'
        $peer   = if ($svcUp) { Get-WgPeer } else { $null }
        $ping   = if ($svcUp) { Test-Ping $PingTarget } else { $null }
        $uplink = Get-Uplink

        $rxDelta = $null
        if ($peer) {
            if ($null -ne $prevRx) { $rxDelta = $peer.Rx - $prevRx }
            $prevRx = $peer.Rx
        }

        $ok = $svcUp -and ($null -ne $ping)
        if ($ok) { $failStreak = 0 } else { $failStreak++ }
        $status = if (-not $svcUp) { 'TUNNEL_OFF' } elseif ($ok) { 'OK' } else { 'NO_PING' }

        [pscustomobject]@{
            Time         = $t.ToString('yyyy-MM-dd HH:mm:ss')
            Status       = $status
            PingMs       = $ping
            HandshakeAge = if ($peer) { $peer.HandshakeAge } else { $null }
            RxDelta      = $rxDelta
            Endpoint     = if ($peer) { $peer.Endpoint } else { '' }
            Uplink       = $uplink.Text
        } | Export-Csv -LiteralPath $CsvPath -Append -NoTypeInformation -Encoding UTF8

        # Начало обрыва
        if (-not $down -and $failStreak -ge 2) {
            $down = $true
            $downSince = $t
            $gwPing = Test-Ping $uplink.Gateway
            $reason = @(
                "Время: $($t.ToString('yyyy-MM-dd HH:mm:ss'))"
                "Статус: $status"
                "Служба туннеля работает: $svcUp"
                "Handshake: $(if ($peer) { "$($peer.HandshakeAge) с назад" } else { 'нет данных' })"
                "Принято за интервал: $rxDelta байт"
                "Сервер (endpoint): $(if ($peer) { $peer.Endpoint } else { '' })"
                "Подключение к сети: $($uplink.Text)"
                "Ping шлюза Wi-Fi ($($uplink.Gateway)): $(if ($null -ne $gwPing) { "$gwPing мс" } else { 'не отвечает' })"
            ) -join "`r`n"
            $dir = Save-Incident $reason
            $incidentDir = $dir
            Write-Host ("{0}  ОБРЫВ ({1}). Шлюз Wi-Fi: {2}. Диагностика: {3}" -f `
                $t.ToString('HH:mm:ss'), $status,
                $(if ($null -ne $gwPing) { 'отвечает' } else { 'НЕ отвечает' }),
                (Split-Path -Leaf $dir)) -ForegroundColor Red
        }

        # Восстановление
        if ($down -and $ok) {
            $dur = [int]($t - $downSince).TotalSeconds
            $incidents.Add([pscustomobject]@{ Start = $downSince; Seconds = $dur })
            # Журнал брандмауэра пишется с задержкой, поэтому после восстановления
            # сохраняем журналы ещё раз: в них попадёт сам период обрыва.
            if ($incidentDir) {
                Start-Sleep -Seconds 3
                if (Test-Path -LiteralPath $FwLog) {
                    Get-Content -LiteralPath $FwLog -Tail 5000 -ErrorAction SilentlyContinue |
                        Select-String 'DROP' | Out-File (Join-Path $incidentDir 'firewall-drops-after.txt') -Encoding UTF8
                }
                try {
                    Start-Process -FilePath $WgGui -ArgumentList '/dumplog' -NoNewWindow -Wait `
                        -RedirectStandardOutput (Join-Path $incidentDir 'wireguard-log-after.txt')
                }
                catch { }
            }
            Write-Host ("{0}  восстановлено через {1} с" -f $t.ToString('HH:mm:ss'), $dur) -ForegroundColor Green
            $down = $false
        }

        # Раз в минуту — короткий признак жизни
        if (((Get-Date) - $lastBeat).TotalSeconds -ge 60) {
            Write-Host ("{0}  {1}  ping {2} мс, handshake {3} с" -f $t.ToString('HH:mm:ss'), $status, $ping,
                $(if ($peer) { $peer.HandshakeAge } else { '-' })) -ForegroundColor DarkGray
            $lastBeat = Get-Date
        }

        $left = $IntervalSec - ((Get-Date) - $t).TotalSeconds
        if ($left -gt 0) { Start-Sleep -Milliseconds ([int]($left * 1000)) }
    }
}
finally {
    foreach ($p in $fwPrev) {
        Set-NetFirewallProfile -Profile $p.Name -LogBlocked $p.LogBlocked -LogMaxSizeKilobytes $p.LogMaxSizeKilobytes
    }

    $summary = @("Туннель: $TunnelName", "Обрывов: $($incidents.Count)")
    if ($down) { $summary += "Последний обрыв не закончился к моменту остановки (начался $($downSince.ToString('HH:mm:ss')))." }
    foreach ($i in $incidents) { $summary += ("  {0}  длительность {1} с" -f $i.Start.ToString('yyyy-MM-dd HH:mm:ss'), $i.Seconds) }
    $summary -join "`r`n" | Set-Content -LiteralPath (Join-Path $OutDir 'summary.txt') -Encoding UTF8

    $zip = "$OutDir.zip"
    try { Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip -Force } catch { }

    Write-Host "`n================ ИТОГ ================" -ForegroundColor Cyan
    $summary | ForEach-Object { Write-Host $_ }
    Write-Host "`nОтправьте файл: $zip" -ForegroundColor Green
}
