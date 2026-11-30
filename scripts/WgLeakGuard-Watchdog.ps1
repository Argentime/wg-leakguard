#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Сторож туннеля WireGuard. Работает в фоне (задача «WG-LeakGuard watchdog»),
  пока включена защита. Перезапускает туннель в двух случаях:
    1. Туннель завис: FailChecks проверок подряд (~3 с) нет ни ответа на ping,
       ни принятых данных.
    2. Туннель деградировал: DnsFailChecks пробных DNS-запросов подряд (~6 с)
       к DNS-серверу туннеля не получили ответа за DnsTimeoutMs. В такие периоды
       туннель теряет пакеты, сайты открываются по 5-10 секунд или с ошибкой,
       а перезапуск возвращает нормальную скорость.
  Перед перезапуском проверяет шлюз Wi-Fi: если не отвечает и он, проблема в самой
  сети, и перезапуск туннеля не поможет. Адрес туннеля при перезапуске не меняется,
  поэтому открытые соединения не рвутся, а только ненадолго замирают.
  Если туннель опущен вручную — ничего не делает.
  Журнал: C:\ProgramData\WG-LeakGuard\watchdog.log
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$TunnelName,
    [int]$IntervalSec      = 1,
    [int]$FailChecks       = 3,
    [int]$PingTimeoutMs    = 900,
    [string[]]$PingTargets = @('1.1.1.1', '8.8.8.8'),
    [int]$DnsProbeEverySec = 2,
    [int]$DnsTimeoutMs     = 1500,
    [int]$DnsFailChecks    = 3
)

$ErrorActionPreference = 'Continue'
$StateDir  = Join-Path $env:ProgramData 'WG-LeakGuard'
$StateFile = Join-Path $StateDir 'state.json'
$LogFile   = Join-Path $StateDir 'watchdog.log'
$WgExe     = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$SvcName   = "WireGuardTunnel`$$TunnelName"
$AliveRxBytes = 2048   # столько принятых байт за интервал = трафик точно идёт
$GraceBaseSec = 15     # после перезапуска даём туннелю подняться

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    try {
        if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB) {
            Get-Content -LiteralPath $LogFile -Tail 2000 | Set-Content -LiteralPath $LogFile -Encoding UTF8
        }
        Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    }
    catch { }
}

function Get-WgPeer {
    $out = @(& $WgExe show $TunnelName dump 2>$null)
    if ($out.Count -lt 2) { return $null }
    $f  = $out[1] -split "`t"
    $hs = [long]$f[4]
    [pscustomobject]@{
        Rx           = [long]$f[5]
        HandshakeAge = if ($hs) { [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $hs) } else { -1 }
    }
}

function Test-AnyPing([string[]]$Targets, [int]$TimeoutMs) {
    # Все адреса пингуются одновременно, поэтому проверка занимает не дольше TimeoutMs
    $pingers = @(); $tasks = @()
    foreach ($t in $Targets) {
        if (-not $t) { continue }
        $p = [System.Net.NetworkInformation.Ping]::new()
        $pingers += $p
        try { $tasks += $p.SendPingAsync($t, $TimeoutMs) } catch { }
    }
    try {
        if ($tasks.Count) {
            [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$tasks, $TimeoutMs + 300)
        }
    }
    catch { }
    $ok = $false
    foreach ($task in $tasks) {
        if ($task.Status -eq 'RanToCompletion' -and $task.Result.Status -eq 'Success') { $ok = $true }
    }
    $pingers | ForEach-Object { $_.Dispose() }
    return $ok
}

function Get-UplinkGateway {
    # Шлюз физического подключения (маршрут по умолчанию с реальным шлюзом, не туннель)
    $r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne $TunnelName } |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
        Select-Object -First 1
    if ($r) { return $r.NextHop } else { return $null }
}

function Get-TunnelDnsServer {
    $s = (Get-DnsClientServerAddress -InterfaceAlias $TunnelName -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses |
        Select-Object -First 1
    if ($s) { return $s } else { return '8.8.8.8' }
}

function New-DnsQuery([string]$Name) {
    $b = [System.Collections.Generic.List[byte]]::new()
    $b.AddRange([byte[]](0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))   # id, флаги (рекурсия), 1 вопрос
    foreach ($label in $Name.Split('.')) {
        $b.Add([byte]$label.Length)
        $b.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
    }
    $b.AddRange([byte[]](0, 0, 1, 0, 1))                            # конец имени, тип A, класс IN
    return $b.ToArray()
}
$DnsQuery = New-DnsQuery 'www.google.com'

function Test-DnsProbe([string]$Server) {
    # Прямой DNS-запрос к серверу туннеля, мимо логики Windows: ответил ли он за DnsTimeoutMs
    $udp = [System.Net.Sockets.UdpClient]::new()
    try {
        $udp.Client.ReceiveTimeout = $DnsTimeoutMs
        $q = [byte[]]$DnsQuery.Clone()
        $id = Get-Random -Maximum 65535
        $q[0] = [byte]($id -shr 8); $q[1] = [byte]($id -band 0xFF)
        [void]$udp.Send($q, $q.Length, $Server, 53)
        $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $DnsTimeoutMs) {
            $r = $udp.Receive([ref]$ep)
            if ($r.Length -ge 2 -and $r[0] -eq $q[0] -and $r[1] -eq $q[1]) { return $true }
        }
        return $false
    }
    catch { return $false }
    finally { $udp.Close() }
}

Write-Log "Сторож запущен (туннель $TunnelName)."

$fails          = 0
$dnsFails       = 0
$lastDnsProbe   = [datetime]::MinValue
$problemSince   = $null
$prevRx         = $null
$graceUntil     = Get-Date
$restartsInRow  = 0
$localIssueLogged = $false

while ($true) {
    if (-not (Test-Path -LiteralPath $StateFile)) {
        Write-Log 'Защита выключена — сторож завершает работу.'
        break
    }

    $t   = Get-Date
    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue

    if (-not $svc -or $svc.Status -ne 'Running') {
        # Туннель опущен (вручную или ещё не поднят) — не вмешиваемся
        $fails = 0; $dnsFails = 0; $prevRx = $null
    }
    else {
        # --- 1. Жив ли туннель ---
        $peer = Get-WgPeer
        $rxDelta = $null
        if ($peer) {
            if ($null -ne $prevRx) { $rxDelta = $peer.Rx - $prevRx }
            $prevRx = $peer.Rx
        }
        $alive = (Test-AnyPing $PingTargets $PingTimeoutMs) -or ($null -ne $rxDelta -and $rxDelta -ge $AliveRxBytes)
        if ($alive) { $fails = 0 } else { $fails++ }

        # --- 2. Не деградировал ли он: отвечает ли DNS туннеля ---
        $dnsChecked = $false
        if (($t - $lastDnsProbe).TotalSeconds -ge $DnsProbeEverySec) {
            $lastDnsProbe = $t
            $dnsChecked = $true
            if (Test-DnsProbe (Get-TunnelDnsServer)) { $dnsFails = 0 } else { $dnsFails++ }
        }

        $healthy = $alive -and $dnsFails -eq 0
        if ($healthy) {
            if ($restartsInRow -gt 0) {
                $sec = if ($problemSince) { [int]((Get-Date) - $problemSince).TotalSeconds } else { '?' }
                Write-Log "Туннель снова работает нормально. Проблема длилась ~$sec с."
            }
            $restartsInRow = 0; $localIssueLogged = $false; $problemSince = $null
        }
        elseif (-not $problemSince) {
            $problemSince = $t
        }

        $reason = $null
        if ($fails -ge $FailChecks) {
            $hs = if ($peer) { $peer.HandshakeAge } else { '?' }
            $reason = "туннель завис: $fails проверок без ответа, handshake $hs с назад"
        }
        elseif ($dnsFails -ge $DnsFailChecks) {
            $reason = "туннель теряет пакеты: $dnsFails DNS-запросов подряд без ответа за $([math]::Round($DnsTimeoutMs / 1000, 1)) с"
        }

        if ($reason -and $t -ge $graceUntil) {
            $gw = Get-UplinkGateway
            if (-not $gw -or -not (Test-AnyPing @($gw) 800)) {
                if (-not $localIssueLogged) {
                    Write-Log "Проблема ($reason), но не отвечает и шлюз Wi-Fi — дело в самой сети, перезапуск туннеля не поможет."
                    $localIssueLogged = $true
                }
                $fails = 0; $dnsFails = 0
            }
            else {
                Write-Log "Перезапускаю туннель: $reason."
                try {
                    Restart-Service -Name $SvcName -Force -ErrorAction Stop
                    Write-Log 'Туннель перезапущен.'
                }
                catch { Write-Log "Не удалось перезапустить туннель: $_" }

                $restartsInRow++
                # Если проблема не уходит, перезапускаем всё реже: 15 с, 30 с, ... до 5 минут
                $grace = [math]::Min($GraceBaseSec * [math]::Pow(2, $restartsInRow - 1), 300)
                $graceUntil = (Get-Date).AddSeconds($grace)
                $fails = 0; $dnsFails = 0; $prevRx = $null
            }
        }
    }

    $left = $IntervalSec - ((Get-Date) - $t).TotalSeconds
    if ($left -gt 0) { Start-Sleep -Milliseconds ([int]($left * 1000)) }
}
