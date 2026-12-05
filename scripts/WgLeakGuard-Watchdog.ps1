#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Сторож туннеля WireGuard. Работает в фоне (задача «WG-LeakGuard watchdog»),
  пока включена защита; одновременно работает только один экземпляр.
  Перезапускает туннель в двух случаях:
    1. Туннель завис: FailChecks проверок подряд (~3 с) нет ни ответа на ping,
       ни принятых данных.
    2. Туннель деградировал: DnsFailChecks пробных DNS-запросов подряд (~6 с)
       к DNS-серверу туннеля не получили ответа за DnsTimeoutMs. В такие периоды
       туннель теряет пакеты, сайты открываются по 5-10 секунд или с ошибкой,
       а перезапуск возвращает нормальную скорость.
  Не перезапускает:
    - если нет подключения к сети;
    - пока не отвечает шлюз Wi-Fi (обычно это перебой самой сети), но не дольше
      GwSilentMaxSec секунд — потом туннель всё равно перезапускается;
    - первые NetSettleSec секунд после перебоя Wi-Fi: даём сети подняться;
    - первые StartupGraceSec секунд после запуска сторожа и WakeGraceSec после сна.
  Если туннель снова зависает меньше чем через StableResetSec секунд после перезапуска,
  следующий перезапуск откладывается: 15, 30, 60, 120 с. Если после перезапуска туннель
  проработал StableResetSec секунд без зависаний — следующее зависание лечится сразу.
  Если перезапуск не удался (служба не запустилась), сторож продолжает поднимать туннель:
  через 5, 15, 30, 60 с и дальше раз в минуту; с третьей попытки — переустанавливает
  службу туннеля из конфигурации клиента WireGuard (как кнопка Activate в клиенте).
  Если туннель опущен вручную или опущен задачей смены сети в доверенной Wi-Fi
  (метка trusted-tunnel.json) — ничего не делает.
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
    [int]$DnsFailChecks    = 3,
    [int]$StartupGraceSec  = 45,
    [int]$WakeGraceSec     = 60,
    [int]$NetSettleSec     = 5,
    [int]$GwSilentMaxSec   = 30,
    [int]$StableResetSec   = 60,

    # Управлять полным доступом WSL в интернет (правило брандмауэра Hyper-V WG-LeakGuard-WSL-Out):
    # оно существует, только пока туннель поднят
    [switch]$ManageWsl
)

$ErrorActionPreference = 'Continue'
$StateDir  = Join-Path $env:ProgramData 'WG-LeakGuard'
$StateFile = Join-Path $StateDir 'state.json'
$LogFile   = Join-Path $StateDir 'watchdog.log'
$WgExe     = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$WgGui     = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$DpapiConf = Join-Path $env:ProgramFiles "WireGuard\Data\Configurations\$TunnelName.conf.dpapi"
$SvcName   = "WireGuardTunnel`$$TunnelName"
$TrustedTunnelFile = Join-Path $StateDir 'trusted-tunnel.json'   # туннель опущен в доверенной сети
$AliveRxBytes  = 2048              # столько принятых байт за интервал = трафик точно идёт
$GraceBaseSec  = 15                # после перезапуска даём туннелю подняться
$GraceMaxSec   = 120               # самая длинная пауза между перезапусками
$RecoverDelays = @(5, 15, 30, 60)  # паузы между попытками поднять туннель после сбоя перезапуска
$SvcTimeoutSec = 20                # сколько ждать остановки / запуска службы
$WslRule       = 'WG-LeakGuard-WSL-Out'
$WslCreatorId  = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'   # идентификатор WSL в брандмауэре Hyper-V
$WslResyncSec  = 60                # как часто сверять правило WSL, даже если туннель не менялся

function Write-Log([string]$Message) {
    $line = '{0}  {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    try {
        if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB) {
            $tail = @(Get-Content -LiteralPath $LogFile -Tail 2000)
            Set-Content -LiteralPath $LogFile -Value $tail -Encoding UTF8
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
        Endpoint     = $f[2]
        Rx           = [long]$f[5]
        Tx           = [long]$f[6]
        HandshakeAge = if ($hs) { [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $hs) } else { -1 }
    }
}

function Invoke-Ping([string[]]$Targets, [int]$TimeoutMs) {
    # Все адреса пингуются одновременно, поэтому проверка занимает не дольше TimeoutMs.
    # Результат: таблица «адрес -> ответил ли».
    $result = @{}; $pingers = @(); $tasks = @{}
    foreach ($t in $Targets) {
        if (-not $t -or $result.ContainsKey($t)) { continue }
        $result[$t] = $false
        $p = [System.Net.NetworkInformation.Ping]::new()
        $pingers += $p
        try { $tasks[$t] = $p.SendPingAsync($t, $TimeoutMs) } catch { }
    }
    try {
        if ($tasks.Count) {
            [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($tasks.Values), $TimeoutMs + 300)
        }
    }
    catch { }
    foreach ($t in @($tasks.Keys)) {
        $task = $tasks[$t]
        if ($task.Status -eq 'RanToCompletion' -and $task.Result.Status -eq 'Success') { $result[$t] = $true }
    }
    $pingers | ForEach-Object { $_.Dispose() }
    return $result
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

# --- Управление службой туннеля ------------------------------------------------
# Restart-Service блокировал сторожа до ~5 минут и при сбое запуска оставлял службу
# остановленной. Здесь каждое действие с таймаутом, а результат — текст ошибки или $null.

function Get-TunnelStatus {
    $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if ($s) { return [string]$s.Status } else { return 'нет службы' }
}

function Wait-TunnelStatus([string]$Want, [int]$TimeoutSec) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $st = Get-TunnelStatus
        if ($st -eq $Want) { return $true }
        # Служба уже остановилась, хотя мы ждём запуска, — запуск сорвался
        if ($Want -eq 'Running' -and $st -eq 'Stopped' -and $sw.Elapsed.TotalSeconds -ge 2) { return $false }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Get-ErrorText($ErrorRecord) {
    $e = $ErrorRecord.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return $e.Message
}

function Start-TunnelService {
    $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if (-not $s) { return 'службы туннеля нет' }
    try {
        if ([string]$s.Status -eq 'Running') { return $null }
        if ([string]$s.Status -eq 'Stopped') { $s.Start() }
    }
    catch { return (Get-ErrorText $_) }
    if (Wait-TunnelStatus 'Running' $SvcTimeoutSec) { return $null }
    return "служба не запустилась (состояние: $(Get-TunnelStatus))"
}

function Stop-TunnelService {
    $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if (-not $s) { return 'службы туннеля нет' }
    try {
        if ([string]$s.Status -ne 'Stopped' -and [string]$s.Status -ne 'StopPending') { $s.Stop() }
    }
    catch { return (Get-ErrorText $_) }
    if (Wait-TunnelStatus 'Stopped' $SvcTimeoutSec) { return $null }
    return "служба не остановилась за $SvcTimeoutSec с (состояние: $(Get-TunnelStatus))"
}

function Set-WslFullAccess([bool]$On) {
    # WSL в режиме NAT обычные правила хоста не фильтруют: когда туннель опущен, полное
    # разрешение выпустило бы WSL в интернет с реальным IP. Поэтому правило есть, только
    # пока туннель поднят (или опущен задачей смены сети в доверенной Wi-Fi).
    if (-not $ManageWsl) { return }
    try {
        $r = Get-NetFirewallHyperVRule -Name $WslRule -ErrorAction SilentlyContinue
        if ($On -and -not $r) {
            New-NetFirewallHyperVRule -Name $WslRule -DisplayName 'WG-LeakGuard: WSL' -Direction Outbound `
                -VMCreatorId $WslCreatorId -Action Allow -Enabled True -ErrorAction Stop | Out-Null
            Write-Log 'WSL: доступ в интернет открыт (туннель поднят или доверенная сеть).'
        }
        elseif (-not $On -and $r) {
            $r | Remove-NetFirewallHyperVRule -ErrorAction Stop
            Write-Log 'WSL: доступ в интернет закрыт (туннель не поднят).'
        }
        $script:wslOpen = $On
    }
    catch {
        $script:wslOpen = $null   # состояние неизвестно — сверим на следующем круге
        Write-Log "WSL: не удалось изменить правило: $(Get-ErrorText $_)"
    }
}

function Restart-Tunnel {
    Set-WslFullAccess $false   # пока туннель перезапускается, трафик WSL пошёл бы мимо него
    $e = Stop-TunnelService
    if ($e) { return "остановка: $e" }
    $e = Start-TunnelService
    if ($e) { return "запуск: $e" }
    return $null
}

function Reset-TunnelService {
    # То же, что делает клиент WireGuard по кнопке Activate: служба туннеля удаляется
    # и ставится заново из сохранённой в клиенте конфигурации.
    if (-not (Test-Path -LiteralPath $DpapiConf) -or -not (Test-Path -LiteralPath $WgGui)) {
        return 'конфигурация туннеля в клиенте WireGuard не найдена'
    }
    Set-WslFullAccess $false
    try {
        if (Get-Service -Name $SvcName -ErrorAction SilentlyContinue) {
            Start-Process -FilePath $WgGui -ArgumentList '/uninstalltunnelservice', "`"$TunnelName`"" -Wait -WindowStyle Hidden
            for ($i = 0; $i -lt 60 -and (Get-Service -Name $SvcName -ErrorAction SilentlyContinue); $i++) {
                Start-Sleep -Milliseconds 250
            }
        }
        Start-Process -FilePath $WgGui -ArgumentList '/installtunnelservice', "`"$DpapiConf`"" -Wait -WindowStyle Hidden
    }
    catch { return (Get-ErrorText $_) }
    if (Wait-TunnelStatus 'Running' 30) { return $null }
    return "после переустановки служба не запустилась (состояние: $(Get-TunnelStatus))"
}
# ---------------------------------------------------------------------------

# Второй сторож недопустим: два экземпляра перезапускали бы туннель наперегонки.
# Мьютекс освобождается сам, когда процесс завершается.
$owned = $false
try {
    $Mutex = New-Object System.Threading.Mutex($false, 'Global\WG-LeakGuard-Watchdog')
    try { $owned = $Mutex.WaitOne(0) }
    catch [System.Threading.AbandonedMutexException] { $owned = $true }   # прежний сторож завершён принудительно
}
catch { $owned = $false }   # мьютекс держит сторож другой учётной записи — открыть его нельзя
if (-not $owned) {
    Write-Log 'Сторож уже работает — второй экземпляр не запускаю.'
    exit 0
}

Write-Log "Сторож запущен (туннель $TunnelName)."

$fails            = 0
$dnsFails         = 0
$lastDnsProbe     = [datetime]::MinValue
$dnsServer        = $null
$dnsServerAt      = [datetime]::MinValue
$prevRx           = $null
$graceUntil       = (Get-Date).AddSeconds($StartupGraceSec)   # туннель мог ещё не успеть подняться
$restartsInRow    = 0
$lastTroubleAt    = [datetime]::MinValue   # когда в последний раз было зависание или потеря пакетов
$problemSince     = $null
$problemRestarts  = 0
$localIssueLogged = $false
$settleLogged     = $false
$gw               = $null
$gwEverOk         = $false   # отвечал ли этот шлюз на ping хоть раз (некоторые роутеры не отвечают)
$gwCheckedAt      = [datetime]::MinValue
$gwSilentSince    = $null    # с какого момента молчит шлюз, который раньше отвечал
$lastNetIssue     = [datetime]::MinValue
$recover          = $null    # не $null — перезапуск не удался, и мы поднимаем туннель повторно
$expectedNext     = Get-Date
$hourStart        = Get-Date
$hourRestarts     = 0
$wslOpen          = $null    # есть ли сейчас правило полного доступа WSL ($null — неизвестно)
$wslCheckedAt     = [datetime]::MinValue

while ($true) {
    if (-not (Test-Path -LiteralPath $StateFile)) {
        Write-Log 'Защита выключена — сторож завершает работу.'
        break
    }

    $t = Get-Date

    # Компьютер спал (или процесс надолго замирал): сеть и туннель ещё поднимаются
    $lag = ($t - $expectedNext).TotalSeconds
    if ($lag -gt 10) {
        Write-Log ('Сторож не работал ~{0} с (сон или гибернация) — даю сети {1} с подняться.' -f [int]$lag, $WakeGraceSec)
        $wake = $t.AddSeconds($WakeGraceSec)
        if ($wake -gt $graceUntil) { $graceUntil = $wake }
        $fails = 0; $dnsFails = 0; $prevRx = $null
        if ($recover -and $recover.NextAt -lt $wake) { $recover.NextAt = $wake }
    }

    if (($t - $hourStart).TotalMinutes -ge 60) {
        Write-Log "Сторож работает. Туннель: $(Get-TunnelStatus). Перезапусков за час: $hourRestarts."
        $hourStart = $t; $hourRestarts = 0
    }

    $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue

    if ($ManageWsl) {
        $wslWant = ($svc -and [string]$svc.Status -eq 'Running') -or
                   (-not $svc -and (Test-Path -LiteralPath $TrustedTunnelFile))
        if ($wslOpen -ne $wslWant -or ($t - $wslCheckedAt).TotalSeconds -ge $WslResyncSec) {
            Set-WslFullAccess $wslWant
            $wslCheckedAt = $t
        }
    }

    if ($recover) {
        # --- 0. Поднимаем туннель после неудачного перезапуска ---
        if ($svc -and [string]$svc.Status -eq 'Running') {
            Write-Log ('Туннель снова поднят (через ~{0} с после сбоя перезапуска).' -f [int]($t - $recover.Since).TotalSeconds)
            $recover = $null
            $graceUntil = $t.AddSeconds($GraceBaseSec)
            $fails = 0; $dnsFails = 0; $prevRx = $null; $dnsServerAt = [datetime]::MinValue
        }
        elseif (-not $svc -and (Test-Path -LiteralPath $TrustedTunnelFile)) {
            # Туннель опустила задача смены сети: компьютер в доверенной сети
            Write-Log 'Туннель опущен в доверенной сети — не пытаюсь его поднять.'
            $recover = $null
        }
        elseif (-not $svc -and -not $recover.Removed) {
            # Службу удалили не мы — значит, туннель выключили в клиенте WireGuard
            Write-Log 'Служба туннеля удалена (туннель выключен в клиенте WireGuard) — больше не пытаюсь его поднять.'
            $recover = $null
        }
        elseif ($t -ge $recover.NextAt -and (-not $svc -or [string]$svc.Status -eq 'Stopped')) {
            $recover.Attempt++
            $n = $recover.Attempt
            if ($n -ge 3 -and (Test-Path -LiteralPath $DpapiConf)) {
                $how = 'переустановка службы'
                $recover.Removed = $true
                $err = Reset-TunnelService
            }
            else {
                $how = 'запуск службы'
                $err = Start-TunnelService
            }
            if ($err) {
                if ($n -le 5 -or $n % 10 -eq 0) { Write-Log "Попытка $n поднять туннель ($how) не удалась: $err" }
                $delay = $RecoverDelays[[math]::Min($n, $RecoverDelays.Count) - 1]
                $recover.NextAt = (Get-Date).AddSeconds($delay)
            }
            else {
                Write-Log ('Туннель снова поднят: попытка {0} ({1}), через ~{2} с после сбоя перезапуска.' -f $n, $how, [int]((Get-Date) - $recover.Since).TotalSeconds)
                $recover = $null
                $graceUntil = (Get-Date).AddSeconds($GraceBaseSec)
                $fails = 0; $dnsFails = 0; $prevRx = $null; $dnsServerAt = [datetime]::MinValue
            }
        }
        # Служба в промежуточном состоянии (StartPending, StopPending) — ждём
    }
    elseif (-not $svc -or [string]$svc.Status -ne 'Running') {
        # Туннель опущен (вручную или ещё не поднят) — не вмешиваемся
        $fails = 0; $dnsFails = 0; $prevRx = $null
    }
    else {
        # --- 1. Жив ли туннель (и отвечает ли шлюз Wi-Fi — одновременно) ---
        if (($t - $gwCheckedAt).TotalSeconds -ge 10 -or $fails -gt 0) {
            $newGw = Get-UplinkGateway
            if ($newGw -ne $gw) { $gw = $newGw; $gwEverOk = $false }
            $gwCheckedAt = $t
        }
        $peer = Get-WgPeer
        $rxDelta = $null
        if ($peer) {
            if ($null -ne $prevRx) { $rxDelta = $peer.Rx - $prevRx }
            $prevRx = $peer.Rx
        }
        $pings = Invoke-Ping (@($PingTargets) + @($gw | Where-Object { $_ })) $PingTimeoutMs
        $pingOk = $false
        foreach ($p in $PingTargets) { if ($pings[$p]) { $pingOk = $true } }
        $gwOk = [bool]($gw -and $pings[$gw])
        if ($gwOk) { $gwEverOk = $true }
        # Перебой сети: пропал маршрут через Wi-Fi или замолчал шлюз, который обычно отвечает
        $netIssue = (-not $gw) -or ($gwEverOk -and -not $gwOk)
        if ($netIssue) { $lastNetIssue = $t }
        # Шлюз молчит долго, а маршрут через Wi-Fi есть: бывает, что роутер или телефон
        # (точка доступа) перестаёт отвечать на ping, а интернет работает. Тогда не ждём
        # бесконечно, а после GwSilentMaxSec всё равно лечим туннель.
        if ($gw -and $gwEverOk -and -not $gwOk) {
            if (-not $gwSilentSince) { $gwSilentSince = $t }
        }
        else { $gwSilentSince = $null }
        $gwLongSilent = [bool]($gwSilentSince -and ($t - $gwSilentSince).TotalSeconds -ge $GwSilentMaxSec)

        $alive = $pingOk -or ($null -ne $rxDelta -and $rxDelta -ge $AliveRxBytes)
        if ($alive) { $fails = 0 } else { $fails++ }

        # --- 2. Не деградировал ли он: отвечает ли DNS туннеля ---
        if (($t - $lastDnsProbe).TotalSeconds -ge $DnsProbeEverySec) {
            $lastDnsProbe = $t
            if (-not $dnsServer -or ($t - $dnsServerAt).TotalSeconds -ge 60) {
                $dnsServer = Get-TunnelDnsServer; $dnsServerAt = $t
            }
            if (Test-DnsProbe $dnsServer) { $dnsFails = 0 } else { $dnsFails++ }
        }

        $healthy = $alive -and $dnsFails -eq 0
        if ($healthy) {
            if ($problemSince) {
                if ($problemRestarts -gt 0) {
                    Write-Log ('Туннель снова работает нормально. Проблема длилась ~{0} с.' -f [int]($t - $problemSince).TotalSeconds)
                }
                $problemSince = $null; $problemRestarts = 0; $localIssueLogged = $false; $settleLogged = $false
            }
        }
        else {
            if (-not $problemSince) { $problemSince = $t }
        }

        $reason = $null
        if ($fails -ge $FailChecks) {
            $hs = if ($peer) { $peer.HandshakeAge } else { '?' }
            $reason = "туннель завис: $fails проверок без ответа, handshake $hs с назад"
        }
        elseif ($dnsFails -ge $DnsFailChecks) {
            $reason = "туннель теряет пакеты: $dnsFails DNS-запросов подряд без ответа за $([math]::Round($DnsTimeoutMs / 1000, 1)) с"
        }

        # Паузы между перезапусками растут, только если перезапуск не помог: туннель снова
        # завис меньше чем через StableResetSec. Одиночные потерянные проверки не в счёт.
        # (Раньше требовалось 300 с без единой потерянной проверки — на практике счётчик не
        # сбрасывался часами, и каждое новое зависание лечилось только через ~5 минут.)
        if ($reason) { $lastTroubleAt = $t }
        elseif ($restartsInRow -gt 0 -and ($t - $lastTroubleAt).TotalSeconds -ge $StableResetSec) { $restartsInRow = 0 }

        if ($reason -and $t -ge $graceUntil) {
            $netIssueAgo = ($t - $lastNetIssue).TotalSeconds
            if ($netIssue -and -not $gwLongSilent) {
                if (-not $localIssueLogged) {
                    if (-not $gw) {
                        Write-Log "Проблема ($reason), но нет подключения к сети — перезапуск туннеля не поможет, жду сеть."
                    }
                    else {
                        Write-Log ('Проблема ({0}), но не отвечает и шлюз Wi-Fi — похоже, дело в самой сети. Если шлюз будет молчать дольше {1} с, всё равно перезапущу туннель.' -f $reason, $GwSilentMaxSec)
                    }
                    $localIssueLogged = $true
                }
                $fails = 0; $dnsFails = 0
            }
            elseif ($netIssueAgo -lt $NetSettleSec -and -not $gwLongSilent) {
                # Wi-Fi только что переподключился: даём сети несколько секунд подняться.
                # (Было 15 с, но 01-02.12 туннель за это время сам не восстановился ни разу
                # из 29 случаев — ожидание только удлиняло перерыв.)
                if (-not $settleLogged) {
                    Write-Log ('Проблема ({0}) сразу после перебоя Wi-Fi ({1} с назад) — жду до {2} с, пока сеть поднимется.' -f $reason, [int]$netIssueAgo, $NetSettleSec)
                    $settleLogged = $true
                }
            }
            else {
                $ep = if ($peer -and $peer.Endpoint) { $peer.Endpoint } else { '?' }
                $gwText = if ($gwLongSilent) { 'не отвечает уже {0} с' -f [int]($t - $gwSilentSince).TotalSeconds }
                          elseif (-not $gwEverOk) { 'не отвечает на ping (как обычно)' }
                          else { 'отвечает' }
                $netText = if ($lastNetIssue -eq [datetime]::MinValue) { 'не было' } else { '{0} с назад' -f [int]$netIssueAgo }
                Write-Log "Перезапускаю туннель: $reason. Сервер $ep, шлюз Wi-Fi $gwText, перебой Wi-Fi: $netText."
                $err = Restart-Tunnel
                $restartsInRow++; $hourRestarts++; $problemRestarts++
                # Если перезапуск не помогает, перезапускаем всё реже: 15, 30, 60, 120 с
                $grace = [int][math]::Min($GraceBaseSec * [math]::Pow(2, $restartsInRow - 1), $GraceMaxSec)
                if ($err) {
                    Write-Log "Не удалось перезапустить туннель: $err. Буду поднимать его снова: через 5, 15, 30, 60 с и дальше раз в минуту."
                    $recover = @{ Since = Get-Date; Attempt = 0; NextAt = (Get-Date).AddSeconds($RecoverDelays[0]); Removed = $false }
                }
                else {
                    Write-Log "Туннель перезапущен (следующий перезапуск — не раньше чем через $grace с)."
                }
                $graceUntil = (Get-Date).AddSeconds($grace)
                $fails = 0; $dnsFails = 0; $prevRx = $null; $dnsServerAt = [datetime]::MinValue
                $settleLogged = $false
            }
        }
    }

    $left = $IntervalSec - ((Get-Date) - $t).TotalSeconds
    if ($left -lt 0) { $left = 0 }
    $expectedNext = (Get-Date).AddSeconds($left)
    if ($left -gt 0) { Start-Sleep -Milliseconds ([int]($left * 1000)) }
}
