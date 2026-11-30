#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Комплексная проверка сети (через VPN или напрямую):
    1. Состояние туннеля и внешний IP (страна, провайдер выхода)
    2. Задержка, потери и джиттер
    3. Реальный MTU пути
    4. Скорость DNS
    5. Время загрузки сайтов по этапам (DNS, TCP, TLS, первый байт, всего)
    6. Скорость скачивания: один поток и несколько потоков; скорость отдачи
    7. Итог с подсказками и (по желанию) сравнение с прошлым прогоном

  Результаты: CSV (для сравнения) и TXT-отчёт рядом со скриптом.

.EXAMPLE
  # Через VPN
  .\Test-WgNetwork.ps1 -Label vpn -ProblemSites https://site1.example,https://site2.example

.EXAMPLE
  # Без VPN, со сравнением с прошлым прогоном
  .\Test-WgNetwork.ps1 -Label direct -ProblemSites https://site1.example -CompareWith C:\Scripts\net-test_vpn_20261127_120000.csv
#>
[CmdletBinding()]
param(
    [string]$Label = 'vpn',
    [string]$TunnelName = 'InnoWarsaw',

    # Сайты, которые работают хорошо (эталон)
    [string[]]$FastSites = @('https://claude.ai', 'https://gemini.google.com', 'https://chatgpt.com'),

    # Сайты, на которые жалуются (добавьте свои кино-сайты)
    [string[]]$ProblemSites = @('https://www.youtube.com', 'https://crystalmark.info', 'https://www.wikipedia.org'),

    [string[]]$PingHosts = @('1.1.1.1', '8.8.8.8', '9.9.9.9'),
    [int]$PingCount = 50,
    [int]$HttpRuns = 3,
    [int]$DownloadSeconds = 15,

    [string]$CompareWith,
    [string]$OutDir
)

$ErrorActionPreference = 'Continue'
$Inv  = [System.Globalization.CultureInfo]::InvariantCulture
$Curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$WgExe = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$UA   = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36'

if (-not $OutDir) {
    $OutDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
}
$stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
$CsvPath = Join-Path $OutDir "net-test_${Label}_$stamp.csv"
$TxtPath = Join-Path $OutDir "net-test_${Label}_$stamp.txt"

if (-not (Test-Path -LiteralPath $Curl)) { throw "Не найден $Curl (нужен Windows 10 1803 или новее)." }

$Metrics = [System.Collections.Generic.List[object]]::new()
$Hints   = [System.Collections.Generic.List[string]]::new()

function Add-Metric($Category, $Name, $Metric, $Value, $Unit = '') {
    $Metrics.Add([pscustomobject]@{ Category = $Category; Name = $Name; Metric = $Metric; Value = $Value; Unit = $Unit })
}
function Write-Section([string]$Text) { Write-Host "`n=== $Text ===" -ForegroundColor Cyan }
function Get-Median([double[]]$Values) {
    if (-not $Values.Count) { return $null }
    $s = $Values | Sort-Object
    return $s[[int][math]::Floor(($s.Count - 1) / 2)]
}

Start-Transcript -LiteralPath $TxtPath | Out-Null
try {
    Write-Host "Тест сети: метка '$Label', $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

    # ======================================================================
    Write-Section '1. Туннель и внешний IP'
    $svc = Get-Service -Name "WireGuardTunnel`$$TunnelName" -ErrorAction SilentlyContinue
    $tunnelUp = $svc -and $svc.Status -eq 'Running'
    Write-Host ("Туннель {0}: {1}" -f $TunnelName, $(if ($tunnelUp) { 'поднят' } else { 'НЕ поднят' }))
    Add-Metric 'Tunnel' $TunnelName 'Up' $tunnelUp

    if ($tunnelUp -and (Test-Path -LiteralPath $WgExe)) {
        $hsOut = & $WgExe show $TunnelName latest-handshakes 2>$null
        if ($hsOut) {
            $ts = [long](((@($hsOut)[0]) -split '\s+')[1])
            $age = if ($ts) { [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $ts) } else { -1 }
            Write-Host "Последний handshake: $age с назад"
            Add-Metric 'Tunnel' $TunnelName 'HandshakeAge' $age 's'
            if ($age -lt 0 -or $age -gt 180) { $Hints.Add('Туннель без свежего handshake: в момент теста он фактически не работал.') }
        }
        $ifMtu = (Get-NetIPInterface -InterfaceAlias $TunnelName -AddressFamily IPv4 -ErrorAction SilentlyContinue).NlMtu
        if ($ifMtu) { Write-Host "MTU интерфейса туннеля: $ifMtu"; Add-Metric 'Tunnel' $TunnelName 'InterfaceMTU' $ifMtu }
    }

    $ipJson = (& $Curl -s --max-time 10 https://ipinfo.io/json 2>$null) -join "`n"
    try {
        $ip = $ipJson | ConvertFrom-Json
        Write-Host "Внешний IP: $($ip.ip)  ($($ip.city), $($ip.country); $($ip.org))"
        Add-Metric 'Exit' 'ipinfo' 'IP' $ip.ip
        Add-Metric 'Exit' 'ipinfo' 'Country' $ip.country
        Add-Metric 'Exit' 'ipinfo' 'Org' $ip.org
    }
    catch { Write-Host 'Внешний IP узнать не удалось.' -ForegroundColor Yellow }

    # ======================================================================
    Write-Section "2. Задержка и потери ($PingCount пакетов на узел)"
    foreach ($target in $PingHosts) {
        $p = [System.Net.NetworkInformation.Ping]::new()
        $rtt = [System.Collections.Generic.List[double]]::new()
        $lost = 0
        for ($k = 0; $k -lt $PingCount; $k++) {
            try { $r = $p.Send($target, 1000) } catch { $r = $null }
            if ($r -and $r.Status -eq 'Success') { $rtt.Add($r.RoundtripTime) } else { $lost++ }
            Start-Sleep -Milliseconds 200
        }
        $p.Dispose()

        $lossPct = [math]::Round(100 * $lost / $PingCount, 1)
        if ($rtt.Count) {
            $avg = [math]::Round(($rtt | Measure-Object -Average).Average, 1)
            $max = ($rtt | Measure-Object -Maximum).Maximum
            $jit = 0
            if ($rtt.Count -gt 1) {
                $d = for ($k = 1; $k -lt $rtt.Count; $k++) { [math]::Abs($rtt[$k] - $rtt[$k - 1]) }
                $jit = [math]::Round(($d | Measure-Object -Average).Average, 1)
            }
        }
        else { $avg = $null; $max = $null; $jit = $null }

        $color = if ($lossPct -gt 1 -or $jit -gt 30) { 'Yellow' } else { 'Green' }
        Write-Host ("{0,-10} потери {1,5}%   среднее {2,6} мс   макс {3,5} мс   джиттер {4,5} мс" -f `
            $target, $lossPct, $avg, $max, $jit) -ForegroundColor $color
        Add-Metric 'Ping' $target 'LossPct' $lossPct '%'
        Add-Metric 'Ping' $target 'AvgMs' $avg 'ms'
        Add-Metric 'Ping' $target 'MaxMs' $max 'ms'
        Add-Metric 'Ping' $target 'JitterMs' $jit 'ms'
        if ($lossPct -gt 1) { $Hints.Add("Потери пакетов до $target = $lossPct%. Даже 1-2% потерь резко замедляют загрузку видео и крупных страниц.") }
        if ($jit -gt 30)    { $Hints.Add("Высокий джиттер до $target ($jit мс): задержка скачет, канал нестабилен или перегружен.") }
    }

    # ======================================================================
    Write-Section '3. Реальный MTU пути'
    $mtuTarget = $PingHosts[0]
    $p   = [System.Net.NetworkInformation.Ping]::new()
    $opt = [System.Net.NetworkInformation.PingOptions]::new(64, $true)   # запрет фрагментации
    $lo = 500; $hi = 1472; $best = $null
    while ($lo -le $hi) {
        $mid = [int][math]::Floor(($lo + $hi) / 2)
        $ok = $false
        for ($t = 0; $t -lt 2 -and -not $ok; $t++) {
            try { $ok = ($p.Send($mtuTarget, 1000, (New-Object byte[] $mid), $opt)).Status -eq 'Success' } catch { }
        }
        if ($ok) { $best = $mid; $lo = $mid + 1 } else { $hi = $mid - 1 }
    }
    $p.Dispose()
    if ($best) {
        $pathMtu = $best + 28
        Write-Host "Проходят пакеты до $pathMtu байт (MTU пути до $mtuTarget)."
        Add-Metric 'MTU' $mtuTarget 'PathMTU' $pathMtu
        if ($ifMtu -and $pathMtu -lt $ifMtu) {
            $Hints.Add("MTU пути ($pathMtu) меньше MTU туннеля ($ifMtu): крупные пакеты теряются. Поставьте в конфиге MTU = $pathMtu или меньше.")
        }
    }
    else { Write-Host "Не удалось определить ($mtuTarget не отвечает на крупные пакеты)." -ForegroundColor Yellow }

    # ======================================================================
    Write-Section '4. Скорость DNS'
    $allSites = @($FastSites + $ProblemSites)
    foreach ($url in $allSites) {
        $hostName = ([uri]$url).Host
        Clear-DnsClientCache
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try { Resolve-DnsName $hostName -Type A -DnsOnly -ErrorAction Stop | Out-Null; $ok = $true } catch { $ok = $false }
        $sw.Stop()
        $ms = $sw.ElapsedMilliseconds
        $color = if (-not $ok) { 'Red' } elseif ($ms -gt 300) { 'Yellow' } else { 'Green' }
        Write-Host ("{0,-28} {1}" -f $hostName, $(if ($ok) { "$ms мс" } else { 'ОШИБКА' })) -ForegroundColor $color
        Add-Metric 'DNS' $hostName 'Ms' $(if ($ok) { $ms } else { 'fail' }) 'ms'
    }

    # ======================================================================
    Write-Section "5. Загрузка сайтов (медиана из $HttpRuns попыток, мс)"
    Write-Host ("{0,-30} {1,5} {2,6} {3,6} {4,6} {5,7} {6,7}  {7}" -f 'Сайт', 'Код', 'DNS', 'TCP', 'TLS', 'Байт1', 'Всего', 'Группа')
    $fmt = '%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}|%{time_total}'
    $groupTotals = @{ 'эталон' = @(); 'проблемный' = @() }

    foreach ($url in $allSites) {
        $group = if ($FastSites -contains $url) { 'эталон' } else { 'проблемный' }
        $runs = @()
        for ($k = 0; $k -lt $HttpRuns; $k++) {
            $out = & $Curl -s -o NUL -L --compressed --max-time 20 -A $UA -w $fmt $url 2>$null
            $code = $LASTEXITCODE
            if ($out -and $code -eq 0) {
                $f = "$out".Split('|')
                $t = $f[1..5] | ForEach-Object { [math]::Round([double]::Parse($_, $Inv) * 1000) }
                $runs += [pscustomobject]@{
                    Http = $f[0]; Dns = $t[0]; Tcp = $t[1] - $t[0]
                    Tls  = if ($t[2]) { $t[2] - $t[1] } else { 0 }
                    Ttfb = $t[3]; Total = $t[4]
                }
            }
        }

        if ($runs.Count) {
            $m = $runs | Sort-Object Total | Select-Object -Index ([int][math]::Floor(($runs.Count - 1) / 2))
            $color = if ($m.Total -gt 3000) { 'Red' } elseif ($m.Total -gt 1500) { 'Yellow' } else { 'Green' }
            Write-Host ("{0,-30} {1,5} {2,6} {3,6} {4,6} {5,7} {6,7}  {7}" -f `
                ([uri]$url).Host, $m.Http, $m.Dns, $m.Tcp, $m.Tls, $m.Ttfb, $m.Total, $group) -ForegroundColor $color
            foreach ($prop in 'Dns', 'Tcp', 'Tls', 'Ttfb', 'Total') { Add-Metric 'HTTP' ([uri]$url).Host $prop $m.$prop 'ms' }
            $groupTotals[$group] += $m.Total
        }
        else {
            Write-Host ("{0,-30} ОШИБКА: сайт не загрузился ни разу из {1}" -f ([uri]$url).Host, $HttpRuns) -ForegroundColor Red
            Add-Metric 'HTTP' ([uri]$url).Host 'Total' 'fail' 'ms'
            $Hints.Add("Сайт $url не загрузился ни разу.")
        }
        if ($runs.Count -and $runs.Count -lt $HttpRuns) {
            $Hints.Add("Сайт $url загрузился $($runs.Count) из $HttpRuns раз: соединения периодически обрываются.")
        }
    }
    Write-Host 'Коды 403/429 у некоторых сайтов нормальны: они так отвечают программам вместо браузера. Важно время, а не код.' -ForegroundColor DarkGray

    $fastMed = Get-Median $groupTotals['эталон']
    $probMed = Get-Median $groupTotals['проблемный']
    if ($fastMed -and $probMed -and $probMed -gt 2 * $fastMed) {
        $Hints.Add("Проблемные сайты открываются в $([math]::Round($probMed / $fastMed, 1)) раза медленнее эталонных.")
    }

    # ======================================================================
    Write-Section "6. Скорость (по $DownloadSeconds с на тест)"

    function Measure-Download([string[]]$Urls) {
        # Каждый поток качает в свою папку; через DownloadSeconds процессы останавливаются
        # и считается, сколько байт успело прийти.
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('wgnet_' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $procs = @(); $n = 0
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        foreach ($u in $Urls) {
            $n++
            $procs += Start-Process -FilePath $Curl -NoNewWindow -PassThru -ArgumentList @(
                '-s', '-L', '-A', "`"$UA`"", '-o', "`"$dir\s${n}_#1`"", "`"$u`"")
        }
        foreach ($pr in $procs) {
            $left = [int]($DownloadSeconds * 1000 - $sw.ElapsedMilliseconds)
            if (-not $pr.WaitForExit([math]::Max($left, 0))) { try { $pr.Kill() } catch { } }
        }
        $sw.Stop()
        Start-Sleep -Milliseconds 500
        $bytes = (Get-ChildItem -LiteralPath $dir -File | Measure-Object -Property Length -Sum).Sum
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        if (-not $bytes) { return 0 }
        return [math]::Round($bytes * 8 / $sw.Elapsed.TotalSeconds / 1e6, 1)
    }

    # Cloudflare отдаёт куски по 25 МБ; [1-200] — curl скачивает их подряд, пока не остановим
    $cf = 'https://speed.cloudflare.com/__down?bytes=25000000&r=[1-200]'
    $single = Measure-Download @($cf)
    Write-Host "Скачивание, 1 поток (Cloudflare) : $single Мбит/с"
    Add-Metric 'Speed' 'Cloudflare' 'Download1' $single 'Mbit/s'

    $multi = Measure-Download @(1..4 | ForEach-Object { "$cf&s=$_" })
    Write-Host "Скачивание, 4 потока (Cloudflare): $multi Мбит/с"
    Add-Metric 'Speed' 'Cloudflare' 'Download4' $multi 'Mbit/s'

    $ovh = Measure-Download @('https://proof.ovh.net/files/1Gb.dat')
    Write-Host "Скачивание, 1 поток (OVH, Европа): $ovh Мбит/с"
    Add-Metric 'Speed' 'OVH' 'Download1' $ovh 'Mbit/s'

    $upFile = [System.IO.Path]::GetTempFileName()
    $buf = New-Object byte[] (10MB); ([Random]::new()).NextBytes($buf); [System.IO.File]::WriteAllBytes($upFile, $buf)
    $upOut = & $Curl -s -o NUL --max-time 30 -w '%{speed_upload}' --data-binary "@$upFile" 'https://speed.cloudflare.com/__up' 2>$null
    Remove-Item -LiteralPath $upFile -Force -ErrorAction SilentlyContinue
    if ($upOut) {
        $up = [math]::Round([double]::Parse("$upOut", $Inv) * 8 / 1e6, 1)
        Write-Host "Отдача (Cloudflare)              : $up Мбит/с"
        Add-Metric 'Speed' 'Cloudflare' 'Upload' $up 'Mbit/s'
    }

    if ($single -gt 0 -and $multi -gt 2 * $single) {
        $Hints.Add("4 потока дают в $([math]::Round($multi / $single, 1)) раза больше, чем 1 поток. Канал есть, но одно соединение упирается в потери или задержку. Видео обычно идёт одним-двумя соединениями, поэтому и тормозит.")
    }
    if ($multi -gt 0 -and $multi -lt 10) {
        $Hints.Add("Общая скорость всего $multi Мбит/с: для видео в HD нужно 5-10, в Full HD 10-25. Похоже на ограничение или перегрузку сервера VPN.")
    }

    # ======================================================================
    Write-Section '7. Итог'
    if ($Hints.Count) { $Hints | ForEach-Object { Write-Host "- $_" -ForegroundColor Yellow } }
    else { Write-Host 'Явных проблем не найдено.' -ForegroundColor Green }

    $Metrics | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8

    if ($CompareWith -and (Test-Path -LiteralPath $CompareWith)) {
        Write-Section "Сравнение с $(Split-Path -Leaf $CompareWith)"
        $old = @{}
        Import-Csv -LiteralPath $CompareWith | ForEach-Object { $old["$($_.Category)|$($_.Name)|$($_.Metric)"] = $_.Value }
        $Metrics | Where-Object { $_.Category -in 'Ping', 'MTU', 'HTTP', 'Speed', 'Exit' } | ForEach-Object {
            $key = "$($_.Category)|$($_.Name)|$($_.Metric)"
            if ($old.ContainsKey($key)) {
                '{0,-6} {1,-28} {2,-12} сейчас {3,10}   было {4,10} {5}' -f $_.Category, $_.Name, $_.Metric, $_.Value, $old[$key], $_.Unit
            }
        } | Write-Host
    }

    Write-Host "`nCSV: $CsvPath"
    Write-Host "Отчёт: $TxtPath"
}
finally {
    Stop-Transcript | Out-Null
}
