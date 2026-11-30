#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Длительная проверка DNS через системный резолвер (тот же путь, что у браузера).
  Каждые IntervalSec секунд очищает DNS-кэш Windows и резолвит очередной домен.
  При сбое сразу проверяет туннель и DNS-серверы напрямую, чтобы понять причину.
  Все результаты пишутся в CSV. Ctrl+C — остановить досрочно и показать итог.

.EXAMPLE
  .\Test-WgDns.ps1                       # 60 минут, проверка каждые 5 секунд
.EXAMPLE
  .\Test-WgDns.ps1 -Minutes 180 -IntervalSec 3
#>
[CmdletBinding()]
param(
    [int]$Minutes     = 60,
    [int]$IntervalSec = 5,
    [string]$TunnelName = 'InnoWarsaw',
    [string]$LogPath,
    [string[]]$Domains = @(
        'youtube.com', 'google.com', 'crystalmark.info', 'wikipedia.org', 'github.com',
        'microsoft.com', 'cloudflare.com', 'amazon.com', 'reddit.com', 'bbc.co.uk'
    )
)

if (-not $LogPath) {
    $dir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    if (-not $dir) { $dir = (Get-Location).Path }
    $LogPath = Join-Path $dir ('dns-test_{0:yyyyMMdd_HHmmss}.csv' -f (Get-Date))
}

$WgExe = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'

function Get-HandshakeAge {
    # Секунд с последнего handshake; -1 = handshake не было; $null = не удалось узнать
    if (-not (Test-Path -LiteralPath $WgExe)) { return $null }
    $out = & $WgExe show $TunnelName latest-handshakes 2>$null
    if (-not $out) { return $null }
    $ts = [long](((@($out)[0]) -split '\s+')[1])
    if ($ts -eq 0) { return -1 }
    return [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $ts)
}

function Test-Resolve([string]$Name, [string]$Server) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $p = @{ Name = $Name; Type = 'A'; DnsOnly = $true; ErrorAction = 'Stop' }
        if ($Server) { $p.Server = $Server }
        $rec = Resolve-DnsName @p | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1
        $ok  = [bool]$rec
        $err = if ($ok) { '' } else { 'нет A-записи в ответе' }
    }
    catch { $ok = $false; $err = $_.Exception.Message }
    $sw.Stop()
    [pscustomobject]@{ Ok = $ok; Ms = $sw.ElapsedMilliseconds; Error = $err }
}

$results = [System.Collections.Generic.List[object]]::new()
$deadline = (Get-Date).AddMinutes($Minutes)
$i = 0

Write-Host "Проверка DNS: $Minutes мин, каждые $IntervalSec с. Журнал: $LogPath"
Write-Host "Ctrl+C — остановить досрочно.`n"

try {
    while ((Get-Date) -lt $deadline) {
        $roundStart = Get-Date
        $domain = $Domains[$i % $Domains.Count]
        $i++

        Clear-DnsClientCache
        $sys = Test-Resolve $domain
        $hs  = Get-HandshakeAge

        $row = [ordered]@{
            Time          = $roundStart.ToString('yyyy-MM-dd HH:mm:ss')
            Domain        = $domain
            Ok            = $sys.Ok
            Ms            = $sys.Ms
            HandshakeAgeS = $hs
            Google        = ''
            Cloudflare    = ''
            Verdict       = ''
            Error         = $sys.Error
        }

        if ($sys.Ok) {
            $color = if ($sys.Ms -gt 1000) { 'Yellow' } else { 'Green' }
            Write-Host ("{0}  OK    {1,5} мс  {2}" -f $row.Time, $sys.Ms, $domain) -ForegroundColor $color
        }
        else {
            # Диагностика сбоя: напрямую к DNS-серверам (мимо системных правил) и состояние туннеля
            $g = Test-Resolve $domain '8.8.8.8'
            $c = Test-Resolve $domain '1.1.1.1'
            $row.Google     = if ($g.Ok) { "ok $($g.Ms)мс" } else { 'fail' }
            $row.Cloudflare = if ($c.Ok) { "ok $($c.Ms)мс" } else { 'fail' }

            $row.Verdict =
                if ($hs -eq -1 -or ($hs -ne $null -and $hs -gt 180)) { 'туннель мёртв (нет свежего handshake)' }
                elseif ($g.Ok -and $c.Ok)                          { 'сбой системного резолвера Windows' }
                elseif (-not $g.Ok -and $c.Ok)                     { 'не отвечает 8.8.8.8 (Google DNS)' }
                elseif ($g.Ok -and -not $c.Ok)                     { 'не отвечает 1.1.1.1, Google работает' }
                else                                               { 'DNS не проходит через туннель, хотя handshake свежий' }

            Write-Host ("{0}  FAIL  {1,5} мс  {2}  ->  {3}" -f $row.Time, $sys.Ms, $domain, $row.Verdict) -ForegroundColor Red
            Write-Host ("        handshake: {0} с назад; 8.8.8.8: {1}; 1.1.1.1: {2}; ошибка: {3}" -f `
                $hs, $row.Google, $row.Cloudflare, $sys.Error) -ForegroundColor DarkRed
        }

        $obj = [pscustomobject]$row
        $results.Add($obj)
        $obj | Export-Csv -LiteralPath $LogPath -Append -NoTypeInformation -Encoding UTF8

        $left = $IntervalSec - ((Get-Date) - $roundStart).TotalSeconds
        if ($left -gt 0) { Start-Sleep -Milliseconds ([int]($left * 1000)) }
    }
}
finally {
    $total = $results.Count
    if ($total) {
        $fails = @($results | Where-Object { -not $_.Ok })
        $ms    = @($results | Where-Object { $_.Ok } | ForEach-Object { [int]$_.Ms } | Sort-Object)
        $p95   = if ($ms.Count) { $ms[[math]::Min($ms.Count - 1, [math]::Floor($ms.Count * 0.95))] } else { 0 }
        $avg   = if ($ms.Count) { [math]::Round(($ms | Measure-Object -Average).Average) } else { 0 }
        $slow  = @($ms | Where-Object { $_ -gt 1000 }).Count

        Write-Host "`n================ ИТОГ ================" -ForegroundColor Cyan
        Write-Host ("Проверок: {0}   Сбоев: {1} ({2:N2}%)" -f $total, $fails.Count, (100 * $fails.Count / $total))
        Write-Host ("Время ответа: среднее {0} мс, 95% быстрее {1} мс, максимум {2} мс, медленнее 1 с: {3}" -f `
            $avg, $p95, ($ms | Select-Object -Last 1), $slow)
        if ($fails.Count) {
            Write-Host "`nПричины сбоев:"
            $fails | Group-Object Verdict | Sort-Object Count -Descending |
                ForEach-Object { Write-Host ("  {0,4} x  {1}" -f $_.Count, $_.Name) }
        }
        else {
            Write-Host 'Сбоев не было.' -ForegroundColor Green
        }
        Write-Host "`nПодробный журнал: $LogPath"
    }
}
