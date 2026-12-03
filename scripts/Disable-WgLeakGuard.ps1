#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Отключает защиту WG-LeakGuard и возвращает всё, что меняло включение:
    1. удаляет службу WG-LeakGuard (папка C:\Program Files\WG-LeakGuard) и фоновые задачи
       прежних версий (адреса сервера, смена сети, сторож туннеля);
    2. брандмауэр: исходные настройки профилей, чужие правила включаются обратно,
       правила WG-LeakGuard удаляются (в том числе правило для WSL);
    3. DNS Windows (DisableSmartNameResolution) и политики DNS браузеров — исходные значения;
    4. следы прежних версий: правило NRPT, тип запуска службы Cloudflare WARP;
    5. удаляет запись об адресах VPN-сервера из hosts;
    6. удаляет метку «туннель опущен в доверенной сети» (trusted-tunnel.json).
  Туннель не опускает и не поднимает: если защита опустила его в доверенной Wi-Fi,
  поднимите его в клиенте WireGuard (Activate), когда понадобится. Приоритеты (метрики) подключений не возвращаются — это безвредно.
  Каждый шаг выполняется независимо: если один не удался, остальные всё равно
  выполняются, а в конце выводится список проблем. Запускать повторно безопасно.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Group        = 'WG-LeakGuard'
$TaskNames    = @('WG-LeakGuard endpoint', 'WG-LeakGuard network', 'WG-LeakGuard watchdog')
$StateDir     = Join-Path $env:ProgramData 'WG-LeakGuard'
$StateFile    = Join-Path $StateDir 'state.json'
$HostsUpdater = Join-Path $PSScriptRoot 'Update-WgEndpointHosts.ps1'

$Problems = [System.Collections.Generic.List[string]]::new()

function Invoke-Step([string]$Name, [scriptblock]$Action) {
    try { & $Action }
    catch {
        $Problems.Add("${Name}: $($_.Exception.Message)")
        Write-Warning "Шаг «$Name» не выполнен: $($_.Exception.Message)"
    }
}

function Expand-BackupItem($Item, [ref]$Corrupted, $Into) {
    foreach ($x in @($Item)) {
        if ($null -eq $x) { continue }
        if ($x -is [array]) { $Corrupted.Value = $true; Expand-BackupItem $x $Corrupted $Into; continue }
        if ($x.PSObject.Properties['Key'] -and $x.Key) {
            if (-not $Into.Contains([string]$x.Key)) { $Into[[string]$x.Key] = $x }
        }
        else {
            $Corrupted.Value = $true
            if ($x.PSObject.Properties['value']) { Expand-BackupItem $x.value $Corrupted $Into }
        }
    }
}

function Read-BrowserPolicyBackup([string]$Path) {
    # Прежние версии из-за особенности PowerShell 5.1 (ConvertFrom-Json отдаёт массив одним
    # объектом) сохраняли этот файл вложенным: {"value":[…],"Count":N}. Разворачиваем такие
    # вложения; первая запись для каждого ключа — самая ранняя, то есть исходная.
    $into = [ordered]@{}; $bad = $false
    $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    Expand-BackupItem $data ([ref]$bad) $into
    $entries = foreach ($e in $into.Values) {
        $existed = [bool]$e.Existed
        # В повреждённом файле «исходное» значение 0 почти наверняка записано уже после нашего
        # изменения (0 — то, что ставит сама защита): считаем, что значения не было.
        if ($bad -and $existed -and $null -ne $e.Value -and [int]$e.Value -eq 0) { $existed = $false }
        [pscustomobject]@{
            Key     = [string]$e.Key
            Existed = $existed
            Value   = if ($existed) { [int]$e.Value } else { $null }
        }
    }
    return [pscustomobject]@{ Entries = @($entries); Corrupted = $bad }
}

function Remove-EmptyPolicyKey([string]$Key) {
    # Ключ, созданный нами и оставшийся пустым, удаляем
    $k = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue
    if ($k -and -not $k.ValueCount -and -not $k.SubKeyCount) { Remove-Item -LiteralPath $Key -ErrorAction SilentlyContinue }
}

# --- 1. Служба и фоновые задачи (первыми — чтобы не вмешивались в откат) -------
Invoke-Step 'Служба WG-LeakGuard' {
    $svcName = 'WgLeakGuard'
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
        # Остановка службы завершает и запущенные ею скрипты (сторож и др.)
        Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
        # 'Continue': иначе PowerShell 5.1 превращает вывод sc.exe в stderr в исключение
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try { $null = & sc.exe delete $svcName 2>&1 } finally { $ErrorActionPreference = $old }
        for ($i = 0; $i -lt 40 -and (Get-Service -Name $svcName -ErrorAction SilentlyContinue); $i++) {
            Start-Sleep -Milliseconds 250
        }
        if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
            throw 'служба помечена на удаление, но ещё существует — исчезнет после перезагрузки'
        }
        Write-Host 'Служба WG-LeakGuard удалена.' -ForegroundColor Green
    }
    $svcDir = Join-Path $env:ProgramFiles 'WG-LeakGuard'
    if (Test-Path -LiteralPath $svcDir) {
        Remove-Item -LiteralPath $svcDir -Recurse -Force
    }
}

Invoke-Step 'Фоновые задачи' {
    foreach ($t in $TaskNames) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $t -Confirm:$false
            Write-Host "Задача '$t' удалена." -ForegroundColor Green
        }
    }
}

# --- 1a. Метка «туннель опущен в доверенной сети» ------------------------------
Invoke-Step 'Туннель в доверенной сети' {
    $f = Join-Path $StateDir 'trusted-tunnel.json'
    if (Test-Path -LiteralPath $f) {
        $t = $null
        try { $t = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json } catch { }
        Remove-Item -LiteralPath $f -Force
        if ($t -and $t.WasUp -and $t.Tunnel -and
            (Get-Service -Name "WireGuardTunnel`$$($t.Tunnel)" -ErrorAction SilentlyContinue).Status -ne 'Running') {
            # Сами не поднимаем: в доверенной сети туннель может не работать
            Write-Host "Туннель $($t.Tunnel) был опущен защитой в доверенной Wi-Fi. Когда понадобится — поднимите его в клиенте WireGuard (Activate)." -ForegroundColor Yellow
        }
    }
}

# --- 2. Брандмауэр -----------------------------------------------------------
Invoke-Step 'Брандмауэр' {
    $state = $null
    if (Test-Path -LiteralPath $StateFile) {
        try { $state = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json }
        catch { Write-Warning "Файл состояния повреждён ($StateFile): $($_.Exception.Message)" }
    }

    if ($state -and $state.Profiles) {
        foreach ($p in $state.Profiles) {
            Set-NetFirewallProfile -Profile $p.Name -Enabled $p.Enabled -DefaultOutboundAction $p.DefaultOutboundAction
        }

        Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue

        $toEnable = @()
        $saved = @($state.DisabledRules | Where-Object { $_ })
        if ($saved.Count) {
            $existing = [System.Collections.Generic.HashSet[string]]::new(
                [string[]]@(Get-NetFirewallRule -PolicyStore PersistentStore | Select-Object -ExpandProperty Name))
            $toEnable = @($saved | Where-Object { $existing.Contains($_) })
            if ($toEnable.Count) { Enable-NetFirewallRule -Name $toEnable }
            $missing = $saved.Count - $toEnable.Count
            if ($missing) { Write-Warning "Правил, которые были удалены за время работы защиты: $missing (пропущены)." }
        }

        # Файл состояния удаляется только после успешного отката: иначе повторный запуск
        # отключения не узнал бы исходные настройки
        Remove-Item -LiteralPath $StateFile -Force
        Write-Host "Защита отключена, настройки брандмауэра восстановлены. Включено обратно правил: $($toEnable.Count)" -ForegroundColor Green
    }
    else {
        Write-Warning "Исходные настройки брандмауэра не сохранились ($StateFile). Удаляю правила $Group и разрешаю исходящий трафик по умолчанию."
        Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
        Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Allow
        if (Test-Path -LiteralPath $StateFile) { Remove-Item -LiteralPath $StateFile -Force }
        Write-Warning 'Ранее выключенные правила не восстановлены: список не сохранился.'
    }
}

# --- 2a. Правила брандмауэра Hyper-V (WSL) -----------------------------------
Invoke-Step 'Правило для WSL' {
    if (Get-Command Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {
        $hv = @(Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'WG-LeakGuard-*' })
        if ($hv.Count) {
            $hv | Remove-NetFirewallHyperVRule
            Write-Host 'Правило для WSL удалено.' -ForegroundColor Green
        }
    }
}

# --- 3. Параллельная рассылка DNS (DisableSmartNameResolution) ---------------
Invoke-Step 'Настройка DNS Windows' {
    $dnsBackup = Join-Path $StateDir 'dns-policy.json'
    if (Test-Path -LiteralPath $dnsBackup) {
        $b = Get-Content -LiteralPath $dnsBackup -Raw | ConvertFrom-Json
        if ($b.Existed) {
            New-ItemProperty -LiteralPath $b.Key -Name DisableSmartNameResolution -PropertyType DWord -Value ([int]$b.Value) -Force | Out-Null
        }
        else {
            Remove-ItemProperty -LiteralPath $b.Key -Name DisableSmartNameResolution -ErrorAction SilentlyContinue
            Remove-EmptyPolicyKey $b.Key
        }
        Remove-Item -LiteralPath $dnsBackup -Force
        Clear-DnsClientCache
        Write-Host 'Настройка рассылки DNS восстановлена.' -ForegroundColor Green
    }
}

# --- 3a. Политика DNS браузеров ----------------------------------------------
Invoke-Step 'Настройки DNS браузеров' {
    $browserBackup = Join-Path $StateDir 'browser-policy.json'
    if (Test-Path -LiteralPath $browserBackup) {
        $bk = Read-BrowserPolicyBackup $browserBackup
        if ($bk.Corrupted) {
            Write-Host 'Файл с исходными настройками браузеров был повреждён прежней версией — восстановлено то, что удалось.' -ForegroundColor Yellow
        }
        foreach ($b in $bk.Entries) {
            if ($b.Existed) {
                New-ItemProperty -LiteralPath $b.Key -Name BuiltInDnsClientEnabled -PropertyType DWord -Value $b.Value -Force | Out-Null
            }
            else {
                Remove-ItemProperty -LiteralPath $b.Key -Name BuiltInDnsClientEnabled -ErrorAction SilentlyContinue
                Remove-EmptyPolicyKey $b.Key
            }
        }
        Remove-Item -LiteralPath $browserBackup -Force
        Write-Host 'Настройки DNS браузеров восстановлены.' -ForegroundColor Green
    }
}

# --- 4. Следы прежних версий: Cloudflare WARP и правило NRPT ------------------
Invoke-Step 'Служба Cloudflare WARP' {
    $warpBackup = Join-Path $StateDir 'warp.json'
    if (Test-Path -LiteralPath $warpBackup) {
        $w = Get-Content -LiteralPath $warpBackup -Raw | ConvertFrom-Json
        $startup = switch ([string]$w.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } 'Disabled' { 'Disabled' } default { $null } }
        if ($w.Name -and $startup) { Set-Service -Name $w.Name -StartupType $startup -ErrorAction SilentlyContinue }
        if ($w.Name -and $w.WasRunning) {
            Start-Service -Name $w.Name -ErrorAction SilentlyContinue
            Write-Host 'Служба Cloudflare WARP снова запущена (подключиться можно в приложении WARP).' -ForegroundColor Green
        }
        Remove-Item -LiteralPath $warpBackup -Force
    }
}

Invoke-Step 'Правило NRPT' {
    $nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Group })
    if ($nrpt.Count) {
        $nrpt | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
        Clear-DnsClientCache
        Write-Host 'Правило NRPT удалено, DNS работает как обычно.' -ForegroundColor Green
    }
}

# --- 5. Запись в hosts -------------------------------------------------------
Invoke-Step 'Запись в hosts' {
    if (Test-Path -LiteralPath $HostsUpdater) {
        & $HostsUpdater -Remove
    }
    else {
        throw "не найден $HostsUpdater — запись в hosts (если есть) осталась"
    }
}

# --- Итог --------------------------------------------------------------------
if ($Problems.Count) {
    Write-Host ''
    Write-Warning "Отключение выполнено не полностью. Не удалось:`n  - $($Problems -join "`n  - ")"
    Write-Host 'Запустите отключение ещё раз. Если интернета нет и повтор не помогает, выполните в PowerShell от имени администратора:' -ForegroundColor Yellow
    Write-Host '  Set-NetFirewallProfile -All -DefaultOutboundAction Allow' -ForegroundColor Yellow
}
else {
    Write-Host "`nЗащита полностью отключена." -ForegroundColor Green
}
