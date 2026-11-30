#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Отключает защиту WG-LeakGuard: возвращает настройки брандмауэра, удаляет задачу
  автообновления и запись об адресах VPN-сервера из hosts. Туннель не опускает.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Group        = 'WG-LeakGuard'
$TaskName     = 'WG-LeakGuard endpoint'
$StateDir     = Join-Path $env:ProgramData 'WG-LeakGuard'
$StateFile    = Join-Path $StateDir 'state.json'
$HostsUpdater = Join-Path $PSScriptRoot 'Update-WgEndpointHosts.ps1'

# --- 1. Брандмауэр -----------------------------------------------------------
if (Test-Path -LiteralPath $StateFile) {
    $state = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json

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

    Remove-Item -LiteralPath $StateFile -Force
    Write-Host "Защита отключена, настройки брандмауэра восстановлены. Включено обратно правил: $($toEnable.Count)" -ForegroundColor Green
}
else {
    Write-Warning "Файл состояния не найден ($StateFile). Удаляю правила $Group и разрешаю исходящий трафик по умолчанию."
    Remove-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Allow
    Write-Warning 'Ранее выключенные правила не восстановлены: список не сохранился.'
}

# --- 1b. Правила брандмауэра Hyper-V (WSL) -----------------------------------
if (Get-Command Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {
    $hv = @(Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'WG-LeakGuard-*' })
    if ($hv.Count) {
        $hv | Remove-NetFirewallHyperVRule
        Write-Host 'Правило для WSL удалено.' -ForegroundColor Green
    }
}

# --- 1d. Параллельная рассылка DNS (DisableSmartNameResolution) --------------
$dnsBackup = Join-Path $StateDir 'dns-policy.json'
if (Test-Path -LiteralPath $dnsBackup) {
    $b = Get-Content -LiteralPath $dnsBackup -Raw | ConvertFrom-Json
    if ($b.Existed) {
        New-ItemProperty -LiteralPath $b.Key -Name DisableSmartNameResolution -PropertyType DWord -Value ([int]$b.Value) -Force | Out-Null
    }
    else {
        Remove-ItemProperty -LiteralPath $b.Key -Name DisableSmartNameResolution -ErrorAction SilentlyContinue
        $k = Get-Item -LiteralPath $b.Key -ErrorAction SilentlyContinue
        if ($k -and -not $k.ValueCount -and -not $k.SubKeyCount) { Remove-Item -LiteralPath $b.Key -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $dnsBackup -Force
    Clear-DnsClientCache
    Write-Host 'Настройка рассылки DNS восстановлена.' -ForegroundColor Green
}

# --- 1e. Cloudflare WARP -----------------------------------------------------
$warpBackup = Join-Path $StateDir 'warp.json'
if (Test-Path -LiteralPath $warpBackup) {
    $w = Get-Content -LiteralPath $warpBackup -Raw | ConvertFrom-Json
    $startup = switch ($w.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } 'Disabled' { 'Disabled' } default { $null } }
    if ($startup) { Set-Service -Name $w.Name -StartupType $startup -ErrorAction SilentlyContinue }
    if ($w.WasRunning) {
        Start-Service -Name $w.Name -ErrorAction SilentlyContinue
        Write-Host 'Служба Cloudflare WARP снова запущена (подключиться можно в приложении WARP).' -ForegroundColor Green
    }
    Remove-Item -LiteralPath $warpBackup -Force
}

# --- 1c. Политика DNS браузеров ---------------------------------------------
$browserBackup = Join-Path $StateDir 'browser-policy.json'
if (Test-Path -LiteralPath $browserBackup) {
    foreach ($b in @(Get-Content -LiteralPath $browserBackup -Raw | ConvertFrom-Json)) {
        if ($b.Existed) {
            New-ItemProperty -LiteralPath $b.Key -Name BuiltInDnsClientEnabled -PropertyType DWord -Value ([int]$b.Value) -Force | Out-Null
        }
        else {
            Remove-ItemProperty -LiteralPath $b.Key -Name BuiltInDnsClientEnabled -ErrorAction SilentlyContinue
            # Ключ, созданный нами и оставшийся пустым, удаляем
            $k = Get-Item -LiteralPath $b.Key -ErrorAction SilentlyContinue
            if ($k -and -not $k.ValueCount -and -not $k.SubKeyCount) { Remove-Item -LiteralPath $b.Key -ErrorAction SilentlyContinue }
        }
    }
    Remove-Item -LiteralPath $browserBackup -Force
    Write-Host 'Настройки DNS браузеров восстановлены.' -ForegroundColor Green
}

# --- 1a. Правило NRPT (DNS только через туннель) -----------------------------
$nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Group })
if ($nrpt.Count) {
    $nrpt | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
    Clear-DnsClientCache
    Write-Host 'Правило NRPT удалено, DNS работает как обычно.' -ForegroundColor Green
}

# --- 2. Задача автообновления -------------------------------------------------
foreach ($t in $TaskName, 'WG-LeakGuard network', 'WG-LeakGuard watchdog') {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $t -Confirm:$false
        Write-Host "Задача '$t' удалена." -ForegroundColor Green
    }
}

# --- 3. Запись в hosts -------------------------------------------------------
if (Test-Path -LiteralPath $HostsUpdater) {
    & $HostsUpdater -Remove
}
else {
    Write-Warning "Не найден $HostsUpdater — запись в hosts (если есть) осталась."
}
