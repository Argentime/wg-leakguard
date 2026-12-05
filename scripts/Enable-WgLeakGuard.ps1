#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Одним запуском:
    1. записывает актуальные адреса VPN-сервера в hosts (чтобы туннелю не нужен был DNS);
    2. включает защиту: весь исходящий трафик блокируется, кроме LAN, туннеля WireGuard
       и исключений для установленных программ (Tailscale, Radmin VPN, VMware,
       VirtualBox, WSL, Cloudflare WARP) — они находятся и включаются автоматически;
    3. настраивает DNS Windows и браузеров, регистрирует фоновые задачи
       (обновление адресов сервера, реакция на смену сети, сторож туннеля). Задачи
       работают от имени вошедшего пользователя с правами администратора — такие задачи
       Windows запускает и при энергосбережении (см. -TasksAsSystem);
    4. поднимает туннель (если указан -TunnelName) и применяет сетевые настройки
       (доверенная Wi-Fi сеть, WARP, DNS туннеля). В доверенной Wi-Fi туннель затем
       опускается (см. -KeepTunnelOnTrustedWifi) и сам поднимается при уходе из неё.
  Повторный запуск безопасен: уже сделанные шаги пропускаются, исключения и задачи
  обновляются.

  Рядом со скриптом должны лежать Update-WgEndpointHosts.ps1, WgLeakGuard-OnNetwork.ps1
  и WgLeakGuard-Watchdog.ps1.

.EXAMPLE
  .\enable-vpn-shield.ps1 -ConfigPath C:\Scripts\InnoWarsaw.conf -TunnelName InnoWarsaw

.EXAMPLE
  # Не делать исключения для Tailscale и WSL, даже если они установлены
  .\enable-vpn-shield.ps1 -ConfigPath C:\Scripts\InnoWarsaw.conf -TunnelName InnoWarsaw -Skip Tailscale,WSL
#>
[CmdletBinding(DefaultParameterSetName = 'Config')]
param(
    # Путь к .conf (берутся строки Address и Endpoint)
    [Parameter(Mandatory, ParameterSetName = 'Config')]
    [string]$ConfigPath,

    # Либо задать адрес(а) туннеля вручную (тогда hosts и задача не настраиваются)
    [Parameter(Mandatory, ParameterSetName = 'Manual')]
    [string[]]$TunnelAddress,

    [Parameter(ParameterSetName = 'Manual')]
    [int]$EndpointPort,

    # Имя туннеля в клиенте WireGuard: если указано, скрипт поднимет туннель
    [string]$TunnelName,

    [string]$WireGuardExe = (Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'),

    # Разрешить DNS-запросы (порт 53) на любые адреса
    [switch]$AllowPublicDns,

    # Устаревший ключ (правило NRPT больше не используется), оставлен для старых ярлыков
    [switch]$NoDnsPin,

    # Исключения для установленных программ включаются сами.
    # Чтобы отключить какие-то из них: -Skip Tailscale,WSL
    [ValidateSet('Tailscale', 'Radmin', 'VMware', 'VirtualBox', 'WSL', 'WARP')]
    [string[]]$Skip = @(),

    # Виртуальные машины VMware / VirtualBox (режим NAT) и так ходят в интернет через туннель.
    # Этот ключ дополнительно выпускает их напрямую, с реальным IP, когда туннель опущен.
    [ValidateSet('VMware', 'VirtualBox')]
    [string[]]$DirectVM = @(),

    # Доверенные Wi-Fi сети через запятую: пока компьютер подключён к одной из них,
    # защита трафик не блокирует. Пустая строка — доверенных сетей нет.
    [string]$TrustedWifi = 'InnoWarsaw',

    # Не опускать туннель в доверенной Wi-Fi (по умолчанию опускается: там он не нужен;
    # поднять вручную можно кнопкой Activate в клиенте WireGuard)
    [switch]$KeepTunnelOnTrustedWifi,

    # Фоновые задачи — от имени системы (SYSTEM), как в прежних версиях: работают и до входа
    # пользователя, но при энергосбережении Windows (низкий заряд) не запускаются, пока не
    # подключена зарядка. По умолчанию задачи работают от имени вошедшего пользователя.
    [switch]$TasksAsSystem,

    # Нестандартные пути установки (обычно не нужны)
    [string]$TailscaleExe  = (Join-Path $env:ProgramFiles 'Tailscale\tailscaled.exe'),
    [string]$RadminDir     = (Join-Path ${env:ProgramFiles(x86)} 'Radmin VPN'),
    [string]$VMwareNatExe,
    [string]$VirtualBoxDir = (Join-Path $env:ProgramFiles 'Oracle\VirtualBox'),

    # Устаревшие ключи: исключения теперь включаются автоматически.
    # Оставлены, чтобы старые ярлыки продолжали работать.
    [switch]$AllowTailscale,
    [switch]$AllowRadmin,
    [switch]$AllowVMware,
    [switch]$AllowVirtualBox,
    [switch]$AllowWSL
)

$ErrorActionPreference = 'Stop'
$Group        = 'WG-LeakGuard'
$TaskName     = 'WG-LeakGuard endpoint'
$NetTaskName  = 'WG-LeakGuard network'
$DogTaskName  = 'WG-LeakGuard watchdog'
$StateDir     = Join-Path $env:ProgramData 'WG-LeakGuard'
$StateFile    = Join-Path $StateDir 'state.json'
$HostsUpdater = Join-Path $PSScriptRoot 'Update-WgEndpointHosts.ps1'
$NetScript    = Join-Path $PSScriptRoot 'WgLeakGuard-OnNetwork.ps1'
$DogScript    = Join-Path $PSScriptRoot 'WgLeakGuard-Watchdog.ps1'
$TrustedTunnelFile = Join-Path $StateDir 'trusted-tunnel.json'   # туннель опущен в доверенной сети
$ConHost      = Join-Path $env:SystemRoot 'System32\conhost.exe'   # запуск задач пользователя без окна
$SessionUser  = $null   # от чьего имени работают фоновые задачи; $null — от SYSTEM (см. Get-SessionUser)

$WslCreatorId = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'   # идентификатор WSL в брандмауэре Hyper-V

$Lan = @(
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16',
    '224.0.0.0/4', '255.255.255.255',
    'fe80::/10', 'fc00::/7', 'ff00::/8'
)

function Write-Step([string]$Text) { Write-Host "`n== $Text ==" -ForegroundColor Cyan }

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    # При $ErrorActionPreference = 'Stop' PowerShell 5.1 превращает любую строку, которую
    # внешняя программа пишет в stderr (при 2>&1), в исключение. Вызываем с 'Continue'
    # и возвращаем весь вывод одной строкой.
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { return ((& $Exe @Arguments 2>&1 | ForEach-Object { "$_" }) -join "`n") }
    finally { $ErrorActionPreference = $old }
}

function Save-State($State) {
    # Через временный файл: прерванная запись не оставит повреждённый state.json
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    $tmp = "$StateFile.tmp"
    $State | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $StateFile -Force
}

function Get-TunnelSource {
    # Откуда поставить службу туннеля, если её нет: конфиг, импортированный в клиент
    # (так туннель виден в окне WireGuard), или -ConfigPath с тем же именем
    $dpapi = Join-Path $env:ProgramFiles "WireGuard\Data\Configurations\$TunnelName.conf.dpapi"
    if (Test-Path -LiteralPath $dpapi) { return $dpapi }
    if ($ConfigPath -and [IO.Path]::GetFileNameWithoutExtension($ConfigPath) -eq $TunnelName) { return $ConfigPath }
    return $null
}

function Assert-TunnelExists {
    # Проверка ДО включения блокировки: с неверным именем туннель не поднимется,
    # и пользователь остался бы без интернета
    if (Get-Service -Name "WireGuardTunnel`$$TunnelName" -ErrorAction SilentlyContinue) { return }
    if (Get-TunnelSource) { return }
    $known = @()
    try {
        $known += @(Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'WireGuard\Data\Configurations') -Filter '*.conf.dpapi' -ErrorAction Stop |
            ForEach-Object { $_.Name -replace '\.conf\.dpapi$' })
    }
    catch { }
    $known += @(Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.Name -replace '^WireGuardTunnel\$' })
    $known = @($known | Sort-Object -Unique)
    $list = if ($known.Count) { "Туннели в клиенте WireGuard: $($known -join ', ')." } else { 'В клиенте WireGuard не найдено ни одного туннеля — сначала импортируйте в него конфиг (Import tunnel(s) from file).' }
    throw "Туннель '$TunnelName' не найден. $list Исправьте имя в -TunnelName. Защита не включалась, ничего не изменено."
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
    if (Test-Path -LiteralPath $Path) {
        $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Expand-BackupItem $data ([ref]$bad) $into
    }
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

# --- Проверки ---------------------------------------------------------------
if (-not (Test-Path -LiteralPath $WireGuardExe)) {
    throw "Не найден клиент: $WireGuardExe. Укажите путь через -WireGuardExe."
}

# --- Какие программы установлены ---------------------------------------------
if (-not $VMwareNatExe) {
    $VMwareNatExe = @(
        (Join-Path $env:SystemRoot 'SysWOW64\vmnat.exe'),
        (Join-Path $env:SystemRoot 'System32\vmnat.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}

# VirtualBoxVM.exe — процесс запущенной ВМ (режим NAT), VBoxNetNAT.exe — режим «Сеть NAT»,
# VirtualBox.exe — в старых версиях ВМ запускались в нём
$VBoxExes = @(
    @('VirtualBoxVM.exe', 'VBoxNetNAT.exe', 'VirtualBox.exe') |
        ForEach-Object { Join-Path $VirtualBoxDir $_ } |
        Where-Object { Test-Path -LiteralPath $_ }
)

# WSL 2 фильтруется брандмауэром Hyper-V (Windows 11 22H2 и новее)
$hvFirewall = [bool](Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue)
$wslPresent = $false
if ($hvFirewall) {
    if (Get-Command Get-NetFirewallHyperVVMCreator -ErrorAction SilentlyContinue) {
        $wslPresent = [bool](Get-NetFirewallHyperVVMCreator -ErrorAction SilentlyContinue |
            Where-Object { $_.VMCreatorId -eq $WslCreatorId })
    }
    else { $wslPresent = $true }
}

$WarpSvcExe = Join-Path $env:ProgramFiles 'Cloudflare\Cloudflare WARP\warp-svc.exe'
$WarpCli    = Join-Path $env:ProgramFiles 'Cloudflare\Cloudflare WARP\warp-cli.exe'

$Found = [ordered]@{
    Tailscale  = [bool](Test-Path -LiteralPath $TailscaleExe)
    Radmin     = [bool](Test-Path -LiteralPath (Join-Path $RadminDir 'RvControlSvc.exe'))
    VMware     = [bool]$VMwareNatExe
    VirtualBox = $VBoxExes.Count -gt 0
    WSL        = $wslPresent
    WARP       = [bool](Test-Path -LiteralPath $WarpSvcExe)
}
$Use = @{}
foreach ($k in $Found.Keys) { $Use[$k] = $Found[$k] -and ($Skip -notcontains $k) }
# Трафик ВМ в режиме NAT отправляет процесс на хосте с адреса туннеля — он проходит по основному
# правилу. Отдельное разрешение программе нужно, только чтобы пускать ВМ мимо туннеля.
foreach ($k in 'VMware', 'VirtualBox') { $Use[$k] = $Use[$k] -and ($DirectVM -contains $k) }

if ($ConfigPath) {
    $ConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path
    foreach ($f in $HostsUpdater, $NetScript, $DogScript) {
        if (-not (Test-Path -LiteralPath $f)) { throw "Рядом со скриптом не найден $(Split-Path -Leaf $f)." }
    }
}

# --- Параметры туннеля -------------------------------------------------------
$TunnelDns = @()
$ListenPort = 0
$EndpointHost = $null
if ($ConfigPath) {
    $TunnelAddress = @()
    foreach ($raw in Get-Content -LiteralPath $ConfigPath) {
        $line = ($raw -replace '#.*$', '').Trim()
        if ($line -match '^DNS\s*=\s*(.+)$') {
            # В строке DNS могут быть и домены поиска — берём только IP-адреса
            $TunnelDns += $Matches[1].Split(',') |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ -as [System.Net.IPAddress] }
        }
        elseif ($line -match '^Address\s*=\s*(.+)$') {
            $TunnelAddress += $Matches[1].Split(',') |
                ForEach-Object { ($_.Trim() -split '/')[0] } |
                Where-Object { $_ }
        }
        elseif ($line -match '^Endpoint\s*=\s*(.+):(\d+)$') {
            $EndpointHost = $Matches[1].Trim().Trim('[', ']')
            $EndpointPort = [int]$Matches[2]
        }
        elseif ($line -match '^ListenPort\s*=\s*(\d+)$') {
            $ListenPort = [int]$Matches[1]
        }
    }
}
if (-not $TunnelAddress) { throw 'Не удалось определить адрес туннеля (строка Address).' }
foreach ($a in $TunnelAddress) { [void][System.Net.IPAddress]::Parse($a) }

# ============================================================================
function Enable-Protection($State) {
    # $State — файл состояния незавершённого прошлого включения (тогда исходные настройки
    # уже сохранены в нём и заново не снимаются) или $null при первом включении.
    Write-Host "Адрес(а) туннеля : $($TunnelAddress -join ', ')"
    Write-Host ("Порт сервера     : " + $(if ($EndpointPort) { $EndpointPort } else { 'любой' }))

    if (-not $State) {
        # Сохраняем исходное состояние
        $profiles = Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {
            [pscustomobject]@{
                Name                  = [string]$_.Name
                Enabled               = [string]$_.Enabled
                DefaultOutboundAction = [string]$_.DefaultOutboundAction
            }
        }
        # Блок-правила сильнее разрешающих, поэтому: исходящее по умолчанию = Block,
        # а чужие разрешающие исходящие правила временно выключаются.
        $rulesToDisable = @(
            Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
                Where-Object { $_.Group -ne $Group } |
                Select-Object -ExpandProperty Name
        )
        # Completed = $false до самого конца: если включение прервётся, следующий запуск
        # увидит это и доведёт дело до конца, а не напишет «защита уже включена»
        $State = [pscustomobject]@{
            Created       = (Get-Date).ToString('s')
            Profiles      = @($profiles)
            DisabledRules = $rulesToDisable
            Completed     = $false
        }
        Save-State $State
    }
    $rulesToDisable = @($State.DisabledRules | Where-Object { $_ })

    try {
        # Остатки прерванного включения (правила с теми же именами) — удаляем и создаём заново
        $core = 'WG-LeakGuard-LAN', 'WG-LeakGuard-Tunnel', 'WG-LeakGuard-Client', 'WG-LeakGuard-Client-In',
                'WG-LeakGuard-DNS-UDP', 'WG-LeakGuard-DNS-TCP', 'WG-LeakGuard-DNS-WG-UDP', 'WG-LeakGuard-DNS-WG-TCP'
        Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
            Where-Object { $core -contains $_.Name } |
            Remove-NetFirewallRule

        $common = @{ Group = $Group; Direction = 'Outbound'; Action = 'Allow'; Profile = 'Any'; Enabled = 'True' }

        New-NetFirewallRule @common -Name 'WG-LeakGuard-LAN' -DisplayName 'WG-LeakGuard: LAN' `
            -RemoteAddress $Lan | Out-Null

        New-NetFirewallRule @common -Name 'WG-LeakGuard-Tunnel' -DisplayName 'WG-LeakGuard: трафик в туннеле' `
            -LocalAddress $TunnelAddress | Out-Null

        # Клиент WireGuard <-> сервер.
        # WireGuardNT шлёт пакеты из драйвера ядра, и правила с условием Program для них
        # срабатывают ненадёжно (входящие пакеты сервера отбрасывались), поэтому правила
        # задаются портами. Входящее разрешение безопасно: WireGuard молча игнорирует
        # всё, что не прошло криптографическую проверку.
        $inRule = @{ Group = $Group; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'; Enabled = 'True' }
        if ($EndpointPort) {
            $wgOut = @{ Protocol = 'UDP'; RemotePort = $EndpointPort }
            $wgIn  = @{ Protocol = 'UDP'; RemotePort = $EndpointPort }
            if ($ListenPort) { $wgOut.LocalPort = $ListenPort; $wgIn.LocalPort = $ListenPort }
        }
        else {
            $wgOut = @{ Protocol = 'UDP'; Program = $WireGuardExe }
            $wgIn  = @{ Protocol = 'UDP'; Program = $WireGuardExe }
        }
        New-NetFirewallRule @common @wgOut -Name 'WG-LeakGuard-Client' -DisplayName 'WG-LeakGuard: WireGuard -> сервер' | Out-Null
        New-NetFirewallRule @inRule @wgIn -Name 'WG-LeakGuard-Client-In' -DisplayName 'WG-LeakGuard: сервер -> WireGuard' | Out-Null

        if ($AllowPublicDns) {
            foreach ($proto in 'UDP', 'TCP') {
                New-NetFirewallRule @common -Name "WG-LeakGuard-DNS-$proto" -DisplayName "WG-LeakGuard: DNS ($proto)" `
                    -Program "$env:SystemRoot\System32\svchost.exe" -Service Dnscache `
                    -Protocol $proto -RemotePort 53 | Out-Null
                New-NetFirewallRule @common -Name "WG-LeakGuard-DNS-WG-$proto" -DisplayName "WG-LeakGuard: DNS клиента ($proto)" `
                    -Program $WireGuardExe -Protocol $proto -RemotePort 53 | Out-Null
            }
        }

        if ($rulesToDisable.Count) {
            # Только существующие: за время прерванного включения правило могли удалить
            $wanted = [System.Collections.Generic.HashSet[string]]::new([string[]]$rulesToDisable)
            $names = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
                Where-Object { $wanted.Contains($_.Name) } |
                Select-Object -ExpandProperty Name)
            if ($names.Count) { Disable-NetFirewallRule -Name $names }
        }

        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultOutboundAction Block

        $State | Add-Member -NotePropertyName Completed -NotePropertyValue $true -Force
        Save-State $State
    }
    catch {
        throw "Ошибка при включении защиты: $_`nЗапустите скрипт отключения, чтобы откатить частичные изменения."
    }

    # Проверка эффективной политики (GPO может перекрывать локальные настройки)
    $weak = Get-NetFirewallProfile -PolicyStore ActiveStore |
        Where-Object { [string]$_.DefaultOutboundAction -ne 'Block' -or [string]$_.Enabled -ne 'True' }
    if ($weak) {
        Write-Warning "Профили, где блокировка НЕ действует (вероятно, групповая политика): $($weak.Name -join ', ')"
    }
    $leftovers = @(
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
            Where-Object { $_.Group -ne $Group }
    )
    if ($leftovers.Count) {
        Write-Warning "Остались активные разрешающие исходящие правила, которые нельзя выключить локально: $($leftovers.Count)"
        $leftovers | Select-Object -First 20 DisplayName, PolicyStoreSourceType | Format-Table -AutoSize | Out-String | Write-Host
    }
    Write-Host "Защита включена. Выключено чужих правил: $($rulesToDisable.Count)." -ForegroundColor Green
}

function Sync-Integrations {
    # Правила для программ пересоздаются при каждом запуске: появившиеся программы
    # добавляются, удалённые убираются. Работает и при уже включённой защите.
    $common = @{ Group = $Group; Direction = 'Outbound'; Action = 'Allow'; Profile = 'Any'; Enabled = 'True' }

    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^WG-LeakGuard-(Tailscale|Radmin|VMware|VBox|WARP)-' } |
        Remove-NetFirewallRule
    if ($hvFirewall) {
        # Windows показывает здесь и копии обычных правил хоста (источник HostFirewall*), в том
        # числе наших WG-LeakGuard-LAN/Tunnel; удалить их отсюда нельзя («Access is denied»).
        Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'WG-LeakGuard-*' -and [string]$_.PolicyStoreSourceType -notlike 'HostFirewall*' } |
            Remove-NetFirewallHyperVRule
    }

    if ($Use.Tailscale) {
        New-NetFirewallRule @common -Name 'WG-LeakGuard-Tailscale-Client' -DisplayName 'WG-LeakGuard: служба Tailscale' `
            -Program $TailscaleExe | Out-Null
        # Трафик внутри tailnet: и источник, и получатель в адресах Tailscale
        $tsNet = @('100.64.0.0/10', 'fd7a:115c:a1e0::/48')
        New-NetFirewallRule @common -Name 'WG-LeakGuard-Tailscale-Net' -DisplayName 'WG-LeakGuard: сеть Tailscale' `
            -LocalAddress $tsNet -RemoteAddress $tsNet | Out-Null
    }

    if ($Use.Radmin) {
        foreach ($exe in 'RvControlSvc.exe', 'RadminVPN.exe') {
            $path = Join-Path $RadminDir $exe
            if (Test-Path -LiteralPath $path) {
                New-NetFirewallRule @common -Name "WG-LeakGuard-Radmin-$($exe -replace '\.exe$')" `
                    -DisplayName "WG-LeakGuard: Radmin VPN ($exe)" -Program $path | Out-Null
            }
        }
        $rvNet = @('26.0.0.0/8', 'fdfd::/16')
        New-NetFirewallRule @common -Name 'WG-LeakGuard-Radmin-Net' -DisplayName 'WG-LeakGuard: сеть Radmin VPN' `
            -LocalAddress $rvNet -RemoteAddress $rvNet | Out-Null
    }

    if ($Use.VMware) {
        # Только по ключу -DirectVM: ВМ в режиме NAT выходят в интернет и при опущенном туннеле
        New-NetFirewallRule @common -Name 'WG-LeakGuard-VMware-NAT' -DisplayName 'WG-LeakGuard: NAT виртуальных машин VMware' `
            -Program $VMwareNatExe | Out-Null
    }

    if ($Use.VirtualBox) {
        # Только по ключу -DirectVM (в режиме NAT трафик ВМ отправляет сам процесс VirtualBox)
        foreach ($exe in $VBoxExes) {
            $leaf = [System.IO.Path]::GetFileNameWithoutExtension($exe)
            New-NetFirewallRule @common -Name "WG-LeakGuard-VBox-$leaf" `
                -DisplayName "WG-LeakGuard: VirtualBox ($leaf)" -Program $exe | Out-Null
        }
    }

    if ($Use.WARP) {
        # Служба WARP (связь с Cloudflare) и трафик через адаптер WARP — когда туннель опущен,
        # интернет идёт через WARP. При поднятом туннеле WARP отключается автоматически.
        New-NetFirewallRule @common -Name 'WG-LeakGuard-WARP-Service' -DisplayName 'WG-LeakGuard: служба Cloudflare WARP' `
            -Program $WarpSvcExe | Out-Null
        $warpIf = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceDescription -like '*Cloudflare WARP*' } | Select-Object -First 1
        if ($warpIf) {
            New-NetFirewallRule @common -Name 'WG-LeakGuard-WARP-Tunnel' -DisplayName 'WG-LeakGuard: трафик через Cloudflare WARP' `
                -InterfaceAlias $warpIf.Name | Out-Null
        }
        else {
            Write-Host '  Адаптер Cloudflare WARP не найден: включите WARP один раз и снова запустите этот скрипт.' -ForegroundColor Yellow
        }
    }

    if ($Use.WSL) {
        # WSL в режиме NAT обычные правила хоста не фильтруют — только брандмауэр Hyper-V, а он не
        # умеет отличать трафик через туннель от трафика мимо него. Поэтому правил два:
        #   WSL-LAN — постоянное, только локальные адреса (связь с хостом и локальной сетью);
        #   WSL-Out — полный доступ; существует, только пока туннель поднят. Его создают и
        #             удаляют сторож и задача смены сети (ключ -ManageWsl).
        # В режимах WSL, где трафик идёт от имени хоста, эти правила ничего не меняют.
        try {
            New-NetFirewallHyperVRule -Name 'WG-LeakGuard-WSL-LAN' -DisplayName 'WG-LeakGuard: WSL, локальная сеть' `
                -Direction Outbound -VMCreatorId $WslCreatorId -Action Allow -Enabled True `
                -RemoteAddresses $Lan | Out-Null
        }
        catch { Write-Warning "Правило локальной сети для WSL не создано: $_" }
        if ($TunnelName -and (Get-Service -Name "WireGuardTunnel`$$TunnelName" -ErrorAction SilentlyContinue).Status -eq 'Running') {
            New-NetFirewallHyperVRule -Name 'WG-LeakGuard-WSL-Out' -DisplayName 'WG-LeakGuard: WSL' `
                -Direction Outbound -VMCreatorId $WslCreatorId -Action Allow -Enabled True | Out-Null
        }
    }

    foreach ($k in $Found.Keys) {
        $state = if ($k -eq 'WSL' -and $Use[$k]) { 'разрешено, пока поднят туннель' }
                 elseif ($Use[$k]) { 'разрешено' }
                 elseif ($Found[$k] -and $Skip -contains $k) { 'пропущено (-Skip)' }
                 elseif ($Found[$k]) { 'через туннель (напрямую — ключ -DirectVM)' }
                 else { 'не установлено' }
        $color = if ($Use[$k]) { 'Green' } else { 'DarkGray' }
        Write-Host ('  {0,-11} {1}' -f $k, $state) -ForegroundColor $color
    }
}

function Test-HostsEntry {
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    return [bool](Select-String -LiteralPath $hostsPath -SimpleMatch '# >>> WG-LeakGuard endpoint' -Quiet)
}

function Confirm-EndpointInHosts {
    if (-not $EndpointHost -or ($EndpointHost -as [System.Net.IPAddress])) { return }
    if (-not (Test-HostsEntry)) {
        Write-Warning "Адресов $EndpointHost в hosts пока нет (нет сети и кэша). Как только появится сеть, задача '$NetTaskName' запишет их сама, и туннель можно будет поднять."
    }
}

function Remove-DnsPin {
    # Прежние версии ставили общее правило NRPT «все DNS-запросы — на DNS туннеля».
    # Оно ломало поиск устройств локальной сети по имени (ALEX-PC, принтеры, NAS),
    # поэтому теперь не используется и удаляется при каждом запуске.
    $old = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Group })
    if ($old.Count) {
        $old | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
        Clear-DnsClientCache
        Write-Host 'Удалено старое правило NRPT: имена устройств в локальной сети снова находятся.' -ForegroundColor Green
    }
}

function Set-BrowserDnsPolicy {
    # Браузеры на Chromium по умолчанию резолвят имена своим DNS-клиентом, рассылая запросы
    # через все адаптеры. Запросы через Wi-Fi блокируются, и первая попытка открыть сайт
    # заканчивается ERR_NAME_NOT_RESOLVED. Политика BuiltInDnsClientEnabled = 0 заставляет
    # браузер спрашивать Windows. Исходные значения сохраняются, скрипт отключения их возвращает.
    $browsers = @(
        @{ Name = 'Chrome'; Exe = 'chrome.exe'; Key = 'HKLM:\SOFTWARE\Policies\Google\Chrome' }
        @{ Name = 'Edge';   Exe = 'msedge.exe'; Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' }
        @{ Name = 'Brave';  Exe = 'brave.exe';  Key = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' }
    )
    $backupFile = Join-Path $StateDir 'browser-policy.json'
    $bk = Read-BrowserPolicyBackup $backupFile
    $backup = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $bk.Entries) { $backup.Add($e) }
    if ($bk.Corrupted) {
        Write-Host 'Файл с исходными настройками браузеров был повреждён прежней версией скрипта — исправлен.' -ForegroundColor Yellow
    }

    $applied = @()
    foreach ($b in $browsers) {
        $installed = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($b.Exe)") -or
                     (Test-Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($b.Exe)")
        if (-not $installed) { continue }

        # Исходное значение сохраняем один раз — до первого изменения
        if (-not ($backup | Where-Object { $_.Key -eq $b.Key })) {
            $cur = Get-ItemProperty -LiteralPath $b.Key -Name BuiltInDnsClientEnabled -ErrorAction SilentlyContinue
            $backup.Add([pscustomobject]@{
                Key     = $b.Key
                Existed = [bool]$cur
                Value   = if ($cur) { [int]$cur.BuiltInDnsClientEnabled } else { $null }
            })
        }
        if (-not (Test-Path -LiteralPath $b.Key)) { New-Item -Path $b.Key -Force | Out-Null }
        New-ItemProperty -LiteralPath $b.Key -Name BuiltInDnsClientEnabled -PropertyType DWord -Value 0 -Force | Out-Null
        $applied += $b.Name
    }

    if ($backup.Count) {
        New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
        # -InputObject с массивом: в 5.1 так сохраняется плоский JSON-массив записей
        ConvertTo-Json -InputObject $backup.ToArray() -Depth 3 | Set-Content -LiteralPath $backupFile -Encoding UTF8
    }
    if ($applied.Count) {
        Write-Host "Браузеры ($($applied -join ', ')) резолвят имена через Windows. Перезапустите их, чтобы настройка подействовала." -ForegroundColor Green
    }
}

function Set-DnsResolutionPolicy {
    # Windows по умолчанию рассылает каждый DNS-запрос параллельно через все адаптеры.
    # Запрос через Wi-Fi блокируется и мгновенно возвращает ошибку, которая часто приходит
    # раньше нормального ответа через туннель, — и сайт не открывается (ERR_NAME_NOT_RESOLVED).
    # DisableSmartNameResolution = 1: сначала спрашивается основное подключение (туннель),
    # остальные — только если оно не ответило. Поиск устройств в локальной сети (LLMNR,
    # NetBIOS) это не затрагивает. Исходное значение сохраняется, отключение его возвращает.
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $backupFile = Join-Path $StateDir 'dns-policy.json'

    if (-not (Test-Path -LiteralPath $backupFile)) {
        $cur = Get-ItemProperty -LiteralPath $key -Name DisableSmartNameResolution -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
        [pscustomobject]@{
            Key     = $key
            Existed = [bool]$cur
            Value   = if ($cur) { [int]$cur.DisableSmartNameResolution } else { $null }
        } | ConvertTo-Json | Set-Content -LiteralPath $backupFile -Encoding UTF8
    }

    $now = Get-ItemProperty -LiteralPath $key -Name DisableSmartNameResolution -ErrorAction SilentlyContinue
    if ($now -and [int]$now.DisableSmartNameResolution -eq 1) {
        Write-Host 'Параллельная рассылка DNS через все адаптеры уже отключена.' -ForegroundColor Green
        return
    }
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    New-ItemProperty -LiteralPath $key -Name DisableSmartNameResolution -PropertyType DWord -Value 1 -Force | Out-Null
    Clear-DnsClientCache
    Write-Host 'Параллельная рассылка DNS через все адаптеры отключена. Если ошибки NAME_NOT_RESOLVED сразу не пропадут, перезагрузите компьютер.' -ForegroundColor Yellow
}

function Restore-HostWarpService {
    # Прежняя версия скрипта при каждом запуске останавливала службу Cloudflare WARP и
    # переводила её в ручной запуск (warp.json хранит исходный тип запуска). Теперь WARP
    # защитой не блокируется и включается пользователем вручную, а при поднятом туннеле
    # его отключает сетевая задача. Здесь только возвращаем исходный тип запуска службы,
    # если он был изменён прежней версией. Саму службу и подключение WARP не трогаем.
    $backupFile = Join-Path $StateDir 'warp.json'
    if (-not (Test-Path -LiteralPath $backupFile)) { return }
    try {
        $w = Get-Content -LiteralPath $backupFile -Raw | ConvertFrom-Json
        $mode = switch ([string]$w.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } 'Disabled' { 'Disabled' } default { $null } }
        if ($w.Name -and $mode) { Set-Service -Name $w.Name -StartupType $mode -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $backupFile -Force
        Write-Host 'Тип запуска службы Cloudflare WARP возвращён к исходному.' -ForegroundColor Green
    }
    catch { Write-Warning "Не удалось вернуть настройки службы WARP: $_" }
}

function Test-LanNameResolution {
    # Поиск имён в локальной сети (LLMNR, NetBIOS) опирается на ответы на широковещательные
    # и групповые запросы. Брандмауэр пропускает их, только если это разрешено в профиле.
    $bad = Get-NetFirewallProfile -PolicyStore ActiveStore |
        Where-Object { [string]$_.AllowUnicastResponseToMulticast -eq 'False' }
    if ($bad) {
        Write-Warning "В профилях $($bad.Name -join ', ') запрещены ответы на групповые запросы (вероятно, групповой политикой): устройства локальной сети могут не находиться по имени."
    }
}

function Get-SessionUser {
    # Windows при энергосбережении (низкий заряд батареи) откладывает запуск всех задач
    # планировщика, кроме задач «только при вошедшем пользователе». Поэтому фоновые задачи
    # работают от имени того, кто вошёл в систему, с правами администратора.
    # Возвращает имя пользователя, если ярлык запущен от его же имени (обычное «Да» в окне
    # контроля учётных записей). Если права повышены паролем другой учётной записи, её задачи
    # в сеансе пользователя работать не будут — тогда $null, и задачи остаются за SYSTEM.
    if ($TasksAsSystem) { return $null }
    try {
        $me      = [Security.Principal.WindowsIdentity]::GetCurrent()
        $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session")) {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
            if ($o.Sid -eq $me.User.Value) { return $me.Name }
        }
    }
    catch { }
    return $null
}

function New-StartTrigger {
    # Когда запускать задачу «с самого начала»: при входе пользователя или при загрузке системы
    if ($SessionUser) { return (New-ScheduledTaskTrigger -AtLogOn -User $SessionUser) }
    return (New-ScheduledTaskTrigger -AtStartup)
}

function Register-GuardTask([string]$Name, [string]$Arguments, $Triggers, $Settings) {
    if ($SessionUser) {
        # Задача пользователя идёт в его сеансе: обычный powershell.exe показал бы окно консоли.
        # conhost.exe --headless (входит в Windows) запускает его без окна.
        $action    = New-ScheduledTaskAction -Execute $ConHost -Argument ('--headless powershell.exe ' + $Arguments)
        $principal = New-ScheduledTaskPrincipal -UserId $SessionUser -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger $Triggers -Settings $Settings `
            -Principal $principal -Force | Out-Null
    }
    else {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $Arguments
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger $Triggers -Settings $Settings `
            -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force | Out-Null
    }
}

function Stop-GuardTask([string]$Name, [string]$Script, [int]$WaitSec = 0) {
    # Перед перерегистрацией задачи убираем её работающие и стоящие в очереди экземпляры: они
    # запущены с прежними параметрами ярлыка и могли бы отменить новые настройки (например,
    # опустить туннель в сети, которая уже не считается доверенной).
    # Остановка задачи пользователя завершает conhost.exe, а сам powershell.exe может остаться
    # (проверено) — ждём до WaitSec секунд, пока он закончит работу, остаток завершаем.
    Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    $rx = [regex]::Escape((Split-Path -Leaf $Script))
    $find = {
        @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
            Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match $rx })
    }
    for ($i = 0; $i -lt ($WaitSec * 2) -and (& $find).Count; $i++) { Start-Sleep -Milliseconds 500 }
    foreach ($p in (& $find)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Remove-GuardService {
    # Экспериментальная версия запускала фоновые скрипты службой WgLeakGuard. Если она осталась —
    # убираем: иначе скрипты работали бы дважды (и от службы, и от задач).
    $name = 'WgLeakGuard'
    if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { return }
    Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
    [void](Invoke-Native 'sc.exe' @('delete', $name))
    $dir = Join-Path $env:ProgramFiles 'WG-LeakGuard'
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host 'Служба WgLeakGuard (экспериментальная версия) удалена: фоновые скрипты запускают задачи.' -ForegroundColor Green
}

function Register-HostsTask {
    Stop-GuardTask $TaskName $HostsUpdater 10
    $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$HostsUpdater`" -ConfigPath `"$ConfigPath`""
    $triggers = @(
        (New-StartTrigger),
        (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15))
    )
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
    Register-GuardTask $TaskName $arg $triggers $settings
    Write-Host "Задача '$TaskName' активна (при $StartWhen и каждые 15 минут)." -ForegroundColor Green
}

function Register-NetworkTask {
    # Запуск при подключении к любой сети и при запуске/остановке туннеля
    Stop-GuardTask $NetTaskName $NetScript 10
    $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$NetScript`" -ConfigPath `"$ConfigPath`""
    if ($TunnelName)  { $arg += " -TunnelName `"$TunnelName`"" }
    if ($TrustedWifi) { $arg += " -TrustedWifi `"$TrustedWifi`"" }
    if ($Use.WARP)    { $arg += ' -ManageWarp' }
    if ($KeepTunnelOnTrustedWifi) { $arg += ' -KeepTunnelOnTrustedWifi' }
    if ($Use.WSL)     { $arg += ' -ManageWsl' }

    $cls = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler
    $tNet = New-CimInstance -CimClass $cls -ClientOnly
    $tNet.Enabled = $true
    $tNet.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"><Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000 or EventID=10001)]]</Select></Query></QueryList>'
    $triggers = @($tNet)
    if ($TunnelName) {
        $tSvc = New-CimInstance -CimClass $cls -ClientOnly
        $tSvc.Enabled = $true
        $tSvc.Subscription = "<QueryList><Query Id=`"0`" Path=`"System`"><Select Path=`"System`">*[System[Provider[@Name='Service Control Manager'] and (EventID=7036)]] and *[EventData[Data[@Name='param1']='WireGuard Tunnel: $TunnelName']]</Select></Query></QueryList>"
        $triggers += $tSvc
    }

    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -MultipleInstances Queue -ExecutionTimeLimit (New-TimeSpan -Minutes 3)
    Register-GuardTask $NetTaskName $arg $triggers $settings
    Write-Host "Задача '$NetTaskName' активна (при подключении к сети, отключении от неё и запуске туннеля)." -ForegroundColor Green
}

function Register-WatchdogTask {
    # Работает постоянно; перезапускаем, чтобы подхватить новую версию скрипта.
    # Два сторожа перезапускали бы туннель наперегонки — прежний завершаем сразу.
    Stop-GuardTask $DogTaskName $DogScript
    $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$DogScript`" -TunnelName `"$TunnelName`""
    if ($Use.WSL) { $arg += ' -ManageWsl' }
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-GuardTask $DogTaskName $arg (New-StartTrigger) $settings
    Start-ScheduledTask -TaskName $DogTaskName
    Write-Host "Сторож туннеля '$DogTaskName' запущен: при зависании туннель переподключится сам." -ForegroundColor Green
}

function Start-Tunnel {
    $svcName = "WireGuardTunnel`$$TunnelName"
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue

    if ($svc -and $svc.Status -eq 'Running') {
        Write-Host "Туннель $TunnelName уже поднят." -ForegroundColor Green
        return
    }
    if ($Use.WARP -and (Test-Path -LiteralPath $WarpCli)) {
        if ((Invoke-Native $WarpCli @('--accept-tos', 'status')) -match 'Status update:\s*Connect(ed|ing)') {
            [void](Invoke-Native $WarpCli @('--accept-tos', 'disconnect'))
            Write-Host 'Cloudflare WARP отключён на время работы туннеля.' -ForegroundColor Green
        }
    }
    if ($svc) {
        Start-Service -Name $svcName
    }
    else {
        $src = Get-TunnelSource
        if (-not $src) { throw "Туннель '$TunnelName' не найден в клиенте WireGuard. Проверьте имя в -TunnelName." }
        Start-Process -FilePath $WireGuardExe -ArgumentList '/installtunnelservice', "`"$src`"" -Wait
    }

    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 1
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') {
            Write-Host "Туннель $TunnelName поднят." -ForegroundColor Green
            return
        }
    }
    Write-Warning "Туннель $TunnelName не поднялся за 20 секунд. Посмотрите вкладку Log в клиенте WireGuard."
}
# ============================================================================

# 0. Туннель с таким именем должен существовать — проверяем до любых изменений
if ($TunnelName) { Assert-TunnelExists }

$state = $null
if (Test-Path -LiteralPath $StateFile) {
    try { $state = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json }
    catch { throw "Файл состояния повреждён ($StateFile). Запустите отключение защиты, затем снова включение." }
}

# 1. Адреса сервера в hosts. При первом запуске защита ещё выключена и DNS доступен;
#    при повторных запусках это сработает, только если туннель уже поднят.
if ($ConfigPath) {
    Write-Step 'Адреса VPN-сервера'
    & $HostsUpdater -ConfigPath $ConfigPath -AllowTempDns
}

# 2. Защита
Write-Step 'Защита'
if (-not $state) {
    Enable-Protection
}
elseif ($state.Completed -eq $false) {
    # Файлы состояния прежних версий поля Completed не имеют — они считаются завершёнными
    Write-Host 'Прошлое включение защиты не завершилось — довожу до конца.' -ForegroundColor Yellow
    Enable-Protection $state
}
else {
    Write-Host 'Защита уже включена, основные правила не меняю.' -ForegroundColor Yellow
}

Write-Step 'Исключения для программ'
Sync-Integrations

# 2a. Локальная сеть: поиск устройств по имени
Remove-DnsPin
Restore-HostWarpService
Test-LanNameResolution
Set-DnsResolutionPolicy
Set-BrowserDnsPolicy

# 3. Задача обновления hosts
if ($ConfigPath) {
    Write-Step 'Автообновление адресов'
    Remove-GuardService
    $SessionUser = Get-SessionUser
    if ($SessionUser) {
        $StartWhen = 'входе в систему'
        Write-Host "Фоновые задачи работают от имени $SessionUser (пока этот пользователь в системе) — так Windows запускает их и при энергосбережении." -ForegroundColor Green
    }
    else {
        $StartWhen = 'загрузке'
        if ($TasksAsSystem) {
            Write-Host 'Фоновые задачи работают от имени системы (-TasksAsSystem). При энергосбережении Windows (низкий заряд батареи) они не запускаются, пока не подключена зарядка.' -ForegroundColor Yellow
        }
        else {
            Write-Warning 'Ярлык запущен не от имени пользователя, вошедшего в систему, — фоновые задачи будут работать от имени системы. При энергосбережении Windows (низкий заряд батареи) они не запускаются, пока не подключена зарядка.'
        }
    }
    Register-HostsTask
    Register-NetworkTask
    if ($TunnelName) { Register-WatchdogTask }
}

# 3a. Адреса сервера точно должны быть в hosts
if ($ConfigPath -and (Test-Path -LiteralPath $StateFile)) {
    Confirm-EndpointInHosts
}

# 4. Туннель
if ($TunnelName) {
    Write-Step 'Туннель'
    # Ярлык включения поднимает туннель — правило доверенной сети применяется заново:
    # если компьютер в доверенной Wi-Fi, шаг «Сеть» ниже снова опустит туннель
    if (Test-Path -LiteralPath $TrustedTunnelFile) { Remove-Item -LiteralPath $TrustedTunnelFile -Force }
    $needHosts = $EndpointHost -and -not ($EndpointHost -as [System.Net.IPAddress])
    if ($needHosts -and -not (Test-HostsEntry)) {
        Write-Host 'Туннель сейчас не поднимаю: адреса сервера ещё неизвестны. Подключитесь к сети и поднимите туннель (этим же ярлыком или в клиенте WireGuard).' -ForegroundColor Yellow
    }
    else {
        Start-Tunnel
    }
}

# 5. Сразу применяем сетевые настройки: доверенная сеть, WARP, DNS туннеля
if ($ConfigPath) {
    Write-Step 'Сеть'
    $netArgs = @{ ConfigPath = $ConfigPath }
    if ($TunnelName)  { $netArgs.TunnelName  = $TunnelName }
    if ($TrustedWifi) { $netArgs.TrustedWifi = $TrustedWifi }
    if ($Use.WARP)    { $netArgs.ManageWarp  = $true }
    if ($KeepTunnelOnTrustedWifi) { $netArgs.KeepTunnelOnTrustedWifi = $true }
    & $NetScript @netArgs
}
