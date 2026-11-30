# Архитектура

## Общая схема

```
Ярлык включения ──► Enable-WgLeakGuard.ps1 ──┬─► Update-WgEndpointHosts.ps1 (адреса сервера → hosts)
                                             ├─► правила брандмауэра (основные + интеграции)
                                             ├─► политики DNS (Windows, браузеры)
                                             ├─► задачи планировщика:
                                             │     WG-LeakGuard endpoint ─► Update-WgEndpointHosts.ps1 (каждые 15 мин, при загрузке)
                                             │     WG-LeakGuard network  ─► WgLeakGuard-OnNetwork.ps1 (события сети и туннеля)
                                             │     WG-LeakGuard watchdog ─► WgLeakGuard-Watchdog.ps1 (постоянно, с загрузки)
                                             ├─► поднимает туннель (служба WireGuardTunnel$<имя>)
                                             └─► сразу запускает WgLeakGuard-OnNetwork.ps1

Ярлык отключения ─► Disable-WgLeakGuard.ps1 ─► откат всего по файлам в C:\ProgramData\WG-LeakGuard
```

Состояние защиты определяется наличием `C:\ProgramData\WG-LeakGuard\state.json`.
Фоновые скрипты при его отсутствии ничего не делают (сторож завершается).

## Enable-WgLeakGuard.ps1 — порядок шагов

1. **Проверки и автообнаружение программ** (`$Found`/`$Use`): Tailscale
   (`tailscaled.exe`), Radmin (`RvControlSvc.exe`), VMware (`vmnat.exe` в SysWOW64/System32),
   VirtualBox (`VirtualBoxVM.exe`, `VBoxNetNAT.exe`, `VirtualBox.exe`), WSL (наличие
   cmdlet'ов брандмауэра Hyper-V и VMCreator `{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}`),
   WARP (`warp-svc.exe`). `-Skip` исключает.
2. **Разбор конфига** (`-ConfigPath`): `Address` (адреса туннеля), `Endpoint` (имя и
   порт сервера), `ListenPort`, `DNS`. Альтернатива — ручной набор `-TunnelAddress`.
3. **Шаг 1 — адреса сервера:** `Update-WgEndpointHosts.ps1 -AllowTempDns`.
4. **Шаг 2 — защита** (только если нет `state.json`): `Enable-Protection`.
5. **Интеграции:** `Sync-Integrations` — пересоздаёт правила программ при каждом запуске.
6. **DNS и LAN:** `Remove-DnsPin` (удаляет старое NRPT), `Restore-HostWarpService`
   (миграция со старой версии), `Test-LanNameResolution` (предупреждение, если GPO
   запрещает unicast-ответы на multicast), `Set-DnsResolutionPolicy`,
   `Set-BrowserDnsPolicy`.
7. **Задачи:** `Register-HostsTask`, `Register-NetworkTask`, `Register-WatchdogTask`
   (последняя — только с `-TunnelName`).
8. **Проверка hosts** (`Confirm-EndpointInHosts`) — предупреждение, если адресов нет.
9. **Туннель:** `Start-Tunnel` — если адреса сервера известны. Перед стартом отключает
   WARP. Запускает импортированный в GUI туннель:
   `wireguard.exe /installtunnelservice "C:\Program Files\WireGuard\Data\Configurations\<имя>.conf.dpapi"`
   (или `Start-Service`, если служба уже есть).
10. **Сеть:** сразу выполняет `WgLeakGuard-OnNetwork.ps1` с теми же параметрами.

## Основные правила брандмауэра (создаются при первом включении)

Все — `Group 'WG-LeakGuard'`, профиль Any.

| Name | Направление | Условие | Зачем |
|---|---|---|---|
| `WG-LeakGuard-LAN` | Out | RemoteAddress: 10/8, 172.16/12, 192.168/16, 169.254/16, 224/4, 255.255.255.255, fe80::/10, fc00::/7, ff00::/8 | Локальная сеть, DHCP, multicast, LLMNR, mDNS, NetBIOS |
| `WG-LeakGuard-Tunnel` | Out | LocalAddress = адреса туннеля (`Address`) | Весь трафик внутри туннеля |
| `WG-LeakGuard-Client` | Out | UDP, RemotePort = порт Endpoint (+LocalPort = ListenPort, если задан) | Пакеты WireGuard к серверу |
| `WG-LeakGuard-Client-In` | In | UDP, RemotePort = порт Endpoint (+LocalPort) | Пакеты сервера, даже если состояние потока истекло |
| `WG-LeakGuard-DNS-*` | Out | только с `-AllowPublicDns` | DNS на любые адреса (ослабление) |

Плюс: `DefaultOutboundAction Block` во всех профилях, брандмауэр включён, все чужие
исходящие allow-правила из PersistentStore выключены (список — в `state.json`).
Правила по портам, а не по программе: WireGuardNT отправляет пакеты из драйвера ядра, и
условие `-Program wireguard.exe` для них срабатывает ненадёжно (входящие пакеты сервера
отбрасывались, что приводило к 3-минутным зависаниям туннеля).

## Правила интеграций (пересоздаются при каждом запуске Enable)

| Name | Условие |
|---|---|
| `WG-LeakGuard-Tailscale-Client` | Program `tailscaled.exe` |
| `WG-LeakGuard-Tailscale-Net` | Local И Remote в `100.64.0.0/10`, `fd7a:115c:a1e0::/48` |
| `WG-LeakGuard-Radmin-RvControlSvc`, `-Radmin-RadminVPN` | Program |
| `WG-LeakGuard-Radmin-Net` | Local И Remote в `26.0.0.0/8`, `fdfd::/16` |
| `WG-LeakGuard-VMware-NAT` | Program `vmnat.exe` |
| `WG-LeakGuard-VBox-<exe>` | Program процессов VirtualBox |
| `WG-LeakGuard-WARP-Service` | Program `warp-svc.exe` |
| `WG-LeakGuard-WARP-Tunnel` | InterfaceAlias адаптера с описанием `*Cloudflare WARP*` (если найден) |
| `WG-LeakGuard-WSL-Out` (Hyper-V rule) | `New-NetFirewallHyperVRule`, Outbound Allow для VMCreator WSL |

Двойное условие Local И Remote для сетей Tailscale/Radmin — защита от провайдеров,
выдающих адреса из тех же диапазонов (CGNAT `100.64/10`).

## Динамические правила

| Name | Кто создаёт | Условие |
|---|---|---|
| `WG-LeakGuard-TrustedWifi` | OnNetwork | LocalAddress = адреса Wi-Fi адаптера в доверенной сети. Удаляется при уходе из сети |
| `WG-LeakGuard-TempDNS-UDP/TCP` | Update-WgEndpointHosts | svchost/Dnscache, порт 53 — существует секунды |

## Update-WgEndpointHosts.ps1

Порядок получения адресов сервера (`Endpoint` из конфига; если там IP — ничего не делает):
1. `Resolve-DnsName -NoHostsFile -DnsOnly`, 3 попытки.
2. Кэш `endpoint-cache.json` (если DNS недоступен и блока в hosts нет).
3. С `-AllowTempDns`: временные правила `TempDNS` → резолв → удаление правил.

Удачные адреса → кэш. Блок в hosts между маркерами
`# >>> WG-LeakGuard endpoint` / `# <<< WG-LeakGuard endpoint`, запись ASCII,
`ipconfig /flushdns`. `-Remove` удаляет блок (кэш остаётся — нужен для старта без сети).

## WgLeakGuard-OnNetwork.ps1

Триггеры задачи `WG-LeakGuard network`:
- `Microsoft-Windows-NetworkProfile/Operational` EventID 10000 (подключение), 10001 (отключение);
- `System`, Service Control Manager EventID 7036 с `param1 = 'WireGuard Tunnel: <имя>'`
  (старт/стоп туннеля).
Настройки: `MultipleInstances Queue`, лимит 3 мин. Аргументы: `-ConfigPath`,
`-TunnelName`, `-TrustedWifi "<сети через запятую>"`, `-ManageWarp`.

Шаги (после паузы 3 с):
1. **Доверенная сеть:** Wi-Fi адаптеры (`PhysicalMediaType` 802.11 / `NdisPhysicalMedium 9`),
   их сетевые профили. Совпадение: имя профиля `^<сеть>( \d+)?$` или SSID из
   `netsh wlan show interfaces` (если Wi-Fi подключение одно). Есть совпадение →
   правило `TrustedWifi` с адресами этого адаптера; нет → удалить правило.
2. **WARP** (`-ManageWarp`): туннель поднят и WARP подключён → `warp-cli --accept-tos disconnect`.
3. **hosts:** `Update-WgEndpointHosts.ps1 -AllowTempDns`.
4. Туннель опущен → `Clear-DnsClientCache`, выход.
5. Туннель поднят → метрика туннеля 1, все прочие подключённые интерфейсы с метрикой <10
   → 10; повторное применение DNS-серверов туннеля (`Set-DnsClientServerAddress` теми же
   адресами — сбрасывает «недоступность» серверов); до 6 попыток `Clear-DnsClientCache` +
   тестовый резолв с паузой 5 с.

Журнал: `C:\ProgramData\WG-LeakGuard\network-events.log`.

## WgLeakGuard-Watchdog.ps1

Задача `WG-LeakGuard watchdog`: AtStartup, SYSTEM, без лимита времени, перезапуск задачи
при сбое, `IgnoreNew`. Enable останавливает и запускает её заново (подхват новой версии).

Цикл раз в 1 с, пока есть `state.json` и служба туннеля работает:
- **Живость:** параллельный ping `1.1.1.1`, `8.8.8.8` (900 мс) ИЛИ прирост RX ≥ 2 КБ
  (`wg.exe show <имя> dump`). `FailChecks=3` подряд без живости → «завис».
- **Деградация:** раз в 2 с сырой UDP DNS-запрос `www.google.com A` к первому DNS туннеля,
  таймаут 1500 мс. `DnsFailChecks=3` подряд → «теряет пакеты».
- Перед перезапуском: ping шлюза физического подключения. Не отвечает → проблема в
  Wi-Fi, не перезапускаем.
- Перезапуск: `Restart-Service WireGuardTunnel$<имя> -Force`. Пауза после: 15 с, затем
  удваивается до 300 с, пока проблема не уйдёт.
- Туннель опущен пользователем → не вмешивается.

Журнал: `C:\ProgramData\WG-LeakGuard\watchdog.log`. Адрес туннеля при перезапуске не
меняется — TCP-соединения переживают паузу.

## Disable-WgLeakGuard.ps1 — порядок отката

1. Профили брандмауэра из `state.json`, удаление группы правил, включение ранее выключенных
   правил (если ещё существуют), удаление `state.json`.
2. Правила Hyper-V `WG-LeakGuard-*`.
3. `DisableSmartNameResolution` из `dns-policy.json`.
4. Служба WARP из `warp.json` (наследие старой версии).
5. Политики браузеров из `browser-policy.json`.
6. NRPT-правила с комментарием `WG-LeakGuard` (наследие).
7. Задачи планировщика (все три).
8. Блок в hosts (`Update-WgEndpointHosts.ps1 -Remove`). Кэш адресов остаётся.

Туннель Disable **не** опускает.
