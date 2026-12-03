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
Поле `Completed` в `state.json` = `false`, пока первое включение не дошло до конца
(файл пишется до изменения брандмауэра — чтобы откат всегда знал исходные настройки).
Файлы прежних версий без этого поля считаются завершёнными. `state.json` пишется через
временный файл (`state.json.tmp` → переименование).

## Enable-WgLeakGuard.ps1 — порядок шагов

1. **Проверки и автообнаружение программ** (`$Found`/`$Use`): Tailscale
   (`tailscaled.exe`), Radmin (`RvControlSvc.exe`), VMware (`vmnat.exe` в SysWOW64/System32),
   VirtualBox (`VirtualBoxVM.exe`, `VBoxNetNAT.exe`, `VirtualBox.exe`), WSL (наличие
   cmdlet'ов брандмауэра Hyper-V и VMCreator `{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}`),
   WARP (`warp-svc.exe`). `-Skip` исключает.
2. **Разбор конфига** (`-ConfigPath`): `Address` (адреса туннеля), `Endpoint` (имя и
   порт сервера), `ListenPort`, `DNS`. Альтернатива — ручной набор `-TunnelAddress`.
3. **Шаг 0 — туннель существует** (`Assert-TunnelExists`, только с `-TunnelName`): служба
   `WireGuardTunnel$<имя>`, или `<имя>.conf.dpapi` в клиенте, или `-ConfigPath` с тем же
   именем. Иначе — ошибка со списком туннелей клиента **до любых изменений** (с неверным
   именем пользователь остался бы под блокировкой без туннеля).
4. **Шаг 1 — адреса сервера:** `Update-WgEndpointHosts.ps1 -AllowTempDns`.
5. **Шаг 2 — защита:** нет `state.json` → `Enable-Protection`; есть с `Completed = false`
   → `Enable-Protection` по сохранённому состоянию (исходные настройки заново не снимаются,
   основные правила пересоздаются, выключаются только ещё существующие правила из
   `DisabledRules`); иначе — «защита уже включена».
6. **Интеграции:** `Sync-Integrations` — пересоздаёт правила программ при каждом запуске.
7. **DNS и LAN:** `Remove-DnsPin` (удаляет старое NRPT), `Restore-HostWarpService`
   (миграция со старой версии), `Test-LanNameResolution` (предупреждение, если GPO
   запрещает unicast-ответы на multicast), `Set-DnsResolutionPolicy`,
   `Set-BrowserDnsPolicy`. Бэкап `browser-policy.json` читается с разворачиванием
   вложенности (см. ниже) и сохраняется плоским JSON-массивом.
8. **Задачи:** `Register-HostsTask`, `Register-NetworkTask`, `Register-WatchdogTask`
   (последняя — только с `-TunnelName`).
9. **Проверка hosts** (`Confirm-EndpointInHosts`) — предупреждение, если адресов нет.
10. **Туннель:** `Start-Tunnel` — если адреса сервера известны. Перед стартом отключает
   WARP (`warp-cli` через `Invoke-Native`: при `ErrorActionPreference = Stop` вывод в stderr
   иначе стал бы исключением). Запускает импортированный в GUI туннель:
   `wireguard.exe /installtunnelservice "C:\Program Files\WireGuard\Data\Configurations\<имя>.conf.dpapi"`
   (или `Start-Service`, если служба уже есть).
11. **Сеть:** сразу выполняет `WgLeakGuard-OnNetwork.ps1` с теми же параметрами.

**`browser-policy.json` и PowerShell 5.1.** `@(Get-Content … | ConvertFrom-Json)` в 5.1
оборачивает JSON-массив в массив из одного элемента; прежние версии из-за этого сохраняли
бэкап вложенным (`{"value":[…],"Count":N}`), а с третьего запуска — уже значение `0`,
поставленное самой защитой. `Read-BrowserPolicyBackup` (в Enable и Disable) разворачивает
вложения, первая запись по ключу считается исходной; если файл был повреждён, запись
«существовало, значение 0» считается «значения не было».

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
| `WG-LeakGuard-TempDNS-UDP/TCP` | Update-WgEndpointHosts | svchost/Dnscache, порт 53 — существует секунды. Остаток прерванного запуска удаляется при следующем запуске |

## Update-WgEndpointHosts.ps1

Порядок получения адресов сервера (`Endpoint` из конфига; если там IP — ничего не делает):
1. `Resolve-DnsName -NoHostsFile -DnsOnly`, 3 попытки.
2. Кэш `endpoint-cache.json` (если DNS недоступен и блока в hosts нет).
3. С `-AllowTempDns`: временные правила `TempDNS` → резолв → удаление правил.

Удачные адреса → кэш. Адреса сортируются (DNS отдаёт их в случайном порядке — без
сортировки hosts переписывался при каждом запуске). Блок в hosts между маркерами
`# >>> WG-LeakGuard endpoint` / `# <<< WG-LeakGuard endpoint`, запись ASCII (до 10 попыток,
если файл занят) и `ipconfig /flushdns` — только если текст изменился. `-Remove` удаляет
блок (кэш остаётся — нужен для старта без сети); если блока нет, файл не трогается.

Очередь: скрипт запускают задача endpoint, OnNetwork и Enable, иногда одновременно. Весь
запуск выполняется под блокировкой `hosts.lock` (файл в каталоге состояния, открытый без
общего доступа; ожидание до 30 с, затем работа без блокировки). Блокировка снимается и при
аварийном завершении процесса. В начале каждого обновления удаляются оставшиеся правила
`TempDNS`.

## WgLeakGuard-OnNetwork.ps1

Триггеры задачи `WG-LeakGuard network`:
- `Microsoft-Windows-NetworkProfile/Operational` EventID 10000 (подключение), 10001 (отключение);
- `System`, Service Control Manager EventID 7036 с `param1 = 'WireGuard Tunnel: <имя>'`
  (старт/стоп туннеля).
Настройки: `MultipleInstances Queue`, лимит 3 мин. Аргументы: `-ConfigPath`,
`-TunnelName`, `-TrustedWifi "<сети через запятую>"`, `-ManageWarp`, `-KeepTunnelOnTrustedWifi`.

Шаги (после паузы 3 с):
1. **Доверенная сеть:** Wi-Fi адаптеры (`PhysicalMediaType` 802.11 / `NdisPhysicalMedium 9`),
   их сетевые профили. Совпадение: имя профиля `^<сеть>( \d+)?$` или SSID из
   `netsh wlan show interfaces` (если Wi-Fi подключение одно). Есть совпадение →
   правило `TrustedWifi` с адресами этого адаптера; нет → удалить правило.
1a. **Туннель в доверенной сети** (если не `-KeepTunnelOnTrustedWifi`). Метка
   `trusted-tunnel.json`: `Tunnel`, `Since`, `WasUp` (был ли поднят при входе), `UserRaised`,
   `Addresses` (все адреса, полученные в доверенной сети за этот заход).
   - Вход (доверенная сеть есть, метки нет): туннель поднят → `wireguard.exe
     /uninstalltunnelservice` (как Deactivate; служба удаляется, поэтому не поднимется и после
     перезагрузки) → метка. Не удалось опустить → метка не пишется, повтор на следующем событии.
   - Всё ещё в доверенной сети (метка есть): туннель **не трогается** — поднятый вручную
     (Activate) остаётся, отмечается `UserRaised`; новые адреса дописываются.
   - Уход: доверенной сети нет **и** у физического адаптера (`Get-NetAdapter -Physical`, Up,
     маршрут `0.0.0.0/0`) есть IPv4-адрес, которого нет в `Addresses`. Обрыв Wi-Fi (сети нет) и
     переподключение к той же сети, пока Windows её определяет (`Identifying…`, тот же адрес),
     уходом не считаются. При уходе метка удаляется; `WasUp` и туннель опущен → `Start-Service`
     или `/installtunnelservice <имя>.conf.dpapi` (как Activate), ожидание до 20 с.
   - Enable удаляет метку перед подъёмом туннеля: правило применяется заново (в доверенной сети
     шаг «Сеть» снова опустит туннель). Сторож при метке и отсутствии службы туннель не поднимает.
   - Причина: из части офисной сети туннель не соединяется (ответы сервера не доходят), а внешний
     адрес офиса и так совпадает с выходом VPN — туннель там ничего не даёт.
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

Туннель, опущенный задачей смены сети в доверенной Wi-Fi (`trusted-tunnel.json`), сторож не
поднимает, даже если в этот момент восстанавливал его после сбоя перезапуска.

Цикл раз в 1 с, пока есть `state.json` и служба туннеля работает:
- **Живость:** параллельный ping `1.1.1.1`, `8.8.8.8` и шлюза физического подключения
  (900 мс) ИЛИ прирост RX ≥ 2 КБ (`wg.exe show <имя> dump`). `FailChecks=3` подряд без
  живости → «завис». Шлюз (`Get-NetRoute 0.0.0.0/0`, не туннель) обновляется раз в 10 с
  и на каждой неудачной проверке.
- **Деградация:** раз в 2 с сырой UDP DNS-запрос `www.google.com A` к первому DNS туннеля
  (адрес кэшируется на 60 с), таймаут 1500 мс. `DnsFailChecks=3` подряд → «теряет пакеты».
- **Перебой сети** = нет маршрута через физическое подключение, или не ответил шлюз,
  который раньше отвечал (шлюз, ни разу не ответивший на ping, сигналом не считается —
  некоторые роутеры ping не отвечают). Во время перебоя не перезапускаем («дело в сети»),
  и ещё `NetSettleSec=5` с после него (даём сети подняться). Нет маршрута — ждём сколько
  угодно; маршрут есть, но шлюз молчит дольше `GwSilentMaxSec=30` с — перезапускаем всё
  равно (точки доступа на телефоне и некоторые роутеры периодически не отвечают на ping).
- **Отсрочки:** `StartupGraceSec=45` после запуска сторожа (Enable поднимает туннель уже
  после регистрации задачи); `WakeGraceSec=60`, если цикл не выполнялся >10 с (сон).
- **Перезапуск:** остановка службы и ожидание `Stopped` (до 20 с), запуск и ожидание
  `Running` (до 20 с; если служба снова `Stopped` — запуск сорвался). Пауза после: 15 с,
  удваивается до 120 с. Счётчик пауз сбрасывается, если `StableResetSec=60` с не было
  ни зависания, ни потери пакетов (одиночные потерянные проверки не в счёт). Так туннель,
  умирающий через 10–20 с после каждого перезапуска, перезапускается всё реже, а новое
  зависание после минут нормальной работы лечится сразу. Строка «Туннель перезапущен»
  содержит текущую паузу.
- **Сбой перезапуска:** сторож запоминает, что службу остановил он, и поднимает туннель
  снова: через 5, 15, 30, 60 с и дальше раз в минуту, пока есть `state.json`. Попытки 1–2 —
  запуск службы; с 3-й — переустановка службы, как кнопка Activate в клиенте:
  `wireguard.exe /uninstalltunnelservice <имя>` + `/installtunnelservice <имя>.conf.dpapi`.
  Если служба исчезла не из-за сторожа (туннель выключили в клиенте) — попытки прекращаются.
  (Раньше в этой ситуации сторож считал туннель «опущенным вручную»: перерывы 6–11 ч.)
- Туннель опущен пользователем → не вмешивается.

Журнал: `C:\ProgramData\WG-LeakGuard\watchdog.log`. Строка перезапуска содержит причину,
адрес сервера, состояние шлюза и время с последнего перебоя Wi-Fi; раз в час — строка
«Сторож работает» с числом перезапусков за час. Адрес туннеля при перезапуске не
меняется — TCP-соединения переживают паузу.

## Disable-WgLeakGuard.ps1 — порядок отката

Каждый шаг выполняется в своём `try` (`Invoke-Step`): ошибка одного шага не прерывает
остальные, в конце — список проблем и аварийная команда
`Set-NetFirewallProfile -All -DefaultOutboundAction Allow`. Резервная копия удаляется только
после успешного отката своего шага, поэтому повторный запуск доделывает оставшееся.

1. Задачи планировщика (все три) — первыми, чтобы фоновые скрипты не вмешивались в откат.
2. Профили брандмауэра из `state.json`, удаление группы правил, включение ранее выключенных
   правил (если ещё существуют), удаление `state.json`. Нет или повреждён `state.json` →
   удаление группы и `DefaultOutboundAction Allow`.
3. Правила Hyper-V `WG-LeakGuard-*`.
4. `DisableSmartNameResolution` из `dns-policy.json`.
5. Политики браузеров из `browser-policy.json` (`Read-BrowserPolicyBackup`).
6. Служба WARP из `warp.json` и NRPT-правила с комментарием `WG-LeakGuard` (наследие).
7. Блок в hosts (`Update-WgEndpointHosts.ps1 -Remove`). Кэш адресов остаётся.

Туннель Disable **не** опускает.
