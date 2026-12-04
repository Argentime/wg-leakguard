# Реестр изменений системы

Всё, что скрипты меняют в Windows, и как это откатывается. При добавлении нового изменения —
дописать сюда и в `Disable-WgLeakGuard.ps1`.

Каталог состояния: `C:\ProgramData\WG-LeakGuard\`.

| Изменение | Кто | Резервная копия | Откат |
|---|---|---|---|
| `DefaultOutboundAction Block`, `Enabled True` во всех профилях | Enable (первое включение) | `state.json` → `Profiles` | Disable |
| Выключение чужих исходящих allow-правил (PersistentStore) | Enable (первое включение) | `state.json` → `DisabledRules` (Name) | Disable включает те, что ещё существуют |
| Правила `Group 'WG-LeakGuard'` | Enable, OnNetwork, Update-hosts | — | Disable удаляет группу |
| Правило Hyper-V `WG-LeakGuard-WSL-Out` | Enable | — | Disable по префиксу имени |
| Блок в `C:\Windows\System32\drivers\etc\hosts` | Update-hosts | — | Disable (`-Remove`) |
| `endpoint-cache.json` (последние IP сервера) | Update-hosts | — | **Не удаляется намеренно** (старт без сети) |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution = 1` | Enable | `dns-policy.json` | Disable (значение или удаление; пустой ключ удаляется) |
| `HKLM\SOFTWARE\Policies\{Google\Chrome, Microsoft\Edge, BraveSoftware\Brave}\BuiltInDnsClientEnabled = 0` (только установленные, по App Paths) | Enable | `browser-policy.json` | Disable |
| Служба `WgLeakGuard` (автозапуск, LocalSystem, перезапуск при сбое и ошибке через 60 с) | Enable (при каждом запуске перезапускает; exe пересобирает, если изменился исходник) | — | Disable (stop + `sc.exe delete`) |
| Каталог `C:\Program Files\WG-LeakGuard\` (`WgLeakGuardService.exe`, `WgLeakGuard-Service.cs` — копия исходника для сравнения, `service.conf`) | Enable | — | Disable удаляет каталог |
| Задачи `WG-LeakGuard endpoint`, `network`, `watchdog` — только если службу установить не удалось (и у прежних версий) | Enable | — | Enable удаляет при установке службы; Disable (stop + unregister) |
| Метрика интерфейса туннеля = 1, прочих (<10) = 10 | OnNetwork | — | **Не откатывается** (безвредно, программы восстанавливают сами) |
| DNS-серверы адаптера туннеля переприменяются теми же значениями | OnNetwork | — | Не требуется |
| Профили брандмауэра `LogBlocked`, `LogMaxSizeKilobytes` | tools/Watch-WgTunnel (на время работы) | в памяти | Сам монитор в `finally` |
| Служба туннеля `WireGuardTunnel$<имя>` установлена/запущена | Enable | — | Не опускается (пользователь сам) |
| Служба туннеля переустановлена (`/uninstalltunnelservice` + `/installtunnelservice` из конфигурации клиента) после сбоя перезапуска | Watchdog | конфигурация в клиенте WireGuard | Не требуется (то же, что Activate в клиенте) |
| `hosts.lock` (пустой файл-очередь для записи hosts), `state.json.tmp` (мгновение при записи) | Update-hosts, Enable | — | Остаются в каталоге состояния, безвредны |
| `warp-cli disconnect` при поднятом туннеле | OnNetwork, Enable | — | Пользователь включает WARP вручную |
| Служба туннеля удаляется (`/uninstalltunnelservice`, как Deactivate) при входе в доверенную Wi-Fi | OnNetwork | `trusted-tunnel.json` (`WasUp`, адреса доверенной сети) | OnNetwork ставит службу обратно (`Start-Service` / `/installtunnelservice` из конфигурации клиента) при уходе из доверенной сети, если туннель был поднят до входа. Disable удаляет метку и **не поднимает** туннель (в доверенной сети он может не работать) — подсказывает нажать Activate |
| `trusted-tunnel.json` (+ `.tmp` на мгновение записи) | OnNetwork | — | Удаляется OnNetwork при уходе из доверенной сети, Enable перед подъёмом туннеля, Disable |

## Наследие старых версий (только удаляется/восстанавливается)

| Что | Где обрабатывается |
|---|---|
| NRPT-правило `.` → DNS туннеля, `Comment 'WG-LeakGuard'` | Enable (`Remove-DnsPin`), Disable |
| `warp.json`: старые версии останавливали службу WARP и ставили ручной запуск | Enable (`Restore-HostWarpService` возвращает тип запуска), Disable |
| Правило `WG-LeakGuard-Client` по программе `wireguard.exe` | Пересоздаётся по портам только при Disable → Enable |
| Вложенный (повреждённый) `browser-policy.json` версий до 01.12.2026 | Enable и Disable разворачивают; Enable пересохраняет плоским |

## Логи

- `network-events.log` — OnNetwork (обрезка до 2000 строк при >1 МБ)
- `watchdog.log` — сторож (то же)
- `service.log` — служба: запуски скриптов, коды выхода, ошибки (то же)
- `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` — только когда включено логирование
