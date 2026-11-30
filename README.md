# WG-LeakGuard

Защита от утечки реального IP для WireGuard на Windows. Пока защита включена, в интернет
можно выйти только через туннель WireGuard: до поднятия туннеля, во время его
переподключения и при обрывах трафик мимо него не уходит. Локальная сеть, Tailscale,
Radmin VPN, виртуальные машины (VMware, VirtualBox, WSL) и Cloudflare WARP продолжают
работать. В офисной Wi-Fi сети InnoWarsaw защита трафик не ограничивает.

## Установка

1. Скопируйте в `C:\Scripts`:
   - `scripts\Enable-WgLeakGuard.ps1` → переименуйте в `enable-vpn-shield.ps1`
   - `scripts\Disable-WgLeakGuard.ps1` → переименуйте в `disable-vpn-shield.ps1`
   - `scripts\Update-WgEndpointHosts.ps1`, `scripts\WgLeakGuard-OnNetwork.ps1`,
     `scripts\WgLeakGuard-Watchdog.ps1` — **без переименования**
   - свой конфиг WireGuard как `C:\Scripts\InnoWarsaw.conf`
2. В клиенте WireGuard: «Изменить» туннель → снимите галку «Block untunneled traffic
   (kill-switch)», в секцию `[Peer]` добавьте `PersistentKeepalive = 25`.
3. Создайте ярлык на рабочем столе. Поле «Объект»:
   ```
   powershell.exe -NoExit -ExecutionPolicy Bypass -File "C:\Scripts\enable-vpn-shield.ps1" -ConfigPath "C:\Scripts\InnoWarsaw.conf" -TunnelName InnoWarsaw
   ```
   «Дополнительно» → «Запуск от имени администратора».
4. Второй ярлык для отключения:
   ```
   powershell.exe -NoExit -ExecutionPolicy Bypass -File "C:\Scripts\disable-vpn-shield.ps1"
   ```
   тоже от имени администратора.
5. Первый раз запустите ярлык включения **при работающем интернете**.

## Использование

- **Ярлык включения** включает защиту и поднимает туннель. Нажимать можно в любой момент
  повторно — например, просто чтобы поднять туннель.
- Защита сохраняется после перезагрузки, пока не нажат ярлык отключения.
- Туннель можно опускать и поднимать как обычно, кнопками в клиенте WireGuard.
- **Ярлык отключения** возвращает все настройки Windows как было. Туннель не опускает.

## Обновление

Замените файлы в `C:\Scripts` (с теми же именами, что при установке) и нажмите ярлык
включения. Если в описании обновления сказано, что меняются основные правила, сначала
нажмите ярлык отключения, затем включения.

## Параметры ярлыка включения

| Параметр | Назначение |
|---|---|
| `-ConfigPath` | Путь к конфигу WireGuard (обязательный) |
| `-TunnelName` | Имя туннеля в клиенте WireGuard — чтобы скрипт сам его поднимал и включил сторожа |
| `-Skip Tailscale,WSL` | Не делать исключения для перечисленных программ (`Tailscale`, `Radmin`, `VMware`, `VirtualBox`, `WSL`, `WARP`) |
| `-TrustedWifi "Сеть1,Сеть2"` | Доверенные Wi-Fi сети (по умолчанию `InnoWarsaw`; `""` — нет) |
| `-AllowPublicDns` | Разрешить DNS-запросы мимо туннеля (ослабляет защиту, обычно не нужно) |

## Если что-то не работает

- Журналы: `C:\ProgramData\WG-LeakGuard\watchdog.log` и `network-events.log`.
- Проверка DNS: `powershell -ExecutionPolicy Bypass -File C:\Scripts\Test-WgDns.ps1 -Minutes 15`
  (из папки `tools`).
- Монитор обрывов на рабочий день: `tools\Watch-WgTunnel.ps1 -Hours 8`, в конце — ZIP для отправки.

## Что важно знать

- При опущенном туннеле Tailscale, Radmin, WARP и виртуальные машины выходят в интернет
  напрямую: их серверы и собеседники видят ваш реальный IP.
- В Chrome и Edge появится «Управляется вашей организацией» — это политика DNS защиты.
- Режим сети «мост» в виртуальных машинах обходит защиту — используйте NAT.
