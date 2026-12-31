# ZapretManager

Современный графический менеджер для **Zapret 2.0.0** (`winws2.exe`) и **TG WS Proxy** от Flowseal под Windows 10/11 на Python + PySide6.

## Возможности
- **Управление службой Zapret 2.0.0 без консоли:** установка/переустановка любой из 24 стратегий `.bat`, перезапуск, мягкая **Пауза (для VPN)** / возобновление и полное удаление.
- **Автоподбор лучшей стратегии прямо в GUI:** быстрая (топ-10) или полная (все 24) проверка стратегий с реальными замерами доступности и задержки.
- **Все настройки Zapret 2.0.0:** `YouTube WS` (`ws-disorder` / `ws-disorder2` / `ws-fake`), `IPSet Filter` (`none` / `loaded` / `any`), `Game Filter` (TCP/UDP и свои диапазоны портов), замена активных `.bin`-фейков.
- **Умные списки и сканер браузеров:** редактирование `list-exclude-user.txt`, `list-general-user.txt`, `ipset-exclude-user.txt` и анализ истории Chrome / Edge / Comet / Firefox для добавления российских доменов в исключения.
- **TG WS Proxy (Telegram Desktop):** запуск/остановка/перезапуск, подключение Telegram в 1 клик (`tg://proxy`), KPI-плитки статистики из `proxy.log`, маскировка Secret, сворачиваемые расширенные настройки, редактор `config.json` с пресетами `DC → IP` и автообновление `TgWsProxy_windows.exe` с GitHub.
- **Диагностика, 1-клик DoH и отчёт:** проверка конфликтующих служб, драйверов и NTFS ACL каталога службы (`bin\\`/`lua\\`), включение системного шифрованного DNS (Cloudflare / AdGuard DNS / Quad9 / Google DoH) на Windows 11, сбор локального сетевого журнала (`network-diagnostics.jsonl`), быстрый тест сайтов, автообновление Zapret, TG Proxy и самого **ZapretManager** с доверенных доменов GitHub (и проверкой `SHA256SUMS.txt` для самообновления), безопасный фильтр записей `hosts` и кнопка копирования обезличенного отчёта о проблеме.
- **VPN-модуль, AdGuard DNS, темы и языки (`v3.0.0`):** поддержка **VLESS / Hysteria / Hysteria2 / WireGuard** (ядро `sing-box` с загрузкой прямо с официального GitHub с проверкой SHA-256), **AmneziaWG** и **OpenVPN**; режимы маршрутизации («Весь трафик», «Гибрид · Zapret + VPN», «Только мой список»), исключения по запущенным приложениям (`.exe`), доменам и подсетям, встроенный AdGuard DNS (DoH), 4 цветовые темы и 3 языка интерфейса (RU / EN / TT).
- **Новое в `v3.2.0` (NetZapret-вдохновлённые функции):**
  - **Пошаговая диагностика 36 КБ и «Сайт не открывается?»:** детектор зависаний ТСПУ (DNS → TCP → TLS → 36 КБ → HTTP → QUIC), проверка конфликтов списков/`hosts`/VPN, Cloudflare DoH и фиксы в 1 клик.
  - **Здоровье WinDivert и мягкая пауза:** контроль зависаний драйвера в `STOP_PENDING` без лишней выгрузки при паузе или перезапуске.
  - **TG Proxy по Wi-Fi (LAN) + QR-код:** встроенный ISO-18004 QR-генератор, автонастройка правила Брандмауэра Windows и автоопределение движка (`TgWsProxy` / `tg-ws-proxy-rs`).
  - **VPN Pro:** импорт `VMess` / `Trojan` / `Shadowsocks` / `TUIC` / `Clash-YAML` / `sing-box JSON` / base64 / `WG`/`AWG`, Split-DNS, AdBlock DNS (`AdGuard`, `OISD`, `HaGeZi`) с белым списком, Kill Switch с аварийным сбросом, **Cloudflare WARP** в 1 клик, замер задержек узлов и бесшовное переключение.
  - **Панель ожидающих изменений:** накопление правок стратегии, YouTube WS, IPSet и Game Filter с применением за один перезапуск службы.
  - **Онлайн-установщик `ZapretManager-Setup.exe`:** компактный нативный загрузчик под Windows (.NET Framework).
- **Упрощённый интерфейс без дублей (`v3.3.0`):** единый диалог «Автоподбор» (включая консольный тест Flowseal / DPI 16–20), единая кнопка «Проверить все обновления» (ZapretManager + Zapret 2.0 + TG Proxy), единый переключатель блокировки рекламы (фильтры `sing-box` или сервер AdGuard DNS), режим «Авто · только недоступные сайты» внутри выбора маршрутизации и применение всех правок «Настроек 2.0» через нижнюю панель `Применить / Откатить`.
- **Трей 2.0, тихий Watchdog и профили сетей (`v3.4.0`):** управление VPN и быстрая смена топ-5 узлов по пингу прямо из трея, мастер TG Proxy по Wi-Fi с живой самопроверкой и 1-клик включением, фоновый Watchdog падений служб / сбоев YouTube и Discord с подсказкой следующей стратегии из истории, а также автопривязка стратегии Zapret к текущей Wi-Fi / LAN-сети.
- **YouTube / Zapret по Wi-Fi (`v3.5.0`):** встроенный лёгкий HTTP/HTTPS (`CONNECT`) + `proxy.pac` сервер на чистом `asyncio` (режимы «Только YouTube и списки Zapret» и «Весь трафик», SSRF-защита, правило Брандмауэра Windows для `localsubnet`, мастер с QR-кодом и статистикой клиентов, карточка на Главной и переключатель в трее).
- **Локальные метрики и графики (`v2.1.0`):** полностью локальная Bento-полоска на Главной и расширенные графики `QPainter` в Диагностике: живой пинг `YouTube / Discord / Cloudflare`, аптайм/RAM/CPU процессов `winws2.exe` и `TgWsProxy`, доля прямого маршрута `WS %` и скорость TG Proxy, плюс сохраняемая история лучших стратегий из «Автоподбора».
- **Удобный Obsidian Bento UI v2.0 и встроенная справка:** светящаяся Hero-кнопка защиты, Bento-дашборд, переключатели `ToggleSwitch`, карточки режимов, всплывающие уведомления (toast), поиск по спискам и справке (`Ctrl+F`), память размера/позиции окна и горячие клавиши (`Ctrl+1..7`, `Ctrl+S`, `F5`).

## Запуск из исходников
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run_gui.pyw
```

## Сборка переносимого архива («всё в одном»)
1. Поместите распакованный релиз `zapret-discord-youtube` 2.0.0 в `vendor/zapret-2.0.0/` (очистив `*-user.txt` от личных данных).
2. Поместите `TgWsProxy_windows.exe` и `version.txt` в `vendor/tg-proxy/`.
3. Запустите:
```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\python.exe build_exe.py
```
Готовый архив и контрольная сумма появятся в `dist/ZapretManager-v<версия>-portable.zip` и `dist/SHA256SUMS.txt`.

## Благодарности
- **misaidzi** — за интеграцию VPN (sing-box / AmneziaWG / OpenVPN), гибридную маршрутизацию, AdGuard DNS, темы, локализацию и сетевую диагностику
- [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
- [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)
- [bol-van/zapret2](https://github.com/bol-van/zapret2)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
