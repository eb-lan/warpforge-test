# warpforge

Утилита и лёгкий **egui-GUI** (`warpforge-gui`) для генерации рабочих конфигов **Cloudflare WARP (AmneziaWG 1.5 / 2.0 / 3.0 / 3.1)** со встроенным сканером эндпоинтов, проверкой сеток DNS/SmartDNS и тестированием готовой связки в памяти (без создания системного интерфейса и изменения маршрутов ОС).

## Возможности
- **Лёгкий GUI на `egui` (`warpforge-gui`):** все настройки доступны сразу на одном экране (тип конфига `WARP 1.5 / 2.0 / 3.0 / 3.1`, кастомные `I1`/`I2`, `Jc`/`Jmin`/`Jmax`, `S1..S4`, `H1..H4`, `MTU`, `PersistentKeepalive`, `IPv6`, параметры AWG 3.0/3.1). Никакого автоматического скана при запуске — сканирование эндпоинтов и DNS запускается только по кнопке.
- **Локальная генерация ключей и прямая регистрация:** пара X25519 генерируется на ПК, приватный ключ никуда не отправляется; регистрация идёт напрямую через официальный API Cloudflare (`api.devices.cloudflare.com`), с опциональным `--proxy` и кэшированием аккаунта.
- **Скан эндпоинтов с выбором пользователя:** параллельный перебор пулов WARP через изолированный `netstack` (`amneziawg-go/v3`) с отображением пинга, потерь, пограничного узла (`NODE`) и `EXIT IP`. Пользователь сам выбирает нужный эндпоинт (или вводит свой).
- **Выбор и проверка DNS по сеткам сервисов:**
  - Встроенный список сервисов (`Geohide DNS` с сеткой из 7 узлов, `dns.wlrus.cfd`, `dns.bezmezhau.com`, `d.webshiftvpn.ru`, `dns.dagami.ru`, `dns.malw.link`, `dns.geodema.love`, `dns.dns-ai.ru`, `dns.magicdns.ru`, `dns.zapret.moe`, плюс `Cloudflare`, `Google DNS`, `Quad9`);
  - Можно сразу выбрать нужный сервис или просканировать все доступные внутри туннеля в памяти; мёртвые узлы внутри выбранной сетки автоматически отсеиваются, а все живые IP сервиса попадают в `DNS = ...`;
  - Разделение на категории (`SmartDNS [IPv4-clean]`, `SmartDNS [IPv6/AAAA]`, `SmartDNS [Partial/Special]`, `Standard (no geo-bypass)`, `Unavailable / DoH-only`).
- **Финальный Smoke Test в памяти:** проверка `cdn-cgi/trace`, YouTube, Telegram, Gemini и API прямо через выбранные `Endpoint + DNS` внутри `netstack`.

## Сборка

CLI + backend (`warpforge`):
```bash
go build -o warpforge .
```

GUI (`warpforge-gui`, рядом с `warpforge`):
```bash
cd gui && cargo build --release && cp target/release/warpforge-gui ../
```

## Использование

Запуск GUI:
```bash
./warpforge-gui
```

Запуск CLI:
```bash
./warpforge
```

Если на Linux уже включён активный WireGuard/AmneziaWG туннель с `fwmark` (например, `0xca6c`), чтобы скан шёл напрямую мимо него:

```bash
sudo ./warpforge --bypass-mark 0xca6c
```
*(В GUI для этого предусмотрена галочка `Обход через SO_MARK` в верхней панели; если права `CAP_NET_ADMIN` / `root` нужны для `SO_MARK`, GUI можно запустить с `sudo -E` или временно выключить активный VPN.)*

Полезные флаги CLI:
- `-lang auto|ru|en` — язык интерфейса (также есть переключатель `RU / EN` в верхней панели GUI)
- `-out awg-warp.conf` — путь к итоговому конфигу
- `-version 1.5|2.0|3.0|3.1` — тип конфига AmneziaWG
- `-keepalive 25` — `PersistentKeepalive` (`0` отключает)
- `-mtu 1280` — MTU интерфейса
- `-dns-service geohide|wlrus|dagami|malw|webshift|bezmezhau|cloudflare|all` — выбрать сетку конкретного DNS-сервиса без общего скана
- `-i1 quic|dns|sip|none|custom` — профиль `I1`-маскировки
- `-scan` — сразу запустить скан эндпоинтов в `-yes` режиме
- `-sample 4` — количество IP из каждой `/24` подсети WARP
- `-all-ports` — проверять расширенный список UDP-портов WARP
- `-compare-direct` — дополнительно помечать DNS тегами `Universal-DNS` / `Tunnel-only-DNS` / `RU-only(direct)`
- `-ipv6` — добавить IPv6-адрес и `::/0` в итоговый конфиг
- `-yes` — автоматический неинтерактивный режим

## Совместимость с клиентами AmneziaWG
> Конфиги предназначены **только для клиентов AmneziaWG** (или совместимых с AWG) — стандартный клиент WireGuard не поддерживает параметры `S1..S4`, `Jc..Jmax`, `H1..H4`, `I1`.

| Режим в `warpforge` | Что включает | Минимальный клиент AmneziaWG |
| --- | --- | --- |
| `WARP 1.5` | `S1`, `S2`, `Jc..Jmax`, `H1..H4`, `I1` | AmneziaWG `1.0+` |
| `WARP 2.0` | + `S3`, `S4`, динамический QUIC `I1` | AmneziaWG `2.0+` |
| `WARP 3.0` | + `ContentPaddingAddition`, тайминги рекея, SIP `I1`/`I2` | AmneziaWG `3.0+` |
| `WARP 3.1` | + `RandomTrailers = on`, `DisableCookies = on` | AmneziaWG `3.1+` |

## Credits / Вдохновение и зависимости
- [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) — userspace-движок AmneziaWG и `netstack`
- [vernette/warpscout](https://github.com/vernette/warpscout) — идея in-memory сканирования WARP через `netstack`, пулы WARP-подсетей и схема `I1`-профилей
- `warp-generation-config.github.io` — пресеты и диапазоны рандомизации параметров AWG 3.0 / 3.1

## Лицензия
Проект распространяется под лицензией **GNU General Public License v3.0 (GPL-3.0)** — см. файл [LICENSE](LICENSE). Исходный код: https://github.com/kilobyt1/warpforge
