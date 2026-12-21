# Standalone 3proxy setup 3.0.2

В 3.0.2 прямая проверка HTTP и HTTPS upstream отправляет один GET на
каждую настройку семейства адресов. В абсолютном URL и заголовке Host
используется одно и то же имя цели. Адрес выбирает upstream, а проверка
сверяет фактический IP выхода с `expected_ips`. Для проверки обеих семей
задавайте отдельные имена с A и AAAA соответственно. CONNECT по-прежнему
проверяется для каждого IP отдельно. Ответ 403 считается ошибкой.

В 3.0.1 проверки VM и E2E выбирают семейства адресов назначения по
`outbound.family` конкретного listener. Например, при общем маршруте
`direct` порт с IPv4-only выходом проверяется только на IPv4, а
`prefer_ipv4` и `prefer_ipv6` проверяются на обеих семьях.
Проверки самих upstream выполняются независимо. Бинарник 3proxy и схема
конфигурации не изменились.

## Переход на 3.0.0

Установка и обновление принимают только именованные профили `schema_version: 2`.
На каждый ID распакуйте отдельную копию. До остановки сохраните закрытую
резервную копию рабочего YAML, PKI и файлов авторизации, старого установщика и состояния
экземпляра. Для миграции используйте действующий YAML с сервера.
Новый файл создаётся вне установщика с правами 0600 без перезаписи.

```bash
umask 077
python3 tools/migrate_v2.py --config /secure/current.yaml --output /secure/new.yaml \
  --dns proxy.example.org proxy4.example.org proxy6.example.org
```

Для старого локального профиля с loopback пропустите весь параметр
`--dns`. Проверьте доступ к локальному CA и доверие клиентов после смены
пути сертификата. Старые внешние сертификаты и IP ACME требуют ручного
переноса. Для публичной схемы проверьте, что каждый порт принимает обе семьи.

Проверьте новый YAML локально, особенно ID, порты, ACL и маршруты.
Обновление прерывает работу выбранной службы. Выполняйте по одному экземпляру.

```bash
sudo ./setup3proxy.sh update --config /secure/new.yaml --update-existing
sudo ./setup3proxy.sh healthcheck --instance main
# Если требуется откат, укажите тот же ID
sudo ./setup3proxy.sh rollback --instance main
```

## Каталог DNS и экспорт 3.0.0

В `config.example.yaml` один порт обслуживает три имени. Секция
`endpoints` содержит уникальные DNS-имена и семьи адресов. У listener задайте
либо прежний `endpoint`, либо `endpoints: [dual, v4, v6]`. Для раздельных сокетов
одного порта задайте `[dual, v4]` и `[dual, v6]` соответственно. У обоих должны
совпадать протокол, parent, доступ и сертификат. Возможности UDP задаются отдельно.
Проверка E2E сверяет семейства через системный resolver и тестирует каждое
имя на подходящих сокетах. В отчёте используется `listener@alias`.
На машине проверки должны работать обе семьи. Проверьте авторитетные DNS
отдельно, если локальный resolver скрывает AAAA.

Для публичного HTTPS укажите все три DNS SAN в одном сертификате с
`profile: auto`. До перехода проверьте HTTP-01 по IPv4 и IPv6 и замените
ссылки HTTPS с числовыми IP. Без IP SAN их проверка TLS завершится ошибкой.
Для локального HTTPS используйте managed CA и DNS SAN `localhost`.
Оставьте loopback bind и доверяйте CA только на нужной машине.

```bash
umask 077
python3 tools/export_links.py --config config.yaml --output "$HOME/routes.md"
python3 tools/export_links.py --config config.yaml --include-auth --output "$HOME/routes.json"
```

Доступны фильтры `--user` (локальная учётная запись strong), `--protocol`,
`--parent`, `--family`. TXT содержит URI, CSV и JSON добавляют описание,
Markdown всегда исключает URI. Без `--include-auth` пароли не экспортируются.
Для iponly нет логина и пароля. Файл должен быть новым и находиться за
пределами каталога установщика. Используйте закрытую папку на локальном диске.
При миграции обновите весь блок install, используйте свежую распаковку архива.

## IPv4, IPv6 и DNS

Схема 2 разделяет bind, адрес подключения, TLS identity и исходящий адрес.
Начальный профиль — `config.dualstack.example.yaml`. Это фиктивные значения:
задайте свой домен, адреса выхода и credentials в отдельном приватном YAML.
По умолчанию пример запрашивает **staging** сертификат, которому обычные клиенты
не доверяют. Для production укажите `environment: production` после проверки.

Распаковывайте каждый instance в отдельную папку с закрытыми правами, чтобы
`--purge-setup` впоследствии мог проверить и удалить её:

```bash
umask 077
mkdir -p ~/3proxy-main-dev
unzip 3proxy-setup-3.0.2.zip -d ~/3proxy-main-dev
cd ~/3proxy-main-dev/3proxy-setup
cp config.dualstack.example.yaml config.yaml
chmod 600 config.yaml
# Отредактируйте адреса и сертификаты, затем задайте credentials без shell history:
python3 tools/set_credentials.py --config config.yaml
sudo ./setup3proxy.sh all --config config.yaml
```

Сертификаты сохраняются под `tls/<certificate-id>` своего instance. Отдельный
certificate ID не меняет identity владельца manifest. Cleanup понимает
объединённое представление IPv4/IPv6 wildcard-правил UFW и удаляет такую запись
только при подтверждённом владении обоими семействами.

```yaml
schema_version: 2
listeners:
  - id: https_direct
    protocol: https
    port: 38443
    bind: ["::"]
    accept_families: [ipv4, ipv6]
    endpoint:
      host: proxy.example.com
      families: [ipv4, ipv6]
    tls_certificate: public-dns
    parent: direct
    outbound:
      family: prefer_ipv4
    capabilities: [tcp]
```

Это фрагмент; полный набор обязательных полей приведён в примере.
`bind` принимает только локальные IP. Список может содержать конкретный IPv4 и
конкретный IPv6 на одном порту. `::` означает dual-stack и требует системного
`net.ipv6.bindv6only=0`: setup проверяет его, но не меняет глобально. Пересечение
`::` с `0.0.0.0` на одном порту отклоняется. `accept_families` описывает фактически
требуемые семейства входа; `endpoint.families` задаёт семейства внешней проверки.
IPv4 и IPv6 проверяются отдельно, успех одного не скрывает отказ другого.

В `iponly` допустимы IPv4/IPv6 CIDR, но не открытые `/0`. Для dual-stack сокета
IPv4 allowlist преобразуется в IPv4-mapped IPv6. Отдельный deny запрещает широкому
IPv6 allowlist неявно разрешать IPv4-клиентов. Loopback binds не создают публичных
proxy-правил UFW. HTTP-01 может отдельно требовать входящий TCP/80.

### Сертификаты и автоматический выбор identifier

```yaml
tls:
  certificates:
    public-dns:
      mode: acme
      identifiers: [proxy.example.com]
      acme:
        environment: production
        agree_tos: true
        profile: auto
        challenge: http-01
        renewal:
          enabled: true
          interval_minutes: 60
  deploy:
    time: "05:00"
    timezone: Europe/Moscow
```

Каждый HTTPS-listener ссылается на один `tls_certificate`; один сертификат может
использоваться несколькими listeners. Для разных сертификатов нужны разные
сокеты — автоматического выбора нескольких сертификатов по SNI на одном сокете нет.

`identifiers` принимает DNS, IPv4 и IPv6, в том числе смешанный список. DNS
остаётся DNS SAN: его A/AAAA не добавляются в сертификат автоматически. IPv6
нормализуется, порядок identifiers не меняет identity. URL, порт, wildcard и
zone ID отклоняются. `profile: auto` выбирает `classic` для DNS-only и `shortlived`
при наличии IP; явные `classic`, `tlsserver`, `shortlived` проверяются на
совместимость. Certbot использует `--required-profile`, без скрытого downgrade.
Срок действия берётся из выданного сертификата; для `shortlived` дополнительно
проверяется короткий срок. В новом ACME режиме `preferred_chain` необязателен;
если задан, фактическая цепочка обязана ему соответствовать.

HTTP-01 использует TCP/80 независимо от порта HTTPS proxy. При A+AAAA challenge
должен быть доступен по обоим семействам. При `manage_ufw: true` setup добавляет
собственные правила TCP/80 до выпуска; правила cloud firewall пользователь
настраивает отдельно. Занятый порт 80 не освобождается остановкой чужого сервиса:
Certbot завершится ошибкой до остановки выбранного proxy instance. DNS-01,
DuckDNS API token и wildcard в этом релизе не поддерживаются.

Фоновый renewal сохраняет отдельные candidates/status для именованных сертификатов.
Применение выполняется в существующее окно 05:00 Europe/Moscow одним restart
выбранного instance. До restart проверяются все обновляемые пары, после него —
сертификаты на соответствующих listeners. Ошибка восстанавливает предыдущий
набор целиком. Остановленный instance автоматика не запускает. Production не
использует staging trust. У нескольких сертификатов одна пара instance timers;
renewal timer использует минимальный интервал, а отключённые certificates
пропускаются контроллером. Изменение DNS A/AAAA не перевыпускает DNS-сертификат.

Именованные сертификаты также поддерживают `mode: external` с
`fullchain_file`, `private_key_file`, необязательным `ca_file`, либо `mode: managed`
с `validity_days`, `ca_validity_days`, `regenerate_on_setup`. В обоих случаях
обязателен `identifiers`; вместо старого `dns_names` используется общий список.
У external проверяется точный набор SAN и сохраняются защищённые копии файлов;
у managed сохраняется пригодный CA и leaf, а изменение identifiers перевыпускает
leaf под прежним CA. Private CA автоматически не становится публично доверенным.

### Исходящий маршрут и проверка

`outbound.family` принимает `ipv4`, `ipv6`, `prefer_ipv4`, `prefer_ipv6` и
отображается в `-4`, `-6`, `-46`, `-64` 3proxy. Это политика разрешения адресов,
а не гарантия Happy Eyeballs или TCP-failover. Семейство входа от неё независимо.

Для каждого используемого маршрута `probes.egress` задаёт отдельные проверки:

```yaml
probes:
  timeout_seconds: 8
  egress:
    direct:
      ipv4:
        http_host: api.ipify.org
        http_port: 80
        expected_ips: ["203.0.113.10"]
      ipv6:
        http_host: api6.ipify.org
        http_port: 80
        expected_ips: ["2001:db8::10"]
```

Для upstream используйте его ID вместо `direct`. В схеме 2 старое
`upstreams.*.expected_egress_ip` заменяется этим блоком. Upstream `host` принимает
IP/DNS; `resolve_family` задаёт `ipv4`, `ipv6`, `prefer_ipv4`, `prefer_ipv6`.
Для DNS default — `prefer_ipv4`, для IP — его семейство. Транспортный IP
разрешается до остановки сервиса и фиксируется до следующего reconfigure.
Исходный DNS остаётся в YAML. У HTTPS-parent `tls_server_name` остаётся отдельным
DNS-именем проверки сертификата и SNI; точный транспортный IP не подменяет это имя.
Прямого fallback при ошибке upstream нет.

VM healthcheck проверяет реальные binds, E2E — все A/AAAA публичного endpoint.
TLS проверяет имя endpoint, даже когда транспорт подключён к конкретному IPv6.
JSON содержит семейство, выбранный IP, certificate ID, TLS identity и egress.
Проверяются GET/CONNECT, отсутствие/неверные credentials и отказ plaintext для
HTTPS. `--skip-upstreams` пропускает только отдельные прямые проверки родителей;
проверки маршрутов через listeners сохраняются.
В 3proxy SOCKS5 может подтвердить начальный handshake до проверки credentials.
Отрицательный тест доходит до CONNECT и требует явный отказ доступа `REP=2`;
успешное соединение, timeout и сетевые ошибки не считаются отказом авторизации.

```bash
sudo python3 tools/healthcheck.py --config config.yaml --scope vm
python3 tools/healthcheck.py --config config.yaml --scope e2e --skip-upstreams
sudo python3 tools/acme.py status --instance main-dev
sudo python3 tools/acme.py renew --instance main-dev
sudo python3 tools/acme.py test-renewal --instance main-dev
sudo python3 tools/acme.py deploy --instance main-dev
```

Для staging E2E нужно явно передать `--proxy-ca-file tools/acme-staging-roots.txt`.
`test-renewal` запускает Certbot dry-run после первого выпуска и не меняет
активную пару или candidate; команда нужна для проверки challenge до срока renewal.
Для managed E2E передайте публичный CA или объединённый CA bundle выбранных
сертификатов. Private keys на клиент не копируются. Не используйте `-k` или
`--proxy-insecure` как доказательство исправности TLS.

IPv6 UDP не входит в 3.0.0: новая IPv6 topology должна быть TCP-only. Прежний
IPv4 UDP сохраняется; для IPv4 UDP в схеме 2 дополнительно нужны
`server.udp_public_ip` и `server.udp_client_cidr`. Поля старого и нового адресных
контрактов не смешиваются; setup откажется от неоднозначной конфигурации.

Рекомендуемый переход: новый ID и новые порты, staging, внешний E2E, затем
production и проверка renewal/deploy. Обновление пакета само по себе не переводит
Перед обновлением действующего экземпляра выполните миграцию.

Источники: [Let’s Encrypt profiles](https://letsencrypt.org/docs/profiles/),
[IPv6 validation](https://letsencrypt.org/docs/ipv6-support/),
[HTTP-01](https://letsencrypt.org/docs/challenge-types/),
[3proxy network options](https://3proxy.org/doc/man5/3proxy.cfg.5.html).

## Закреплённый 3proxy 1.0.6

Исходник жёстко закреплён за официальным тегом и SHA-256:

```text
version: 1.0.6
source:  https://github.com/3proxy/3proxy/archive/refs/tags/1.0.6.tar.gz
sha256:  b2892962eefa35d5496f4a5d14602281b073cab42e821442a37f8a7de98c5edc
```

В 1.0.6 ответ SOCKS5 читается в отдельный буфер upstream. Локальные патчи не требуются. При обнаружении старого манифеста с патчами установщик пересоберёт программу.

Сборка выполняется CMake с `3PROXY_USE_OPENSSL=ON` и
`3PROXY_USE_WOLFSSL=OFF`. Отсутствие OpenSSL останавливает установку. Перед
заменой установленного binary проверяются CMake flags, dynamic dependencies и
реальный combined runtime-маршрут TLS client → HTTPS listener → 3proxy → HTTPS
parent. На входе проверяются CA и IP SAN, на выходе — CA и ожидаемый DNS SNI;
parent дополнительно валидирует сам CONNECT request.

## Изолированные экземпляры

Каждая распакованная папка принадлежит одному `instance.id`. В YAML обязательно
задайте уникальный ID по шаблону `[a-z][a-z0-9-]{0,19}`; примеры содержат `main`.
Перед установкой второго экземпляра измените и ID, и занятые первым порты.
Имя папки не определяет ID. Параллельные setup не поддерживаются.

```yaml
instance:
  id: "main"
```

Установщик сохраняет root-owned manifest до создания ресурсов и проверяет
владельца, symlink/hardlink, UID/GID, хеш unit и конфликт портов перед изменениями.
Имена unit/user/group выводятся из ID; произвольные переопределения путей и имён
не поддерживаются. Неизвестный ID нельзя остановить или удалить. При повторном
развёртывании того же ID из другой папки требуется `--update-existing`; это
явное обновление уже установленного экземпляра. Скопированная папка с прежним
ID не создаёт второй экземпляр.

| Ресурс | Путь для `main` |
|---|---|
| Unit / user / group | `3proxy-main.service` / `3proxy-main` / `3proxy-main` |
| Конфиги и private CA | `/etc/3proxy-setup/instances/main/` |
| Binary | `/opt/3proxy/instances/main/bin/3proxy` |
| Данные | `/var/lib/3proxy-instances/main/` |
| Логи и healthchecks | `/var/log/3proxy-setup/instances/main/` |
| Runtime | `/run/3proxy-main/` |
| Manifest, сборка и backups | `/var/lib/3proxy-setup/instances/main/` |
| Установленные управляющие скрипты | `/usr/local/lib/3proxy-setup/instances/main/` |

Сервис работает от отдельного системного пользователя с правом bind низких
портов. Config и server key доступны его группе; private CA key остаётся
root-only. `proxy-observability` сохраняет доступ к файлам журналов. Выбранный
экземпляр имеет собственный binary: обновление A не заменяет executable B.
После переноса или удаления распакованной папки сервис и управление через
установленные скрипты продолжают работать:

```bash
sudo ./setup3proxy.sh all --config ./config.yaml
sudo ./setup3proxy.sh update --instance main
sudo ./setup3proxy.sh reconfigure --config ./config.yaml
sudo ./setup3proxy.sh stop --instance main
sudo ./setup3proxy.sh start --instance main
sudo ./setup3proxy.sh status --instance main
sudo ./setup3proxy.sh healthcheck --instance main
sudo ./setup3proxy.sh backup --instance main
sudo ./setup3proxy.sh rollback --instance main
sudo /usr/local/lib/3proxy-setup/instances/main/setup3proxy.sh status --instance main
```

`--instance ID` использует установленный `setup.yaml`, а до окончания установки
— защищённый snapshot в state. При одновременных `--config` и `--instance` ID
должны совпадать. Те же аргументы принимают отдельные `steps/00..03`;
`tools/healthcheck.py` принимает `--config` или `--instance`. Backup, как и шаг 0,
останавливает только выбранный unit; возобновить его можно через `start`.
Rollback восстанавливает конфиг, binary, PKI и прежнее enabled/active состояние.
Шаги и rollback не используют глобальный поиск/убийство процессов по имени.

Относительный `tls.client_ca_file` разрешается относительно YAML, независимо
от текущего каталога. Пользовательский public CA копируется в `client-ca.crt`
в каталоге instance; runtime и сохранённый YAML используют этот устойчивый путь.
Новый CA сначала сохраняется в state и применяется после backup; rollback
восстанавливает прежний CA. Исходная папка для работы TLS-parent не требуется.

Setup не обновляет уже установленные общие пакеты. Запрашиваются только отсутствующие
зависимости; если solver требует обновления или удаления уже установленных
пакетов, установка останавливается: зависимости нужно обновить отдельно.
Для чтения YAML заранее нужны `python3` и `python3-yaml`. Общие ОС, сеть,
пакеты и journal остаются общими; namespace ресурсов не является контейнером.

## UDP и TCP-only SOCKS

HTTP и HTTPS listeners всегда TCP-only. SOCKS5 listener с
`capabilities: [tcp]` тоже строго TCP-only: renderer ставит
`deny * * * * UDPASSOC` перед разрешающим ACL и parent route, а healthcheck
требует получить отказ на UDP ASSOCIATE. Это не позволяет встроенному UDP relay
3proxy обойти TCP-only parent.

UDP сохраняется только у SOCKS5 listener с `[tcp, udp]`. Для two-hop SOCKS5 и
listener, и upstream должны содержать `udp`, а провайдер обязан реально
поддерживать UDP ASSOCIATE.

## Доступ и логирование

Для loopback listener можно выбрать `access.mode: iponly` с явным `allowed_client_cidrs`. Renderer создаёт
`auth iponly`, loopback allow и завершающий `deny *`. Loopback bind не
публикуется через UFW. `protocol: socks5` выбирает сервис `socks` 3proxy,
который принимает и SOCKS5, и SOCKS4; strong listeners проверяются по SOCKS5 с
credentials, а effective-`iponly` listeners — по SOCKS5 no-auth и отдельному
raw SOCKS4 no-auth probe.

SOCKS4 передаёт destination как IPv4, а не hostname. Поэтому HAProxy или
healthcheck сначала разрешает DNS локально, а HTTPS parent затем получает
`CONNECT <IPv4>:<port>`. Если требуется именно remote DNS или hostname в
CONNECT authority, этот SOCKS4 adapter такую семантику не предоставляет.

`monitor_v1` использует машинно-читаемый logformat, ежедневную встроенную
ротацию, gzip и группу `proxy-observability` для непривилегированного read-only
мониторинга. Старый журнал при первом переключении сохраняется как
`3proxy.log.pre-monitor-*.gz`.

Боевые профили именуйте по SSH-алиасу, например `config.yc-vm-0426.yaml`, и
всегда передавайте через `--config`. `config.yaml` содержит секреты: храните его
с правами `600` и не добавляйте в репозитории или общедоступные архивы.

## Очистка одного экземпляра

Без `--yes` cleaner показывает dry-run. Выбор обязателен через YAML или ID:

```bash
sudo ./clean3proxy.sh --instance main
sudo ./clean3proxy.sh --instance main --yes
sudo ./clean3proxy.sh --instance main --yes --purge-logs
sudo ./clean3proxy.sh --instance main --yes --keep-backups
sudo ./clean3proxy.sh --instance main --yes --purge-setup
sudo ./setup3proxy.sh cleanup --instance main --yes
```

Обычная очистка удаляет unit, отдельный user/group, binary, конфиги/PKI, данные,
runtime и backups только выбранного экземпляра. Логи сохраняются; их удаляет
лишь `--purge-logs`. `--keep-backups` сохраняет root-only backup с приватным CA.
`--purge-setup` удаляет только отмеченную ownership token распакованную папку.
Если в ней остались `.log`, `.gz` или healthcheck reports, без `--purge-logs`
папка сохраняется целиком. Оставшиеся после прерывания сборки файлы удаляются,
а её `.log` сохраняются в `LOG_DIR/setup-build/`, если не указан `--purge-logs`.
Сохранённые журналы получают владельца root перед удалением service user,
чтобы повторное использование UID не открыло их другому экземпляру.
Проверка несовпадающего UID/GID, unit hash, symlink или чужого потребителя
останавливает опасную операцию до удаления.

Manifest и root-owned управляющие скрипты остаются для повторного cleanup
после частичной установки, удаления YAML или исходной папки:

```bash
sudo /usr/local/lib/3proxy-setup/instances/main/clean3proxy.sh \
  --instance main --yes --purge-logs
```

При `manage_ufw: true` новые правила получают comment с ID и ownership token;
manifest сохраняет их до изменения firewall. Совпадающие ранее существовавшие
правила не присваиваются экземпляру и не получают новый comment. Loopback
listeners по-прежнему не создают публичных правил.

`--purge-ufw` или `--purge-shared-components` явно разрешают удаление только
созданных этим экземпляром UFW-правил с неизменённым ownership comment,
без зависимости зарегистрированных соседей и без другого активного TCP listener.
При неопределённом владельце или потребителе правило сохраняется с объяснением;
пересекающиеся dynamic UDP ranges соседей также сохраняются. Без этих флагов
firewall не очищается. Общие пакеты и `proxy-observability` сохраняются даже с
`--purge-shared-components`: исключительное владение ими не доказано.
Глобальный systemd journal и cloud security groups никогда не очищаются.
Собственные file logs и встроенная daily rotation находятся в каталоге instance;
общая logrotate-конфигурация не создаётся.

После удаления CA и чистой переустановки клиентам потребуется новый `ca.crt`.
Default cleanup не удаляет журналы, но удаляет секреты установленного YAML;
сохранённые по явному флагу backups и исходная папка требуют отдельного хранения.
