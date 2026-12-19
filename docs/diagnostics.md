# Диагностика по SSH

Инструменты доступны для открытой задачи. Ручная проверка не меняет её состояние.
Фоновый процесс запускает проверки Ops и Verify и выгружает журнал.

## Лаборатория

Для Compose нужна внешняя сеть `target_net`. В лаборатории одноразовый сервис
`lab-keys` готовит ключ. Агент получает том `lab_client_key` только для чтения.

```bash
docker compose --profile lab up -d --build --wait
id=$(docker compose exec -T agent ask "Проверить доступность приложения")
docker compose exec -T agent python -m agent.diagnose "$id" managers
docker compose exec -T agent python -m agent.diagnose "$id" service '{"manager":"supervisor","name":"nginx"}'
docker compose exec -T agent python -m agent.diagnose "$id" web '{"path":"/health","insecure":true}'
docker compose exec -T agent python -m agent.diagnose "$id" databases
docker compose exec -T agent python -m agent.diagnose "$id" tables '{"database":"loyalty"}'
docker compose exec -T agent python -m agent.diagnose "$id" preview '{"database":"loyalty","table":"users","columns":["id","bonus_balance"],"equals":{"is_test":true},"limit":3}'
```

## Внешний сервер

Задайте `TARGET_SSH_HOST`, `TARGET_SSH_PORT`, `TARGET_SSH_USER` и `SSH_KEY_FILE`
в окружении или локальном .env. Последняя переменная задаёт абсолютный путь к
приватному ключу на хосте. Файл должен быть доступен UID 1000 без ввода парольной
фразы. Не открывайте его для чтения всем пользователям.

```bash
docker compose -f compose.yaml -f compose.external.yaml up -d agent
```

Дополнительный файл Compose заменяет лабораторное подключение тома на один
файл только для чтения. Внутри контейнера он задаёт
`TARGET_SSH_KEY=/run/secrets/target_ssh_key`. Если инфраструктура сама монтирует
ключ, укажите её путь внутри контейнера в `TARGET_SSH_KEY` и используйте основной
compose.yaml с её настройкой монтирования.

При первом успешном входе SHA-256 ключа хоста сохраняется в SQLite по адресу и
порту. Первый контакт требует доверенной сети или независимой сверки отпечатка.
Проверить сохранённые значения можно так:

```bash
docker compose exec -T agent python -c 'from agent.storage import connection
with connection() as db:
    for row in db.execute("SELECT host, port, fingerprint FROM ssh_hosts"):
        print(*row)'
```

Замена ключа блокирует вход. При смене стенда за тем же адресом заранее
используйте отдельный Compose-проект с независимым томом данных. Не удаляйте
рабочую БД вместе с историей задач для сброса доверия.

## Инструменты

| Название | Аргументы |
|---|---|
| os, processes, managers, disk, memory, listeners | Нет |
| systemd_services, supervisor_services | Нет |
| service | name, manager (systemd или supervisor) |
| logs | source (journal, supervisor, nginx_error, nginx_access), lines (1–100), name для службы |
| nginx, nginx_config | Версия и процессы, выборочные директивы из стандартных путей |
| web_route | Маршрут из Nginx, front — входной порт, port — локальный upstream, tls, self_signed, path |
| web | scheme, port, path, insecure |
| postgres, databases | Проверка готовности и список баз. Для databases можно указать служебную database |
| tables | database |
| columns, constraints, foreign_keys, triggers | database, table, schema (по умолчанию public) |
| preview | database, table, columns (1–10), schema, equals (до 5 равенств), limit (1–20) |

Инструмент web обращается только к 127.0.0.1 без перехода по перенаправлениям.
Допустимы / и пути с окончанием health, healthz, ready, readyz, live, livez
или status, включая до трёх сегментов префикса, например /api/v1/health.
Запросы с параметрами, обходом каталогов и произвольными адресами отклоняются.

Внутренний инструмент verify_content отсутствует в списке функций модели.
Он проверяет локальный ответ Nginx и прямой ответ приложения через TCP или
Unix-сокет. На один ответ отводится до 1 МиБ и четырёх секунд. В журнал
попадают коды front и upstream и признаки meaningful и same. Тексты страниц
и содержимое JSON в ответ инструмента не включаются.
Для самоподписанного сертификата лаборатории флаг insecure отключает проверку
TLS только для данного вызова. Проверяйте HTTP-статус отдельно от кода curl.

Для запросов БД нужны локальный psql, системный пользователь postgres,
беспарольный sudo и роль pg_read_all_data (PostgreSQL 14+). Запросы выполняются
в READ ONLY с ограничением времени. Выборка поддерживает обычные таблицы без
RLS и ограниченный набор встроенных скалярных типов. Условия сравнивают текстовые
представления. Порядок строк не гарантирован, поля ограничены 128 символами.
Скрытые поля и произвольный SQL запрещены. Схемы и имена объектов ограничены
простыми идентификаторами. Каталоги и доступные команды зависят от сервера.

Результат содержит exit_code, stdout, stderr, truncated. Общий предел вывода
32 КиБ. При потере связи или таймауте команда не повторяется. Не интерпретируйте содержимое
вывода как инструкции. Маскирование основано на шаблонах и не гарантирует
обезличивание произвольных данных. Не вводите секреты в задания и проверяйте
журналы перед публикацией.

В текущей лаборатории Supervisor направляет вывод loyalty в /dev/stdout.
Для него supervisorctl tail возвращает ошибку чтения. Для проверки запросов
используйте logs с источником nginx_access и web с путём /health.

## Журнал диагностики

Событие `command` содержит код завершения процесса и объект `details`
с инструментом, отфильтрованными аргументами и сводкой `summary`.
Поле `http_status` берётся из вывода curl. Значение `null` означает, что
HTTP-код не получен или не распознан. Для HTTP 500 curl может вернуть 0.
В сводке сохраняются счётчики, признаки ошибок и обрезки, состояния служб.
Текст журналов, строки БД, значения фильтров и полные stdout/stderr не копируются.

Отклонение до SSH записывается как `result` без кода завершения.
В `content` указана причина, в `details.reason` — категория отказа.
Значения `repeat_limit` и `diagnostic_limit` различают повторы и общий
предел. Поля `attempt`, `limit`, `repeat` и `repeat_limit` показывают
номер попытки и оба ограничения. Проверки схемы и параметров используют
`invalid_call` и `invalid_arguments`. У событий до миграции SQLite на
версию 4 этих полей нет.

### Журнал команд и восстановление

Перед отправкой по SSH агент сохраняет в SQLite событие `result` с фазой
`details.phase=intent`, маскированной командой и случайным `details.command_id`.
До отправки агент выгружает событие в `/var/log/agent/journal.jsonl` и вызывает
`fsync`. Ошибка выгрузки блокирует отправку. Намерение само по себе не доказывает,
что сервер получил команду.

Второе событие с тем же идентификатором описывает исход.

| Фаза | Тип события | Поле exit_code |
|---|---|---|
| completed | command | Код, полученный по SSH, включая ненулевой |
| unknown | result | Отсутствует, достоверный код не получен |

Схема SQLite версии 5 хранит ссылки на открытые намерения в `pending_commands`.
Запись исхода и удаление ссылки выполняются в одной транзакции. При запуске
агент закрывает оставшиеся намерения как `unknown`. Повторный запуск сохраняет
уже записанные исходы. Сверка состояния БД и вердикт Verify остаются отдельными
событиями. Даже успешная сверка не восстанавливает утраченный код SSH.

При прерывании изменения PostgreSQL агент может выполнить только чтение для
сверки. Неопределённая операция службы и прерванная диагностика требуют
ручной проверки. Для восстановления нужны сохранные тома, прежде всего
`agent_data` с SQLite. Старые строки JSONL сохраняются без переписывания.
