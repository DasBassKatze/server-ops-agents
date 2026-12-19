# Испытание переносимости

> Исторический отчёт об отдельном этапе. Текущие результаты и ограничения приведены в [итоговой проверке](delivery.md).

## Стенд

В tests/portable находятся отдельный Compose-проект, Dockerfile, server.js,
site.conf и init.sql. За основу взят образ лаборатории с SSH, Supervisor,
PostgreSQL и генерацией ключей. Вместо FastAPI запускается сервер Node.js
с пакетом pg и системным пользователем rewards_app. Приложение выполняет
только агрегирующий SELECT через Unix-сокет. У роли есть доступ на чтение
к rewards.members. Порты хоста не публикуются, сеть стенда внутренняя.
Дополнительная сеть для доступа к провайдеру подключена только к агенту.
Настройка MANAGED_SERVICES отсутствует.

В Nginx на 8080 настроен редирект 308. На 9443 доступны HTTPS,
статические файлы, локальный ответ /ping и корневой маршрут на именованный
upstream с keepalive и TCP 127.0.0.1:9321. Процесс rewards_web запускается
из /srv/rewards. В БД club первичный ключ member_uuid типа UUID, баланс
reward_points, признак тестового участника sandbox. Для проверки выбора
схемы в public.members есть совпадающий UUID с балансом 999.

## Реальный API

Использовалась модель deepseek/deepseek-v4.1-flash через Polza.
Каждая задача получила отдельное тестовое одобрение после сверки плана.
Модель, SSH, PostgreSQL, Supervisor и Verify работали без подмены ответов.

| Задача | Результат | Вызовы | Токены | Расход по usage, ₽ |
|---|---|---:|---:|---:|
| Восстановление сайта | STOPPED и HTTP 502, один start rewards_web, затем RUNNING и HTTP 200 | 5 | 25 595 | 0,34807816 |
| Удаление тестовых участников без связей | Удалён только UUID с окончанием 0003 | 8 | 43 496 | 0,39003887 |
| Начисление по 15 двум участникам | Остатки 40 → 55 и 70 → 85 | 6 | 29 320 | 0,40066004 |

Итого 19 обращений, 94 664 входных и 3 747 выходных токенов, всего
98 411 токенов и 1,13877707 ₽ по ответам API. Стоимость не сверялась с
личным кабинетом. Прямое подключение к официальному API не проверялось.

Состояние всех трёх задач — done. После удаления остались 3 участника.
Участник 0004 с покупкой R-42 сохранился с балансом 5. Общий баланс
через HTTPS вырос со 115 до 145. SQL-проверка подтвердила, что строка
public.members с балансом 999 и данные rewards.telemetry с JSONB и массивом
сохранились. Дамп до удаления восстановлен в club_check, получено 4 записи
и сумма 115. На копии проверены начисление по varchar, отказ от удаления
связанного участника и аннулирование плана при изменении массива в telemetry.
В последнем случае повторного начисления не было.

## Повторное испытание

Используйте свободное имя проекта и чистые тома. Из корня репозитория
при наличии образа server-ops-agents-lab:local и настроенного в окружении
провайдера выполните следующие команды. Образ лаборатории можно получить
командой docker compose --profile lab build lab-keys.

```bash
dc=(docker compose -p portablecheck -f tests/portable/compose.yaml)
"${dc[@]}" build target agent
"${dc[@]}" up -d --wait
"${dc[@]}" exec -T target supervisorctl stop rewards_web
"${dc[@]}" exec -T agent ask 'Сайт не открывается. Определи причину и восстанови приложение за Nginx.'
"${dc[@]}" exec -T agent status
```

Сверьте план и одобрите через approve с полученным ID. После done
поставьте по очереди задачи на удаление тестовых участников без связей
и начисление по 15 участникам с UUID 10000000-0000-4000-8000-000000000001
и 10000000-0000-4000-8000-000000000002 в club, схема rewards.
Проверяйте status до согласования каждой операции. Снимок для проверки
текстового ключа можно получить до удаления через createdb -T при отсутствии
активных подключений или через pg_dump и pg_restore. Ниже использован
дамп агента перед удалением с предполагаемым номером задачи 2.

```bash
set -eo pipefail
target=("${dc[@]}" exec -T target)
pg=("${target[@]}" sudo -u postgres)
"${pg[@]}" createdb club_check
"${dc[@]}" exec -T agent sh -ec 'cat /var/backups/agent/2-*.sql' |
    "${pg[@]}" psql -Xq -v ON_ERROR_STOP=1 -d club_check
"${pg[@]}" psql -X -v ON_ERROR_STOP=1 -d club_check <<'SQL'
CREATE TABLE rewards.cards(card_code varchar(32) PRIMARY KEY, points_balance integer NOT NULL);
INSERT INTO rewards.cards VALUES ('A-1',10);
SQL
fp=$("${target[@]}" ssh-keygen -lf /var/lib/lab-identity/ssh_host_ed25519_key.pub | awk '{print $2}')
docker build -t portablecheck-tests --target tests -f agent/Dockerfile .
docker run --rm --network portablecheck_lab -v portablecheck_client:/run/key:ro \
  -e PORTABLE_TEST_KEY="$fp" portablecheck-tests python -m pytest -q -p no:cacheprovider tests/test_portable.py
```

Полный прогон проекта дал 319 автономных и 6 интеграционных успешных тестов.
Два интеграционных теста выполнены на этом стенде и четыре на двух отдельных
Python-стендах. Java и парные IPv4/IPv6-сокеты проверены модульными тестами.
Наличие произвольного Node.js или Java-процесса не является основанием для
управления им. Допустимые формы запуска перечислены в [описании Ops](ops.md).
