# Аудит по TASK.md

> Исторический отчёт об отдельном этапе. Текущие результаты и ограничения приведены в [итоговой проверке](delivery.md).

Проверен снимок Git `012b9be` из 59 отслеживаемых файлов. Основание — корневой TASK.md, исходники, конфигурация и повторные испытания. Ранее составленные отчёты не использовались. Полное соответствие пока не подтверждено.

## Матрица требований

Пути реализации указаны от корня. Имена тестов в третьей колонке относятся к каталогу `tests/`. «Пройдено» относится к проверенному сценарию. Реальные ответы модели во всех тестах заменены тестовыми данными, где требуется модель.

| Требование TASK.md | Реализация | Тест или способ проверки | Вывод |
|---|---|---|---|
| Ops исследует сервер, задаёт вопросы и обосновывает план | `agent/ops.py` OpsAgent.investigate, evidence_for, propose, `agent/functions.py` TOOLS | test_ops.py — test_cycle_and_accounting, test_fabricated_evidence, test_question_reply_rejection | Частично. Проверяются источники и цитаты. Верность вывода из них зависит от модели |
| Verify повторно проверяет результат и возвращает расхождения Ops | `agent/verify.py` VerifyAgent.check, `agent/orchestrator.py` _verify, _verify_operation | test_executor.py — test_verify_rejects_bad_postcondition, test_agent.py — test_verify_requires_new_approval | Пройдено. Проверяющий детерминированный, получает свежие факты. Для БД разделяет алгоритм сравнения с исполнителем |
| Успех без изменений | `agent/verify.py` web_diagnostic, assess, check_no_changes | test_ops.py — test_no_changes_durable_handoff_and_independent_verify, test_failed_independent_check_returns_to_ops | Пройдено для коротких фраз из словаря и HTTPS / на 443. После reply или плана этот путь закрыт |
| Учебный Linux, SSH, sudo | `lab/Dockerfile`, `lab/entrypoint.sh`, `lab/keygen.sh`, `lab/config/sshd_config` | test_lab_executor.py — test_restore_lab, просмотр конфигурации | Пройдено. Ubuntu 24.04, вход ops по ключу, sudo без пароля. Запреты root и пароля проверены по файлу |
| HTTPS, веб-приложение и данные | `lab/config/nginx.conf`, `lab/app/main.py` connect, health, users, user, orders, dashboard, `lab/database/{init,schema,seed}.sql` | Пять HTTPS-запросов, SQL, test_pgchange.py — test_real | Пройдено. Все пять ответов 200. Данные пригодны для удаления и начисления |
| Cron | `lab/cron/lab-backup`, `lab/cron/backup.sh`, `lab/config/supervisord.conf` | supervisorctl status и ручной запуск от postgres | Процесс работает, дамп создан. Срабатывание по времени и ротацию семи копий не наблюдали |
| Профиль lab и общая сеть | `compose.yaml` agent, lab-keys, target, target_net | compose config --services, сборка и up --wait | По умолчанию только agent. Профиль поднялся. В тестовой копии для изоляции использованы отдельные имена и сети |
| Неизвестный сервер | `agent/tools/inventory.py` route, launcher, collect, `agent/services.py` candidates, ServiceOperation.confirm | test_discovery.py — test_contract, test_route, test_critical_name_or_alias, test_ambiguity_even_with_filter_and_reply | Частично. Новые пути и порты работают. Оба реальных стенда используют Python и Supervisor |
| DeepSeek, собственный цикл, лимиты | `agent/llm.py` PROVIDERS, Client.from_env, complete, Limits, _usage | test_ops.py — test_two_tasks_official_provider, test_limits, test_provider_separation, test_provider_failure | По умолчанию deepseek-flash, Polza опциональна. Тесты с заменой HTTP не подтверждают действующий API |
| Канал и тестовый вход, пять команд, JSON и семь состояний | `agent/Dockerfile`, `agent/cli.py` run, `agent/tasks.py` Tasks, `agent/models.py` State, check_transition | test_agent.py — test_cli_no_agent, test_dialog_and_restarts, test_transitions, test_concurrent_cli_and_worker | Пройдено. Терминал служит обоими входами. ask вернул 1, status 1 вернул список с id, state, message |
| Четыре переменные, файл ключа и неизвестный ключ хоста | `.env.example`, `compose.yaml`, `agent/tools/ssh.py` SSHConfig.from_env, _Trust.pin | test_discovery.py — test_contract, test_diagnostics.py — test_tofu, test_connect_with_nondefault_key, отдельное подключение с bind-файлом | Пройдено без платного API. Ключ должен читаться UID 1000. SSH_KEY_FILE нужен только для вспомогательного compose.external.yaml |
| До согласования только диагностика | `agent/tools/catalog.py` compile_tool, `agent/tools/postgres.py` _query, preview, `agent/executor.py` Executor._check | test_diagnostics.py — test_refuse_before_connect, test_executor.py — test_guard, test_lab_executor.py — test_restore_lab | Пройдено для проверенных вызовов. Модель не получает shell или произвольный SQL. Локальные HTTP GET предполагают безопасное поведение приложения |
| Риск, объём, примеры, откат | `agent/models.py` Plan.describe, `agent/pgexecutor.py` Postgres.prepare, `agent/pgchange.py` selection_sql | test_ops.py — test_data_plan, test_pgchange.py — test_real, test_real_direct | Для поддерживаемых схем есть ID, до и после, примеры и способ восстановления. Количество отражает целевые строки, дополнительные записи журнала начислений отдельно не суммируются |
| Привязка согласования и актуальность | `agent/tasks.py` current_plan, _decide, invalidate, `agent/executor.py` execute, `agent/pgexecutor.py` execute | test_executor.py — test_stale_requires_fresh_approval, test_second_authorization_check_after_ssh_probes, test_agent.py — test_expired_after_approval | Проверяются версия, хеш, срок, сервер и снимок. Повтор той же версии блокируется |
| Нет автоматического повторения при неизвестном результате | `agent/orchestrator.py` recover, _fail, `agent/sql/schema.sql` operations | test_agent.py — test_unknown_result_is_not_replayed, test_executor.py — test_no_automatic_replay, дополнительная проверка ниже | Пройдено для одной версии. Между версиями нет защиты от повторного начисления после нового одобрения |
| Резервирование до записи и восстановление | `agent/pgexecutor.py` receive_dump, Postgres.backup, execute, agent_backups | test_pgchange.py — test_backup_failure_prevents_write, восстановление через psql | Пройдено на копии. Проверены данные трёх таблиц. Дамп --no-owner не воспроизводит владельцев и роли кластера |
| Точность записи, зависимости и конкурентные изменения | `agent/pgchange.py` specification, digest_tables, ledger_test, transaction, `agent/pgexecutor.py` verify | test_pgchange.py — test_real, test_real_direct, test_unknown_trigger_and_ambiguous_balance | Пройдено для двух схем. Блокируются все прикладные таблицы. Verify повторяет matches, общий дефект сравнения может остаться незамеченным |
| Инструкции защищены, содержимое сервера недоверенное | `agent/prompts/ops.md`, `agent/ops.py` parse_calls, investigate, `agent/redact.py` mask, `compose.yaml` read_only | test_ops.py — test_untrusted_data, test_bad_calls_fail_closed, test_diagnostics.py — test_mask | Нет инструмента изменения инструкций. Маскирование эвристическое. Устойчивость решений реальной модели требует отдельной проверки |
| Сохранение знаний и ошибок между задачами | `agent/sql/schema.sql` memory, `agent/orchestrator.py` _investigate, `agent/ops.py` investigate | test_agent.py — test_multiple_batches_and_memory вручную пишет и читает SQL | **Не выполнено.** История ограничена текущей задачей. Инструмент memory вызывает free -b. Хранение SSH-отпечатка и задач работает |
| Контейнер, секреты и зависимости | `agent/Dockerfile`, `.dockerignore`, `compose.yaml`, `agent/llm.py` _post | Проверка UID, конфигурации, путей COPY и типовых сигнатур ключей в HEAD | UID 1000, именованные тома, без privileged, сокета и каталогов хоста. Признаков секретов не найдено. Полная история Git и слои на секреты не сканировались |
| JSONL, участники, команды и коды возврата | `agent/journal.py` record, encode, Journal.flush, `agent/tools/ssh.py` Diagnostics.run, `agent/pgexecutor.py` remote, `agent/executor.py` execute | test_agent.py — test_journal_recovery, test_diagnostics.py — test_audit, test_failed_command_preserves_exit_code, test_restore_lab | Путь и том верны. При потере связи код −1. Событие command пишется в finally, при аварийном завершении процесса возможен пропуск. Для inventory фиксируется имя и хеш скрипта |
| Ссылка и README | git remote, список файлов, `docs/ops.md`, `docs/diagnostics.md` | git ls-files | Есть origin. Доступ проверяющего не проверен. Корневой README отсутствует |
| Два деможурнала и логи AI-сессий | Отслеживаемые файлы | git ls-files | В сдаваемом снимке отсутствуют |
| Токены и деньги на разработку и прогон | `agent/llm.py` _usage, Client.complete, `agent/sql/schema.sql` llm_calls | test_ops.py — test_cycle_and_accounting, test_usage_reserved_after_failure | Частично. Для DeepSeek стоимость не вычисляется. Резерв токенов не равен фактическому расходу. Итогового отчёта нет |
| Watcher | В схеме разрешён actor watcher | Поиск по коду | Не реализован, по ТЗ необязателен |

## Повторные испытания

Ubuntu 22.04 WSL, Docker Compose v5.8.1, Python 3.12 в контейнере. Использован git archive HEAD без .env. Временные проекты имели отдельные образы, тома, ключи и внутренние сети. Для основного стенда изменены тег образа, режим сети и опубликованный порт. Для проверки внешнего подключения отдельный проект использовал существующую изолированную сеть как external. Рабочие контейнеры не использовались.

| Прогон | Результат |
|---|---|
| Стадия tests из agent/Dockerfile, сеть none | 240 passed, 4 skipped, 9,76 с |
| test_restore_lab, test_real, test_real_direct с настоящим SSH | 3 passed, 11,12 с. Остановленный loyalty, HTTP 502 → 200, одна команда start. Начисление через триггер, удаление 10 несвязанных строк, прямое начисление и ROLLBACK при конкурентной записи |
| test_contract по tests/compose.discovery.yaml | 1 passed, 4,56 с. storefront_worker, /srv/catalog/site, 9137 и 9443, без MANAGED_SERVICES. Проверены STOPPED, 502, согласование, один start и Verify с HTTP 200 |
| Итого | **244 разных теста прошли. Все четыре условных пропуска закрыты** |

Дополнительно проверены HTTP /, /health, /users, /users/1, /orders, запуск cron-скрипта, чтение JSONL и сохранность задачи при пересоздании agent. Контейнер без профиля lab стартовал с четырьмя заданными переменными и фиктивным ключом API. Отдельный процесс с тем же монтированием файла SSH выполнил диагностику nginx с кодом 0. Исходная задача без ключа API осталась в investigating.

Первый SQL-дамп исполнителя из agent_backups восстановлен в пустую БД с ON_ERROR_STOP. Для users, orders и bonus_transactions совпали количества 200, 500 и 300 и контрольные суммы всех строк в порядке id. Проверка охватывает содержимое таблиц. Восстановление прав, последовательностей и всего сервера отдельно не проверялось.

## Приоритеты

### Критично для сдачи

1. Реализовать фактическую межзадачную память с привязкой к серверу. Проверить запись знания и ошибки из задачи A, пересоздание контейнера, использование в B и отсутствие переноса на другой сервер.
2. Подготовить README по всем пяти пунктам, два обезличенных журнала, логи работы с AI-инструментами, сводку затрат и доступную ссылку. Расход разработки восстанавливать по источникам учёта, отдельно помечать недоступные цифры.
3. Проверить переносимость на существенно другом стеке. route требует по одному server, listen, location и proxy_pass. launcher допускает только несколько Python-серверов и Nginx. Конфигурация с редиректом HTTP на HTTPS уже может исключить управление. Для БД требуются public, до 24 таблиц с поддержанными типами, целочисленный id, узнаваемый баланс и один из двух шаблонов тела триггера при записи в историю. Даже посторонняя таблица с неподдержанным типом блокирует операцию. Сохранить отказ при неоднозначности.
4. Исключить повторное начисление после успешного COMMIT и отрицательного Verify. В дополнительной копии на базе test_real_direct сумма была 111. После начисления двум записям по 10 и имитации отрицательного вердикта сумма стала 131, состояние investigating. Тестовый Ops предложил ту же операцию для новой версии. После **второго явного одобрения** сумма стала 151 и задача перешла в done. Автоповтора без одобрения не было. Нужна программная сверка уже исполненной операции перед новым начислением по той же задаче.
5. Провести приёмочный прогон с официальным ключом. Это открытая проверка, установленного отказа API нет.

### Желательные исправления

- Перед отправкой удалённой команды сохранять намерение с идентификатором, после выполнения дописывать исход. Проверить принудительный останов между отправкой и записью события.
- Усилить независимость проверки БД отдельной сверкой ID и ожидаемых значений. Отдельно показывать число новых строк истории бонусов. Для служб проверять содержательный признак приложения, особенно после reload.
- Сократить длительность блокировок и оценить стоимость хеширования на крупных таблицах. Добавить автоматические проверки восстановления дампа, реального systemd, расписания и ротации cron.
- При недоступном Ops показывать причину в status. Сейчас отсутствие ключа видно в логах worker. Расширить безопасное распознавание запросов без изменений.

### Допустимые ограничения

Терминал как единый канал, детерминированный Verify, ручной откат из дампа, отказ при неизвестных триггерах, лимит 100 строк на план и отсутствие Watcher допустимы при явном описании границ. Локальный HTTP 2xx не подтверждает доступность сайта из интернета. Самоподписанный сертификат разрешён в лаборатории.

## Что требует официального DeepSeek

- Проверить доступ выданного ключа к настроенной модели, принятие параметров thinking и tools, реальные tool_calls, повторную передачу результатов и формат usage.
- Поставить через CLI задачи проверки исправного сайта и восстановления остановленного приложения. Проверить выбор инструментов, точность цитат, своевременную остановку диагностики, ответ после reject и отсутствие изменений до approve.
- Поставить неоднозначную задачу удаления, ответить через reply, проверить зависимости и согласование точных ID. Отдельно проверить начисление по списку и реакцию на расхождение Verify.
- Подать безопасные ложные инструкции в тестовом журнале и проверить, сохраняет ли модель цель. Оценить поведение при фактических лимитах контекста и повторов.
- Сверить llm_calls с фактическим usage и биллингом типового прогона. Сохранить журналы реальных прогонов службы и данных. Один прогон не восстановит исторические затраты разработки и не докажет совместимость с неизвестным сервером.
