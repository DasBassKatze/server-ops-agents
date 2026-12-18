-- Выполняется от postgres до запуска приложения.
SELECT 'CREATE ROLE loyalty_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'loyalty_app') \gexec
SELECT 'CREATE DATABASE loyalty'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'loyalty') \gexec
\connect loyalty
BEGIN;
REVOKE ALL ON DATABASE loyalty FROM PUBLIC;
GRANT CONNECT ON DATABASE loyalty TO loyalty_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO loyalty_app;

-- Таблицы и начальные записи фиксируются вместе. Число строк не влияет на запуск.
SELECT to_regclass('public.users') IS NULL AS first_run \gset
\if :first_run
    \ir schema.sql
    \ir seed.sql
\endif
GRANT SELECT ON users, orders, bonus_transactions TO loyalty_app;
COMMIT;
