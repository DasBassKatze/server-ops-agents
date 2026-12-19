SELECT 'CREATE ROLE rewards_app LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='rewards_app') \gexec
SELECT 'CREATE DATABASE club' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='club') \gexec
\connect club
BEGIN;
SELECT to_regclass('rewards.members') IS NULL AS fresh \gset
\if :fresh
CREATE SCHEMA rewards;
CREATE TABLE rewards.members (
    member_uuid uuid PRIMARY KEY,
    reward_points bigint NOT NULL CHECK (reward_points>=0),
    sandbox boolean NOT NULL
);
CREATE TABLE rewards.purchases (
    receipt_no text PRIMARY KEY,
    buyer uuid NOT NULL REFERENCES rewards.members(member_uuid) ON DELETE RESTRICT
);
CREATE TABLE rewards.telemetry (payload jsonb, samples integer[]);
CREATE TABLE public.members (member_uuid uuid PRIMARY KEY, reward_points bigint);
INSERT INTO rewards.members VALUES
 ('10000000-0000-4000-8000-000000000001',40,false),
 ('10000000-0000-4000-8000-000000000002',70,false),
 ('10000000-0000-4000-8000-000000000003',0,true),
 ('10000000-0000-4000-8000-000000000004',5,true);
INSERT INTO rewards.purchases VALUES ('R-42','10000000-0000-4000-8000-000000000004');
INSERT INTO rewards.telemetry VALUES ('{"count":3}',ARRAY[1,2,3]);
INSERT INTO public.members VALUES ('10000000-0000-4000-8000-000000000001',999);
GRANT USAGE ON SCHEMA rewards TO rewards_app;
GRANT SELECT ON rewards.members TO rewards_app;
\endif
COMMIT;
