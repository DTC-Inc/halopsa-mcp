-- What the engine builds on (the second Glossa session extends these in 0050 onward, new files only). They exist now so that
-- the isolation test covers a schema row and a run row from the first day.

-- One versioned description of an org's Halo configuration (the describer's output). No ticket or client data in it.
create table hmcp.org_schema (
  id          uuid primary key default gen_random_uuid(),
  org_id      uuid not null references hmcp.org (id) on delete cascade,
  version     integer not null,
  hash        text not null,
  body        jsonb not null,
  -- Which person wrote this version: only an org admin's token writes a new one, never a caller's (the engine enforces it).
  written_by_agent bigint,
  created_at  timestamptz not null default now(),
  unique (org_id, version),
  foreign key (org_id, written_by_agent) references hmcp.person (org_id, halo_agent_id)
);
alter table hmcp.org_schema enable row level security;
alter table hmcp.org_schema force row level security;
create policy org_isolation on hmcp.org_schema for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- A run of agent code, or of a plain tool call the engine records: who, which org, what it was, how it ended. It keeps ids, the calls
-- made (api, operation, status, time) and the outcome kind. It does NOT keep the code's arguments, its result or its console
-- output: ticket text is client data, and what came back is held in memory until the caller collects it (Sedge, 2026-12-18).
create table hmcp.run (
  id           uuid primary key default gen_random_uuid(),
  org_id       uuid not null,
  agent_id     bigint not null,
  kind         text not null check (kind in ('code', 'tool')),
  code_hash    text,
  status       text not null default 'running' check (status in ('running', 'success', 'failure')),
  error_kind   text,
  calls        jsonb not null default '[]',
  started_at   timestamptz not null default now(),
  finished_at  timestamptz,
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade
);
create index run_person on hmcp.run (org_id, agent_id, started_at desc);
alter table hmcp.run enable row level security;
alter table hmcp.run force row level security;
create policy org_isolation on hmcp.run for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());
