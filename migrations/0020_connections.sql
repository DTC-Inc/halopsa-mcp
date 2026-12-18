-- One person's link to Halo: at most one refresh token, encrypted. docs/protocol.md, "Connections and the lease".
-- The ciphertext is AES-256-GCM under a data key made for the row, the data key wrapped by the key store's non-exported key, the
-- additional data `org|person|vendor` (the ids), so a ciphertext moved to another person's row, or another org's, doesn't open.
-- The Halo access token is never here: it lives in the process's memory only.
create table hmcp.connection (
  id                   uuid primary key default gen_random_uuid(),
  org_id               uuid not null,
  agent_id             bigint not null,
  vendor               text not null,
  state                text not null default 'connected' check (state in ('connected', 'needs_sign_in', 'revoked')),
  token_ciphertext     bytea,
  token_nonce          bytea,
  wrapped_dek          bytea,
  kek_name             text,
  kek_version          text,
  scopes               text[] not null default '{}',
  connected_at         timestamptz not null default now(),
  access_expires_at    timestamptz,
  refresh_expires_at   timestamptz,
  last_refreshed_at    timestamptz,
  next_refresh_at      timestamptz,
  refresh_failures     integer not null default 0,
  needs_sign_in_reason text,
  refresh_lease_id     uuid,
  refresh_lease_until  timestamptz,
  updated_at           timestamptz not null default now(),
  -- The person must belong to the same org: the pair is a foreign key, so a row can't join org A to person B.
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade,
  unique (org_id, agent_id, vendor),
  constraint token_only_when_connected check (state = 'connected' or token_ciphertext is null)
);
create index connection_due on hmcp.connection (next_refresh_at) where state = 'connected';
alter table hmcp.connection enable row level security;
alter table hmcp.connection force row level security;
create policy org_isolation on hmcp.connection for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());
