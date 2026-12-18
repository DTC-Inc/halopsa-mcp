-- The MCP surface's OAuth 2.1 authorization server, one per organization (every route is under /o/<slug>/): registered clients,
-- the person's consent, one-time codes and the tokens this server issues. Tokens, codes and consent tickets are stored only as
-- SHA-256 hashes, so a database read can't be replayed as a credential. docs/protocol.md, "The MCP surface".

-- A client registered through POST /o/<slug>/oauth/register. Public clients only. Redirect URIs are stored exactly as sent and
-- matched exactly. A client belongs to the org it registered with: its id means nothing at another org.
create table hmcp.mcp_client (
  client_id     text primary key,
  org_id        uuid not null references hmcp.org (id) on delete cascade,
  client_name   text not null,
  redirect_uris text[] not null check (cardinality(redirect_uris) between 1 and 10),
  created_at    timestamptz not null default now(),
  unique (org_id, client_id)
);
alter table hmcp.mcp_client enable row level security;
alter table hmcp.mcp_client force row level security;
create policy org_isolation on hmcp.mcp_client for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- A person's standing yes to one client.
create table hmcp.mcp_grant (
  org_id       uuid not null,
  agent_id     bigint not null,
  client_id    text not null,
  granted_at   timestamptz not null default now(),
  primary key (org_id, agent_id, client_id),
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade,
  foreign key (org_id, client_id) references hmcp.mcp_client (org_id, client_id) on delete cascade
);
alter table hmcp.mcp_grant enable row level security;
alter table hmcp.mcp_grant force row level security;
create policy org_isolation on hmcp.mcp_grant for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- An authorize request waiting for the person's yes, after their Halo sign-in, keyed by the hash of the ticket in the consent page.
create table hmcp.mcp_consent (
  ticket_hash    bytea primary key,
  org_id         uuid not null,
  agent_id      bigint not null,
  client_id      text not null,
  redirect_uri   text not null,
  code_challenge text not null,
  state          text not null,
  resource       text,
  browser_hash   bytea not null,
  expires_at     timestamptz not null,
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade,
  foreign key (org_id, client_id) references hmcp.mcp_client (org_id, client_id) on delete cascade
);
alter table hmcp.mcp_consent enable row level security;
alter table hmcp.mcp_consent force row level security;
create policy org_isolation on hmcp.mcp_consent for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- A one-time authorization code, bound to the client, redirect URI, PKCE challenge and the person. `id` names the token family
-- everything issued from it belongs to, so a code used twice can take back what its first use issued.
create table hmcp.mcp_code (
  code_hash      bytea primary key,
  id             uuid not null unique default gen_random_uuid(),
  org_id         uuid not null,
  agent_id      bigint not null,
  client_id      text not null,
  redirect_uri   text not null,
  code_challenge text not null,
  resource       text,
  created_at     timestamptz not null default now(),
  expires_at     timestamptz not null,
  used_at        timestamptz,
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade,
  foreign key (org_id, client_id) references hmcp.mcp_client (org_id, client_id) on delete cascade
);
alter table hmcp.mcp_code enable row level security;
alter table hmcp.mcp_code force row level security;
create policy org_isolation on hmcp.mcp_code for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- A token family: everything one authorize leads to. The family carries what must hold across rotations: the absolute end of its
-- life, never extended by a refresh, and whether it has been revoked. A revoke takes a lock on this row and a token is issued
-- only while it is live, in one transaction.
create table hmcp.mcp_family (
  family_id    uuid primary key,
  org_id       uuid not null,
  agent_id     bigint not null,
  client_id    text not null,
  started_at   timestamptz not null default now(),
  expires_at   timestamptz not null,
  revoked_at   timestamptz,
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade,
  foreign key (org_id, client_id) references hmcp.mcp_client (org_id, client_id) on delete cascade,
  unique (org_id, family_id)
);
create index mcp_family_person on hmcp.mcp_family (org_id, agent_id);
alter table hmcp.mcp_family enable row level security;
alter table hmcp.mcp_family force row level security;
create policy org_isolation on hmcp.mcp_family for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- An access token (1 hour) or a refresh token (30 days). A refresh token is single-use: `used_at` marks it rotated, and presenting
-- a rotated one revokes the whole family.
create table hmcp.mcp_token (
  id           uuid primary key default gen_random_uuid(),
  family_id    uuid not null,
  org_id       uuid not null,
  agent_id     bigint not null,
  client_id    text not null,
  kind         text not null check (kind in ('access', 'refresh')),
  token_hash   bytea not null unique,
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null,
  used_at      timestamptz,
  revoked_at   timestamptz,
  foreign key (org_id, agent_id) references hmcp.person (org_id, halo_agent_id) on delete cascade,
  foreign key (org_id, client_id) references hmcp.mcp_client (org_id, client_id) on delete cascade,
  foreign key (org_id, family_id) references hmcp.mcp_family (org_id, family_id) on delete cascade
);
create index mcp_token_family on hmcp.mcp_token (family_id);
create index mcp_token_person on hmcp.mcp_token (org_id, agent_id);
alter table hmcp.mcp_token enable row level security;
alter table hmcp.mcp_token force row level security;
create policy org_isolation on hmcp.mcp_token for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());
