-- A Halo sign-in in flight: from our /oauth/authorize, out to the person's Halo, and back to the callback. Keyed by the SHA-256 of
-- the random state sent to Halo (the state itself is never stored). The PKCE verifier waits here, ten minutes at most, and the
-- request the MCP client made (client, redirect URI, challenge, state) rides with it so the callback can finish it. A sign-in is bound to the
-- browser that began it: only the SHA-256 of a random cookie value is kept, and a callback without the matching cookie is refused.
create table hmcp.halo_login (
  state_hash      bytea primary key,
  org_id          uuid not null references hmcp.org (id) on delete cascade,
  verifier        text not null,
  browser_hash    bytea not null,
  client_id       text not null,
  redirect_uri    text not null,
  code_challenge  text not null,
  client_state    text not null,
  resource        text,
  expires_at      timestamptz not null
);
create index halo_login_expiry on hmcp.halo_login (expires_at);
alter table hmcp.halo_login enable row level security;
alter table hmcp.halo_login force row level security;
create policy org_isolation on hmcp.halo_login for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());
