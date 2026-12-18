-- The core: the schema, the scope functions every row-level-security policy reads, organizations, people, and the audit log.
-- docs/protocol.md, "Organizations and isolation". Everything this server owns lives in schema `hmcp`.
--
-- ISOLATION. Every table that holds an organization's data carries `org_id`, has row-level security enabled AND forced (so the
-- table's owner is bound too; a superuser or a role with BYPASSRLS is not, and the server refuses to start as one), and one policy:
-- a row is visible and writable only when `org_id` is the organization the transaction was scoped to (`app.org`), or the
-- transaction is in the system scope (`app.scope = 'system'`: the refresher, the purge, the operator's `org add`). A session that
-- sets nothing sees nothing. The scope is a convention the application keeps (hmcp_platform::scope), not a second database role:
-- code that can run arbitrary SQL on this pool could set it. Agent code in the sandbox can't: it reaches the database only
-- through the broker.
do $$ begin if not exists (select 1 from pg_namespace where nspname = 'hmcp') then create schema hmcp; end if; end $$;

create function hmcp.cur_org() returns uuid language sql stable as $$ select nullif(current_setting('app.org', true), '')::uuid $$;
create function hmcp.in_system_scope() returns boolean language sql stable as $$ select coalesce(current_setting('app.scope', true), '') = 'system' $$;

-- An organization is one Halo instance. Its client secret is never here, only the name it has in the key store.
create table hmcp.org (
  id                uuid primary key default gen_random_uuid(),
  slug              text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  name              text not null,
  -- https://host[:port], lower case, no path: what hmcp_platform::egress approved when the operator registered it. (http is
  -- allowed by the check only so a test can point an org at a fake Halo on loopback; the egress guard refuses it in every real build.)
  halo_base_url     text not null check (halo_base_url ~ '^https?://[^/?#@]+$'),
  -- Hosted Halo only: the `tenant` parameter of the authorize and token requests. Empty on-premise.
  halo_tenant       text not null default '',
  halo_client_id    text not null check (halo_client_id <> ''),
  halo_secret_ref   text not null check (halo_secret_ref ~ '^[A-Za-z0-9-]{1,127}$'),
  -- What the sign-in asks Halo for: the narrowest that works, never `all`. Space-separated.
  halo_scope        text not null default 'read:tickets read:agents offline_access' check (halo_scope !~ '(^| )all( |$)'),
  -- Hosted (*.halopsa.com) or an on-premise host the operator approved by name.
  on_premise_approved boolean not null default false,
  state             text not null default 'active' check (state in ('active', 'paused')),
  created_at        timestamptz not null default now(),
  unique (halo_base_url, halo_tenant)
);
alter table hmcp.org enable row level security;
alter table hmcp.org force row level security;
-- An org row is read by its own scope (its Halo URL, client id and the NAME of its client secret), and by the system scope (the
-- refresher and the operator's `org` commands, which walk the orgs one by one). No org scope reads another org's row, and no scope
-- but the system one lists them. Only the system scope writes.
create policy org_read on hmcp.org for select using (id = hmcp.cur_org() or hmcp.in_system_scope());
create policy org_insert on hmcp.org for insert with check (hmcp.in_system_scope());
create policy org_update on hmcp.org for update using (hmcp.in_system_scope()) with check (hmcp.in_system_scope());
create policy org_delete on hmcp.org for delete using (hmcp.in_system_scope());

-- The one thing that reads an org before the request's scope can be set: the slug in the path. It is exact-match (it can't list),
-- and it returns only what the route needs to decide: id, state, Halo host and tenant. Never the client id or the secret's name.
-- It is the single place that steps into the system scope, for the length of this one statement, and puts the caller's scope back.
-- (SECURITY DEFINER wouldn't help: the table is FORCEd, so its owner is bound as well.)
create function hmcp.org_resolve(p_slug text) returns table (id uuid, state text, halo_base_url text, halo_tenant text)
language plpgsql as $$
declare prev text := coalesce(current_setting('app.scope', true), '');
begin
  perform set_config('app.scope', 'system', true);
  return query select o.id, o.state, o.halo_base_url, o.halo_tenant from hmcp.org o where o.slug = p_slug;
  perform set_config('app.scope', prev, true);
end $$;

-- A person is a Halo agent of one organization, and is KEYED by (org, Halo agent id), never by email: any org's Halo admin can
-- create an agent with someone else's address, so the address is display only. Every table that names a person carries the pair,
-- as one foreign key, so a row can't join org A to an agent of org B.
create table hmcp.person (
  org_id         uuid not null references hmcp.org (id),
  halo_agent_id  bigint not null,
  name           text not null,
  email          text not null default '',
  created_at     timestamptz not null default now(),
  last_seen_at   timestamptz not null default now(),
  primary key (org_id, halo_agent_id)
);
alter table hmcp.person enable row level security;
alter table hmcp.person force row level security;
create policy org_isolation on hmcp.person for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

-- The audit log: append-only, and hash-chained PER ORGANIZATION (an org's chain is the rows with its org_id; the rows with none are
-- the system's own chain), so one org's reader can verify its own log and no org's rows are needed to check another's. The trigger
-- reads the previous row of the same chain under the inserting transaction's scope, which is why a chain never spans two orgs.
create sequence hmcp.audit_event_id;
create table hmcp.audit_event (
  id           bigint primary key,
  org_id       uuid references hmcp.org (id),
  at           timestamptz not null default clock_timestamp(),
  actor        text not null,
  actor_kind   text not null check (actor_kind in ('person', 'app', 'schedule', 'job', 'system')),
  action       text not null,
  target       text,
  detail       jsonb not null default '{}',
  request_id   text,
  prev_hash    bytea,
  hash         bytea not null
);
create index audit_event_org on hmcp.audit_event (org_id, id);
alter table hmcp.audit_event enable row level security;
alter table hmcp.audit_event force row level security;
create policy org_isolation on hmcp.audit_event for all
  using (org_id = hmcp.cur_org() or hmcp.in_system_scope()) with check (org_id = hmcp.cur_org() or hmcp.in_system_scope());

create function hmcp.audit_event_hash(prev bytea, id bigint, org uuid, at timestamptz, actor text, actor_kind text, action text, target text,
                                      detail jsonb, request_id text) returns bytea language sql immutable as $$
  select sha256(coalesce(prev, ''::bytea) || convert_to(concat_ws(chr(31), id::text, coalesce(org::text, ''), (extract(epoch from at) * 1000000)::bigint::text,
    actor, actor_kind, action, coalesce(target, ''), detail::text, coalesce(request_id, '')), 'UTF8'))
$$;

-- The first row of one chain (an org's, or the system's when `org` is null) whose hash doesn't hold, or null when all do.
-- Under row-level security it sees the rows the caller's scope allows, so call it scoped to the org being checked.
create function hmcp.audit_verify(org uuid) returns bigint language sql stable as $$
  select id from (
    select id, hash, prev_hash, lag(hash) over (order by id) as expected_prev,
           hmcp.audit_event_hash(prev_hash, id, org_id, at, actor, actor_kind, action, target, detail, request_id) as computed
    from hmcp.audit_event where org_id is not distinct from org) c
  where computed <> hash or prev_hash is distinct from expected_prev
  order by id limit 1
$$;

create function hmcp.audit_event_chain() returns trigger language plpgsql as $$
declare last bytea;
begin
  perform pg_advisory_xact_lock(hashtext('hmcp.audit_event'), hashtext(coalesce(new.org_id::text, '')));
  new.id := nextval('hmcp.audit_event_id');
  new.at := clock_timestamp();
  select hash into last from hmcp.audit_event where org_id is not distinct from new.org_id order by id desc limit 1;
  new.prev_hash := last;
  new.hash := hmcp.audit_event_hash(last, new.id, new.org_id, new.at, new.actor, new.actor_kind, new.action, new.target, new.detail, new.request_id);
  return new;
end $$;
create trigger audit_event_chain before insert on hmcp.audit_event for each row execute function hmcp.audit_event_chain();

create function hmcp.audit_event_refuse() returns trigger language plpgsql as $$
begin
  raise exception 'hmcp.audit_event is append-only';
end $$;
create trigger audit_event_no_update before update or delete on hmcp.audit_event for each row execute function hmcp.audit_event_refuse();
create trigger audit_event_no_truncate before truncate on hmcp.audit_event for each statement execute function hmcp.audit_event_refuse();
