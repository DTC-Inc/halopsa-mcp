-- How an organization's Halo is hosted: `*.halopsa.com` (hosted), the customer's own domain in front of hosted Halo (it comes with
-- the tenant), or run by the customer (on-premise, no tenant). Replaces the one-bit `on_premise_approved`, which could not tell a
-- custom domain of hosted Halo from an on-premise host.
alter table hmcp.org add column hosting text not null default 'hosted' check (hosting in ('hosted', 'custom_domain', 'on_premise'));
update hmcp.org set hosting = 'on_premise' where on_premise_approved;
alter table hmcp.org drop column on_premise_approved;
