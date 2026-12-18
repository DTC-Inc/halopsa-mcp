# halopsa-mcp: the contract

The one place the crates and the routes agree. Change it here first, then in the code. The design paper is Apis's `halo-code-mode-design.md`; this file says what is built.

## What it is

An MCP server for HaloPSA. A person adds `https://<server>/o/<org>/mcp` in an MCP client, signs in with their own HaloPSA account (authorization code with PKCE at their organization's own Halo), and every call runs **as that person**. The server holds a person's Halo refresh token sealed, never an access token at rest, and never a shared service account.

An **org** is one Halo instance: its address, its tenant name (hosted Halo), its Halo application's client id, and the *name* of its client secret in the key store.

## Crates

| Crate | Owns | Depends on |
|---|---|---|
| `hmcp-platform` | config, `keys` (Key Vault wrap and named secrets), `egress` (the outbound-address guard), `scope` (the per-transaction org scope), `audit` (a hash chain per org), migrations, `testing` | |
| `hmcp-oauth` | the generic authorization-code + PKCE client and refresh | |
| `hmcp-store` | the `connection` table, envelope sealing, the lease, the refresher, rotation, `Subject{org, agent}` | platform, oauth |
| `hmcp-spec`, `hmcp-sandbox` | OpenAPI parsing and the QuickJS host, for the engine | none |
| `halo-engine` | the engine's traits (`Transport`, `Clock`, `AuditSink`) and nothing that touches a database, a socket or the network (a test fails the build if it does) | |
| `halopsa-mcp` | the server: routes, sign-in, MCP endpoint, tools, the operator commands | all |

## Routes (every one carries the org)

| Route | What |
|---|---|
| `POST /o/{slug}/mcp` | MCP over Streamable HTTP, stateless JSON-RPC. `GET` and `DELETE` are 405 |
| `POST /o/{slug}/oauth/register` | dynamic client registration, public clients only, per address, per org and in total rate limits |
| `GET /o/{slug}/oauth/authorize` | sends the person to their org's Halo |
| `GET /o/{slug}/halo/callback` | Halo sends them back; then their first yes for this client |
| `POST /o/{slug}/oauth/authorize/consent` | the yes, bound to the browser that signed in |
| `POST /o/{slug}/oauth/token` | authorization code and refresh, with rotation |
| `/o/{slug}/.well-known/oauth-authorization-server`, `/o/{slug}/.well-known/oauth-protected-resource` and the two path-inserted forms | metadata; the issuer is `<public>/o/<slug>` |
| `GET /healthz` | liveness |

An unknown or paused slug answers like a missing token: 401 on `/mcp`, 404 elsewhere. A token works only at the path of the org that issued it.

## The sign-in, step by step

1. The client registers (`/oauth/register`) and goes to `/oauth/authorize` with PKCE S256 and an exactly-registered redirect URI.
2. The server writes one `halo_login` row (single use, 10 minutes) binding the org, the client, its redirect URI, its challenge and state, our own Halo PKCE verifier, and the hash of a flow-cookie nonce; it redirects to **that org's** Halo.
3. Halo returns to `/o/<slug>/halo/callback`. The state is spent first, under that org's scope. A callback without the starting browser's cookie is refused before Halo is asked anything.
4. The code is exchanged at that org's token URL only. Halo must return a refresh token. The server reads the agent from Halo with the new token; that agent id is who signed in.
5. The first time for a client, the person sees a consent page naming the org, the Halo instance, their Halo name and where their browser will go. A yes is a standing grant per (org, agent, client).
6. The server issues its own one-use code; the client exchanges it (PKCE again) for an MCP access token (1 hour) and refresh token (rotated on use; a reuse revokes the whole family). A family ends 7 days after it began whatever refreshes follow.

## Tokens

- MCP tokens are opaque, stored as hashes, prefixed `mcpat_` / `mcprt_`, and live in a *family* per authorization.
- The Halo access token is a lease of at most 15 minutes, in memory only. Every refresh re-reads the agent: a disabled or different agent ends that person's connection and revokes every MCP family of theirs. Nothing falls back to another credential.
- A person whose Halo sign-in has ended gets a 401 with `error="invalid_token"`; the client reconnects, which sends them to Halo again.

## Tools (read-only)

`whoami`, `search_tickets`, `get_ticket` (with the workflow actions its current step offers to agents). No tool writes. A run row keeps the person, the tool and the outcome: never the arguments or the result.

## Operating it

`halopsa-mcp org add --slug S --name N --url https://x.halopsa.com --client-id ID [--tenant T] [--scope "…"] [--approve-on-premise]` reads the client secret from stdin. An org is refused when its address fails the egress guard, when it isn't hosted Halo and the operator didn't approve it, when the scope is `all`, or when Halo grants `client_credentials` to its application. `org list`, `org pause SLUG`, `org resume SLUG`.

## Where the data lives

| Store | Holds | Who can reach it |
|---|---|---|
| Postgres `hmcp` schema | people (org, agent id, name, email), sealed refresh tokens, MCP client registrations and hashed tokens, consent grants, audit chain, run ids and outcomes | the server's role, which is not a superuser and does not bypass row-level security; every org-owned table is forced-RLS on `org_id` |
| Key Vault | the wrapping key (RSA) and each org's Halo client secret, by name | the server's workload identity |
| Memory | Halo access tokens (≤ 15 minutes), a rate-limit counter | the process |
| Logs | request ids and outcomes; never a token, a ticket's text or a secret | |
