# HaloPSA MCP Server

The Halo engine of DTC, shipped first as a standalone MCP server. A person adds the server in an MCP client, signs in with their own HaloPSA account, and calls go to Halo with their identity. dtc-mcp later depends on this repo, never the reverse. Halo enhancement 1213783.

**Status (branch `feature/1213783-halo-harness`):** the layout, the per-organization schema and the engine seam are in. Halo sign-in, the MCP endpoint and the read-only tools (`whoami`, `search_tickets`, `get_ticket`) are in too; the code-mode engine (describer, broker) is built on `feature/1213783-engine`. Until a restricted agent's token is shown restricted on the dev instance, nothing here claims that calls "run with their Halo permissions".

## Architecture

Cargo workspace. The default members are what ships; the parked crates are not built by default.

| Crate | Purpose |
|-------|---------|
| `halo-engine` | The engine's seam: `Transport`, `Clock`, `AuditSink` traits and the `Caller` type. No storage, HTTP or web dependencies; a test enforces it. |
| `hmcp-platform` | Config, key provider (Azure Key Vault or local for dev), egress guard (pinned host, no private addresses), per-org scope, audit chain. |
| `hmcp-store` | Sealed refresh-token storage, leases and the refresher, all keyed by (org, Halo agent id). |
| `hmcp-oauth` | The OAuth client towards Halo (PKCE, token exchange). |
| `hmcp-spec`, `hmcp-sandbox` | OpenAPI-to-operations description and the QuickJS sandbox for the engine. |
| `halopsa-mcp` | The server binary. |
| `hmcp-common`, `hmcp-db-postgres`, `hmcp-embedder` | Parked semantic search (ticket embeddings). Out of the default build; none of the sign-in or token code lives here. |

The shared crates are plain copies from dtc-mcp commit `eba832c` (branch `feature/1200750-dtc-mcp-platform`), renamed `dtcmcp-*` to `hmcp-*`, with Entra replaced by the org and Halo agent model.

## Rules the code keeps

- **Organization is the boundary.** Every org-owned table has `org_id` with row-level security enabled **and forced**; the scope is set per transaction (`hmcp.cur_org()`); unset sees nothing. The database role must not be a superuser or hold BYPASSRLS.
- **A person is (org, Halo agent id)**, never an email. Seal AAD, caches and locks are keyed by it.
- **Only the Halo refresh token is stored, sealed.** No access token is ever written to a table. A refused refresh marks the person "needs sign-in" and revokes their MCP sign-in family; there is no fallback.
- **Halo's host is pinned per org and untrusted input.** All egress goes through the guard.
- **Runs store ids, calls and outcome only**, never results, arguments or console output.
- **Audit chain per org**, verified per org.

## Building and testing

```bash
export CARGO_TARGET_DIR="$(cargo-target-dir)/halopsa-mcp"
cargo clippy --all-targets -- -D warnings
TEST_DATABASE_URL=postgres://... cargo test      # a throwaway Postgres; tests create and drop their own databases
```

## Ownership and rules

Moved from `bees-roadhouse` to `DTC-Inc` on 2026-10-22. Apis owns it. The DTC KB governs it: the DevOps book's *Approved Languages & Stack*, *Branching Strategy* and PR process, never the Roadhouse DevOps book.

- **Rust**, on this workspace (KB page 1263).
- **Single `main`.** No staging tier exists yet; move to `development` + `release` when a staging deployment does.
- **Writes to Halo** go through the engine's gated path, never a plain tool. The first server ships read-only.
- Decision record: D-055 in the Nate and Apis working journal (kb.dtctoday.com, book 4137).

## Credentials never live in code

No key, password, token, connection string, installer or enrollment token goes into this repo: not in code, tests, samples, comments, commit messages or PR descriptions. Credentials live in a vault (1Password, Azure Key Vault, Windmill secret variables, NinjaOne script variables or CI secrets) and code reads them at run time; a reference such as `op://vault/item/field` is fine to commit. A credential found in code is leaked: rotate it first, then remove it from the code, and record the location and type (never the value) on a Halo ticket. The standard: https://kb.dtctoday.com/books/developer-operations-devops/page/credentials-never-live-in-code-the-standard
