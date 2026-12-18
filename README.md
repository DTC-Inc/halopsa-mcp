# halopsa-mcp

A [Model Context Protocol](https://modelcontextprotocol.io/) server for [HaloPSA](https://halopsa.com/), written in Rust. You add it as a connector in an MCP client, sign in with your own HaloPSA account, and the client can read Halo through it.

> **Status:** work in progress on branch `feature/1213783-halo-harness`. The layout and the per-organization data model are in place; Halo sign-in, the MCP endpoint and the first read-only tools are landing on the same branch. The 18-tool, SSE-era server that used to live here is gone, replaced by this one.

## How it works

- Each organization (a Halo instance) is registered once by an operator. The operator registers a Halo application on that instance and gives this server its client id and the *name* of its secret in the key store.
- Each organization has its own connector address: `<public url>/o/<org slug>/mcp`. A person adds that address in their MCP client and is sent to their own Halo to sign in. This server is the MCP client's authorization server (registered redirect addresses matched exactly, PKCE S256, consent, opaque hashed tokens); behind it, the person signs in at their organization's Halo.
- Only the person's Halo **refresh token** is kept, sealed with a key from Azure Key Vault. The access token lives in memory for at most fifteen minutes.
- If Halo refuses the refresh, the person is marked "needs sign-in" and their MCP sign-in is revoked. Nothing falls back to another identity.

## Layout

Cargo workspace; see [CLAUDE.md](CLAUDE.md) for the crate table and the rules the code keeps. `halo-engine` is the seam the later engine work (describer, broker) builds on; the shared crates are copies from dtc-mcp commit `eba832c`.

The semantic-search crates (`hmcp-common`, `hmcp-db-postgres`, `hmcp-embedder`) are parked: they are not in the default build and no longer hold any sign-in or token code.

## Running locally

Copy `.env.example` to `.env`, fill in the placeholders, and:

```bash
docker compose up -d
```

Local keys (`HMCP_KEYS_PROVIDER=local`) are for development only; the server refuses them when `HMCP_ENV=prod`.

## Credentials

Nothing in this repo is a credential. See the section at the end of [CLAUDE.md](CLAUDE.md).
