# The Halo engine (`crates/halo-engine`)

A pure library: Halo only through `Transport`, time through `Clock`, the record through `AuditSink`. No storage, no HTTP serving, no token (a test fails the build if one appears). Halo 1213783.

## Parts
- `describe`: reads an org's configuration into a versioned `OrgSchema` (`schema.rs`) with a SHA-256 hash. No ticket or client data. Lists page with `pageinate=true` + `page_size` + `page_no` (Halo applies the paging only when `pageinate` is sent). `describe` never stores; `publish` takes an `OrgAdmin` (made only from "Halo says this agent is an admin") and adds a version only when the hash changed. A caller's token can read for that caller; it can't replace the org's version.
- `interface`: TypeScript declarations from a schema (`halo.advance(ticket, "Install Triage", { "Billing Override": "Non-Billable" })`), carrying the schema hash. `allow_set` generates the vault's per-area allow-set (the action body keys the forms can set, never the suppressors) from the same schema version.
- `broker`: `advance`, `book_appointment`, `attach_file`. One path: schema-hash pin → read the ticket (its own step) → scope → workflow check → form check → build body → cap → intent row → ONE write (no retry) → read back.
- `guard`: the method and path allow-list every broker request passes: no DELETE or PUT, writes only to `/Actions`, `/Appointment`, `/Attachment`, no `_`-prefixed key (every Halo bypass flag begins with one), nothing named charge, billable, invoice or contract.
- `policy`: per-org data with safe defaults (`Policy::safe_default`); DTC's profile is `Policy::dtc_profile`.

## What dtcdev Halo returned (read-only, 2026-12-18) and what the describer builds on
- `/Outcome/{id}.fields[].techaction`: 1 optional, 3 mandatory (matches known Halo 400s). Codes 2 and 4 occur and are unproven: the engine treats them as required.
- `/FieldInfo/{id}.mandatory` is false even for mandatory fields: not used.
- `FieldInfo.actions_field_name` names the core field's key; only keys the v2 spec lists on Actions are written (others are `Unsupported`, and an action that needs one is refused by label).
- Custom fields (`custom: 1`) go in `customfields: [{id, value}]`. Pick-list options come from `/FieldInfo/{id}.values`.
- A workflow step's actions carry `action_id` (the outcome), `start_step`, `end_step`, `conditions`, `restricted`; a ticket's `workflow_step` is a step id.
- The read-only tool's "available actions" fails open (no step, or no start step, lists every action). The broker never uses it.

## What the dev writes showed (dtcdev, 2026-12-18, one test ticket of the ZZ test client and its test contact; every action hidden, unsent; closed after)
- **Halo's API is not a safety net for workflow or forms.** An action not offered at the ticket's step (Install Triage on a ticket still at Start) was accepted and logged, and the step did not move. Install Triage with all three code-3 core fields missing (Billing Override, Project / Ticket Type, Ticket Type) was accepted. So the broker's step and mandatory-field checks are the only ones that exist for those.
- Halo does refuse some: custom fields at code 3 ("Release Date is mandatory / Actual Changes is mandatory", 400), and a code-3 Private Note ("Private Note is mandatory"). A code-2 field (Re-assign on Need Staging) was NOT enforced (accepted without it). Code 4 (Note on Send EA) couldn't be tested: that action is refused first by an approval process that needs a chosen approver. The broker stays stricter than Halo (codes 2 and 4 required).
- **A scheduling action books an appointment by itself.** "Schedule Field Visit" (default appointment type 3) answered `action_appointment_id: 7`, and `/Appointment/7` is a "Reminder" for the agent the ticket was then assigned to (assigned by an earlier action's defaults), 30 minutes, with `inform_*` unset. `GET /Appointment?ticket_id=` did not list it (empty), so read an appointment back by id. The broker therefore refuses such actions unless the org allows them (`allow_appointment_actions`), returns `appointment_id` when allowed, and `book_appointment` is the deliberate path (inform flags forced false).
- **An attachment is not a JSON write.** `POST /Attachment` with a JSON array or object (`ticket_id`, `action_id`, `filename`, `data_base64`) answered 500 with an empty body and attached nothing. The spec lists no request body for it; it is probably multipart. `attach_file` is kept but unproven and should not be offered until a multipart transport is tried.
- Creating a ticket made Halo log a visible "Emailed Confirmation" action to the test contact's address; no action of mine logged an email.

## Refusal tests (`crates/halo-engine/tests`, against a fake Halo with synthetic fixtures)
Each builds its context through `Ctx::new`, which writes a canary through the same fake and fails if it didn't land, so "no write happened" can't pass on a dead harness. Checked by mutation: removing the pin check or the time range makes the matching tests fail.
- Fixed rules: stale schema hash refused; action not offered at the step refused and the offered ones named; a ticket with no known step refused even for always-allowed actions (the fail-open finding); missing mandatory field named by label with options; unproven form codes treated as required; unknown field refused; value outside a pick list refused; custom fields and dates checked and sent as Halo wants; unsupported field refuses the action; restricted action not offered; conditional action refused by default; action needing an attachment or carrying a charge refused; write cap; scope (ticket type, client, team); intent row before the write and a failed record stops the write; timeout is "unknown" then read-back and never retried; Halo's own refusal returned with its reason, not retried; vault denial becomes a named refusal, not retried; suppressors never in the body when the transport forces them; the allow-list (no DELETE, no PUT, no configuration write, no bypass or money keys, nested keys scanned, malformed paths).
- Per-org defaults: billing a person's (supplied or missing); sends and client-visible off; a new org gets no filled time and no signature; DTC's profile fills time from the clock (capped at 8 h) and signs; under the clock rule a caller can't set time and a seat is required; caller-supplied time 0 to 8 h.
- Describer: forms and steps described; every list read pages with Halo's spelling and the whole list arrives; no ticket text in a schema; stable hash; only an admin publishes and a version is added only on a changed hash.
- Interface: no numeric ids in a call signature; allow-set never names a suppressor.

## Unverified against real Halo
- What techaction 2 and 4 mean in Halo's screen (the API doesn't enforce 2; 4 untested); whether `conditions[]` or field visibility conditions change a field's requirement.
- A deliberate `POST /Appointment` has not been run. Appointment types are read from `GET /Lookup?lookupid=63` (dtcdev: 0 Reminder, 1 Virtual Meeting, 3 Field Visit, 4 Vacation & Leave, 5 Schedule Hold, 6 Project; `lookupid=60` is a different list, call types). There is no `/AppointmentType` read (404). `book_appointment` refuses an org whose types were not described.
- How a file lands on an action: JSON `POST /Attachment` gave 500; multipart not tried.
- That `new_category*`, `assets`, `new_supplier_id` and the other core keys act on the ticket as their form fields do.
- A caller's narrower Halo role seeing fewer workflows/fields in `describe`.
- The Gateway transport itself (not built): only the broker's side of its contract is tested, with a fake that forces the suppressors and denies.
