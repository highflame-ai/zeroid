# Identity Lifecycle: Discovered → Established → Active → Suspended → Archived

> ZeroID owns the identity model, schema, and lifecycle for every non-human identity on
> the platform — native (we registered it) and discovered (we observed it in a corporate
> IdP). This document defines the lifecycle state machine, **why** it is shaped this way,
> and the standards it derives from. It is the authoritative reference for the
> `IdentityStatus` enum and the `origin` provenance discriminator.

## Summary

There is **one identity registry**. A discovered agent (e.g. an Okta or Entra agent we
enumerate via a connector) is **not** a separate inventory — it is an identity record in
the same store as a native agent, distinguished by two orthogonal fields:

- **`origin`** — provenance: `native` (we issued it) vs an external ecosystem
  (`okta` / `entra` / `google_workspace` / …), or `first_contact`: registered by ZeroID
  itself on the agent's first verified call through a trusted issuer row whose
  `first_contact` is on ([external-issuers.md](external-issuers.md#first-contact)). Such
  an identity enters `discovered` (`discover`), or `active` directly under the row's
  standing adoption mapping (`adopt`). An `adopt` row's mapping also activates an agent
  an inventory sync already ingested as `discovered`, on its first verified call, moving
  it into the mapped project first when it waits in another project of the account
  ([standing adoption](external-issuers.md#standing-adoption)); such an identity keeps
  its own `origin`.
- **`status`** — lifecycle state, extending the existing `IdentityStatus` machine with one
  new state, `discovered`, that sits _below_ the existing states.

An external agent is one agent per **account**, keyed on `(account_id, origin,
external_id)`: a re-sync reconciles every row the account holds for it, in any project,
and the account holds **at most one `discovered` row** for it (see [One discovered row per
agent](#one-discovered-row-per-agent)). Where that row sits is the caller's choice:
Highflame keeps every unadopted agent of an organization in one hidden inbox project, and
adoption moves the agent into the project an admin picks ([Adopting into a
project](#adopting-into-a-project)). ZeroID knows nothing about inboxes; to it the inbox is
a project like any other.

```
                          (no SDO state — ITIL/CMDB · CSA "Discovery" · Okta "Discover")
   observed in IdP ──discover──▶  discovered
                                  origin=external, owner OPTIONAL, no credential, NOT usable
                                      │
              adopt = assign a human owner (+ attach policy)
              (CSA "Ownership Assignment" · ISO 24760 "Enrolment→Established")
                                      ▼
                                   pending  ◀── (ISO "Established": owned, governed,
                                   │             not yet granted rights → IsUsable=false)
              activate = credential enrolled OR first EMA/ID-JAG mint
              (ISO "Activation" · SCIM create+active=true)
                                      ▼
                                   active ──maintenance/rotation──┐
                                   │  (ISO "Active" = SCIM active=true: IsUsable=true)
                       suspend ────┤◀─── reactivate
                                   ▼
                                suspended   (ISO "Suspended" = SCIM active=false; reversible)
                                   │
            decommission / offboard (CSA "Decommissioning" · OWASP NHI1 ·
            SCIM DELETE SHALL · NIST 800-63B "SHALL invalidate")
                                   ▼
                           deactivated / expired   (ISO "Archived": soft-deleted,
                                                     audit-retained, never hard-deleted)
```

`ownerless` is a **cross-cutting flag** (any owned state can become orphaned when its owner
leaves), not a primary state — matching CSA / IGA "orphaned" and Entra's auto-transfer-to-
manager model. It is the headline posture signal for `discovered`.

## What discovery can and can't do (trust model)

Discovering an agent observed in an external IdP creates an **inert inventory record**, never
an authentication principal. From ZeroID's perspective a discovered (third-party) identity is a
row in the same registry as native ones, but deliberately constrained:

- **It cannot authenticate or be issued any credential or token.** A discovered identity is in
  the `discovered` state, and `IsUsable()` is true **only** for `active`. Every issuance path —
  the OAuth grants, the JWT/SVID it would otherwise mint, API keys, proof tokens, attestation —
  checks that gate, so a `discovered` (or `pending`) identity is rejected everywhere. Ingesting
  an agent mints nothing bound to it.
- **It is clearly marked as not first-party.** `origin` records the external ecosystem it was
  observed in, `trust_level` defaults to `unverified`, and the row is credential-less. A
  discovered identity is never indistinguishable from a natively-registered, first-party one.
- **It becomes a usable principal only through explicit human action.** To ever authenticate it
  must be **adopted** (a human owner is assigned — mandatory at that step) _and_ **activated** (a
  credential is enrolled, or it is reconciled through a federated mint). Both are gated lifecycle
  transitions; until then the identity is posture/inventory only. The one standing form of that
  action is a trusted issuer row set to `adopt` by a person in advance: it adopts the row's
  agents into one project under one owner, and never an agent a person has decided on
  ([standing adoption](external-issuers.md#standing-adoption)).
- **A poisoned or malicious discovered record is a data-quality issue, not an auth bypass.** The
  boundary is the `active`+credential gate, not table separation, so the worst an attacker-
  influenced discovered row can do is add noise to the inventory — it cannot impersonate,
  escalate, or obtain a token.
- **It is tenant-scoped and write-validated.** Every row carries `account_id` +
  `project_id`, and every call names both; discovery writes only through the validated
  identity APIs (with a guard that refuses to overwrite a native identity sharing an
  `external_id`), never raw DB. The discovery reconcile, prune, release, purge and the
  moves below reach across the projects of the request's **account**, never beyond it,
  and a move never changes `account_id`.

**On the WIMSE/SPIFFE URI.** A discovered identity is assigned a WIMSE URI
(`spiffe://{domain}/{account_id}/{project_id}/{identity_type}/{external_id}`) at ingestion,
in the project its caller keeps unadopted agents in. Adoption may move the identity to
another project, and its URI is rebuilt for that project in the same transaction; after
that it does not change when the identity is activated. A move is refused while the
identity holds any credential, so a URI never changes under a live token. The URI existing
in the registry is **not** a trust grant: no SVID or token is ever issued for it while it is
discovered or pending. The authentication boundary is the `active` state plus an enrolled
credential, reached only via human adoption.

## Why one registry (not a separate discovered store)

The alternative — discovered identities in a separate table, merged with native at read
time (an earlier design that kept discovered agents in their own `discovered_agents`
table) — was rejected on **standards** and **production** grounds:

- **Standards.** ISO/IEC 24760-1 §7.2 models _one identity that changes state_, not two
  registries. ITIL/CMDB — the only framework with a discovered _staging_ area —
  reconciles staging **into a single authoritative CMDB** (its Identification &
  Reconciliation Engine); it never keeps two authoritative stores. The standards endpoint
  is **one record + a lifecycle**, with staging permitted only as a transient ingestion
  buffer inside the discovery service.
- **Single source of truth.** One tenancy-scoped surface (the `account_id`+`project_id`
  invariant has one place to enforce, not two), one audit/retention surface, one shape for
  every consumer (Cedar, Studio, SDK). A two-store design pushes a read-time merge into
  every consumer — which is what Studio does today and what this work removes.
- **Reconciliation is structural, not bolted on.** A ZeroID identity is unique on
  `(account_id, project_id, external_id)` with a WIMSE URI
  (`spiffe://{domain}/{account_id}/{project_id}/{identity_type}/{external_id}`). A
  discovered agent's `external_id` is its IdP object id, and an ingest reconciles on
  `(account_id, origin, external_id)` across the account, so the **same** agent arriving
  again, or later through enterprise-managed federation (EMA / ID-JAG), reconciles to the
  **same** rows. A separate store would have to re-implement this key and merge on every
  read, forever — the duplicate/inconsistency bug class we are explicitly avoiding.
- **Safety is already enforced by status, not by table separation.** `IsUsable()` is true
  **only for `active`** — a `discovered` or `pending` identity cannot authenticate or
  receive a token. The "keep untrusted external data away from crown-jewel credentialed
  identities" instinct is satisfied by (i) discovery writing through **validated ZeroID
  identity APIs**, never raw DB, (ii) `origin`+`status` partitioning, and (iii) discovered
  rows being **credential-less and non-usable** — a poisoned discovered row is a posture
  data-quality issue, never an auth bypass.
- **Atomic transitions.** `discovered → pending → active` and offboarding are status
  updates on one row (atomic, audit-logged), not cross-store migrations with partial-
  failure risk.

## The state machine

We **extend** the existing, tested `IdentityStatus` machine (`domain/identity.go`) rather
than introduce a parallel field — the current enum already _is_ an ISO-24760-shaped
lifecycle. We add exactly one state and the transitions into it; we **keep the existing
value names** and document the ISO mapping here (renaming the enum would break the Studio /
SDK / Cedar / DB contract for no functional gain).

| Our `status`              | ISO/IEC 24760                                                        | `IsUsable()` | Meaning                                                                                                                                                                                   |
| ------------------------- | -------------------------------------------------------------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`discovered`** _(new)_  | _(below "Established" — no SDO models a pre-authoritative identity)_ | **false**    | Observed in an external IdP. `origin` external, `external_id` set, owner **optional**, no ZeroID credential.                                                                              |
| `pending`                 | **Established**                                                      | false        | Registered & **owned**, governable, not yet granted rights. The "adopted" state.                                                                                                          |
| `active`                  | **Active**                                                           | **true**     | Granted rights: credential enrolled or reconciled via EMA. The "managed" state.                                                                                                           |
| `suspended`               | **Suspended**                                                        | false        | Reversible halt. Live credentials, and every credential delegated from them, are cascade-revoked; API keys are kept, so a reactivated identity mints fresh credentials with the same key. |
| `deactivated` / `expired` | **Archived**                                                         | false        | Soft-deleted, audit-retained, reactivatable (`deactivated → active`). The offboarded state.                                                                                               |

**Transitions** (extending `CanTransitionTo`):

- `discovered → pending` — **adopt**: a human owner is assigned (CSA "Ownership
  Assignment" / ISO "Enrolment"). `POST /identities/{id}/adopt` adopts in place;
  `POST /identities/{id}/adopt-into-project` also moves the identity into another project
  of the account in the same transaction ([Adopting into a
  project](#adopting-into-a-project)).
- `discovered → deactivated` — **dismiss**: an operator marks a discovered agent
  out-of-scope (kept as an archived record for audit, never hard-deleted).
- `discovered → active` — **direct activation**, permitted only when adoption _and_
  activation happen together: the first EMA / ID-JAG mint for the agent both assigns the
  reconciled identity and grants it rights. A trusted issuer row's standing adoption takes
  this transition on the agent's first verified call, owned by the row's mapped owner
  ([external-issuers.md](external-issuers.md#standing-adoption)). (Otherwise go
  `discovered → pending → active`.)
- `pending → discovered` — **un-adopt**, via dismiss: owner and `adopted_at` cleared, the
  project's default policy. With `return_to_project_id` the identity also moves back to
  that project (the inbox) in the same transaction.
- Both adoption transitions stamp `adopted_at`; reverting an adoption (`pending →
discovered`, via dismiss) clears it; `PATCH /identities/{id}` cannot set `discovered`
  (422: its schema does not offer it), since only dismiss reverts an adoption fully. Connector syncs never touch it, unlike
  `updated_at`, so inventory lists order by `COALESCE(adopted_at, created_at)`:
  newest adoption first, with native identities keeping their creation time.
- All existing transitions (`pending→active`, `active→suspended|deactivated|expired`,
  `suspended→active`, …) are unchanged.
- An identity that another identity registered is that identity's child
  ([identity-tree.md](identity-tree.md)). A transition into `deactivated` or
  `expired`, by any path, deactivates every identity below it with the same key
  and credential revocation; reactivation and suspension do not cascade, but
  no identity below a suspended, deactivated or expired one receives a token,
  and none can be reactivated while one above it is not active. A request
  authenticated as an identity can lower its children's status but never
  raise it.

## One discovered row per agent

ADR 0009 Amendment 2 (highflame-architecture#503). A discovered-identity ingest
(`POST /identities/discovered` and `/discovered/batch`) looks the agent up by `(account_id,
origin, external_id)` in **every project of the account**, ignoring the request's project
for the lookup:

1. If the account has rows of the agent that are **not** `discovered` (`pending`, `active`,
   `suspended`, `expired`, `deactivated`), every one of them is reconciled (descriptive
   fields only: status, owner, policy and project never change, and a `deactivated` row
   stays deactivated; the one exception is `owner_overrides_adoption`, below), and so is the `discovered` row if there is one. Nothing is created.
   The single ingest returns `created: false` and the row with the latest `adopted_at`
   (then the latest `created_at`); the batch counts the agent once, under `reconciled`.
2. Otherwise, the agent's one `discovered` row is reconciled where it is.
3. Otherwise the per-project lookup applies: a row with the `external_id` in the request's
   project (any origin, so a native identity there is still refused with a 409 and an
   inventory record of another origin still merges), then an identity first contact
   registered for the subject in the ingest's `metadata.issuer_binding`, anywhere in the
   account.
4. Otherwise the agent is created as `discovered` **in the request's project**.

A native row never matches steps 1 and 2: the key includes `origin`. Agents adopted in
several projects before this rule existed stay valid, and every sync refreshes all of them.

The partial unique index `identities_discovered_account_origin_external_uq ON identities
(account_id, origin, external_id) WHERE status = 'discovered'` (migration 080) keeps the
account to one discovered row per agent. Migration 080 first merges the duplicates that
existed: per group, the row refreshed most recently wins (then the oldest, then the lowest
id) and stays in its project; each loser's bindings move to the winner (or are deleted
where the winner already has one for the same issuer and subject), a winner without a
`source_id` takes its most recently refreshed loser's, an `identity.merged` audit row names
the winner, and the loser is deleted. A loser holding any credential, with
an enabled binding, a parent or children in the registration tree, or that is an approval
channel (`sub_type` `approval_channel`), aborts the migration with its id, and so does a
loser whose winner is an approval channel: nothing is merged away from or into one. Its lock posture is in
[identity-tree.md](identity-tree.md#migrations-that-lock-identities).

Prune, release-source and purge-source (`POST /identities/discovered/{prune,release-source,
purge-source}`) act on the account's `discovered` rows of `(origin, source_id)` in every
project, still only `discovered` ones: an older caller that names an old project does not
miss rows already moved. `source_id` is one connector's own id, so the widening reaches no
other connector's rows.

A prune may also name `agent_subtypes`, up to 32 non-empty strings. It then
deactivates only rows whose `metadata.agent_subtype` is one of them, so a connector that
read one surface (Okta OAuth apps, say) and failed another can still prune the surface it
read. A row with no `agent_subtype` is left alone by a scoped prune. Without the list, or
with an empty one, a prune covers every subtype.

## Adopting into a project

The caller keeps unadopted agents in one project (Highflame's inbox) and chooses the
project at adoption. Every route below needs `X-Account-ID` and `X-Project-ID`.
Adopt-into-project, relocate and locate refuse a request authenticated as an identity
(403 `caller_identity_not_allowed`); dismiss refuses one only when it would move the
identity or merge another row, and otherwise keeps its usual caller checks.

**`POST /identities/{id}/adopt-into-project`**, `X-Project-ID` = the identity's current
project, body `{"project_id", "owner_user_id", "credential_policy_id"?}`. Under a lock on
every row of the account with the identity's `external_id`, it requires that the identity
is `discovered`, holds no credential (no active service key, no unrevoked issued
credential or refresh token, no OAuth client), has no parent and no children in the
registration tree, is no approval channel (unless the write is trusted), and that the
target project has no row with its `external_id`. The identity is read and checked before
the policy is resolved, so a refused request creates nothing in the target. Then, in
one transaction: `project_id` := target; WIMSE URI rebuilt for it; `credential_policy_id`
:= the given policy (an active, unexpired policy of the target) or the target's default;
the owner; `pending`; `adopted_at`; and an `identity.adopted` audit row with
`from_project_id` and `to_project_id`. `account_id`, `origin`, `source_id`, labels,
metadata and bindings are unchanged; bindings stay disabled until activation. The caller
checks that the target project belongs to the account: ZeroID does not know which
projects an account owns, but never changes `account_id`.

| Status | `code`                         | When                                                                                                                                           |
| ------ | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| 200    |                                | the identity, now in the target project                                                                                                        |
| 400    | `invalid_field`                | `project_id` missing, the current project, longer than 255 bytes or not a WIMSE path segment; `owner_user_id` missing or longer than 255 bytes |
| 400    | `credential_policy_not_found`  | `credential_policy_id` is not an active policy of the target, or the policy was deleted while the request was applied                          |
| 403    | `caller_identity_not_allowed`  | the request is authenticated as an identity                                                                                                    |
| 404    | `identity_not_found`           | the identity is not in the request's account and project                                                                                       |
| 409    | `identity_not_discovered`      | it is not `discovered`                                                                                                                         |
| 409    | `identity_has_credentials`     | it holds a credential                                                                                                                          |
| 409    | `identity_has_relatives`       | it has a parent or children                                                                                                                    |
| 409    | `identity_is_approval_channel` | it is an approval channel and the write is not trusted                                                                                         |
| 409    | `external_id_taken`            | the target already holds its `external_id`                                                                                                     |
| 409    | `identity_changed`             | a concurrent write moved it or changed its status first                                                                                        |

`POST /identities/{id}/adopt` still adopts in place.

**Un-adopt.** `POST /identities/{id}/dismiss` takes an optional body
`{"return_to_project_id"}`. On a `pending` identity with it set to another project, the
revert (owner `""`, `adopted_at` null, `discovered`) and a move to that project (WIMSE URI
rebuilt, that project's default policy) happen in one transaction, under the same
preconditions and codes as adopt-into-project, with an `identity.moved` audit row naming
both projects. Without the body the revert happens in
place, as before; on a `discovered` identity the body is ignored and the identity is
deactivated where it is. Either way another `discovered` row of the same agent in the
account is merged into the returning one, which wins; one that holds a credential, has
relatives, has an enabled binding or is an approval channel refuses the dismiss (409
`identity_has_credentials`, `identity_has_relatives`, `identity_has_enabled_binding` or
`identity_is_approval_channel`; a merge never deletes an approval channel, trusted or
not), and a request authenticated as an identity that would merge one is refused (403
`caller_identity_not_allowed`). A pending identity that is itself an approval channel is
reverted, in place or with a move, only by a trusted write, and nothing is ever merged into
it, trusted or not (409 `identity_is_approval_channel`). An approval channel is an identity
whose `sub_type` is `approval_channel`; no credential policy makes one, and its `sub_type`
is set or changed only by a trusted write (403 otherwise). A write that read the identity
before a concurrent change of its `sub_type` is refused (409) rather than writing the old
value back. Only dismiss sets status `discovered`: an update naming it is 400
`invalid_field`. A policy deleted while the dismiss was applied is 400
`credential_policy_not_found`.

**`POST /identities/discovered/relocate`**, `X-Project-ID` = the destination, body
`{"dry_run": false, "limit": 500}` (`limit` at most 1000). It works through every
`external_id` with a `discovered` row outside the destination, one transaction per
`external_id`:

- a `discovered` row whose agent has a row of the same origin that is not `discovered` is
  **superseded**: deleted, with an `identity.superseded` audit row naming those row(s),
  its disabled bindings going with it. The row's `reason` is `adopted_elsewhere`, or
  `dismissed_elsewhere` when every such row is `deactivated` and was never adopted (a
  dismissal holds across the account);
- otherwise the group's `discovered` rows, with any already in the destination, are merged
  into a winner by migration 080's rule, which moves into the destination (WIMSE URI
  rebuilt, the destination's default policy, everything else kept) with an
  `identity.moved` audit row naming both projects and, as `requested_by`, the caller. Only
  rows of one origin are merged: rows of different origins that share an `external_id`
  are different agents and are never folded together. The destination's `UNIQUE
(account_id, project_id, external_id)` ignores origin, so a group whose `discovered`
  rows (in or outside the destination) span origins cannot land there and is skipped
  whole (`external_id_taken`). Un-adopt likewise refuses (409 `external_id_taken`) when
  the destination holds a `discovered` row of another origin with the identity's
  `external_id`.

A row holding a credential (`identity_has_credentials`), with relatives
(`identity_has_relatives`), with an enabled binding (`identity_has_enabled_binding`) or
that is an approval channel (`identity_is_approval_channel`; a group whose winner is an
approval channel already in the destination, or with one there that would lose the merge, is
skipped whole with that code: nothing is merged into or away from one), and a group whose
`external_id` the destination holds on a row that is not `discovered`, or on a
`discovered` row that would lose the merge and is itself one of those
(`external_id_taken`), are left where they are and listed in `skipped: [{"id",
"reason"}]`. So is a group a concurrent write wins between its lock and its move (a row
with its `external_id` created in the destination: `external_id_taken`; the winner
changed, or the destination's default policy was deleted meanwhile: `identity_changed`):
that group's transaction rolls back, the others go on, it lists the winner and the rows
the group skipped anyway, and it counts in `remaining`, so the next call retries it. The
merge and superseded audit rows of a relocation carry `requested_by` too. The answer is `{"moved", "merged", "superseded",
"remaining", "skipped"}`; `remaining` counts the groups beyond `limit` and the groups
rolled back by a race, so the caller repeats until it is 0. A group that only has skipped rows does not count towards `limit`.
With `dry_run` nothing is written and the counts are what would happen. Repeating the call
is safe: with nothing left outside the destination it answers zeros (and lists the skipped
rows again).

**`POST /identities/discovered/locate`** finds an agent's rows across the account, in one
of two modes, each with 1 to 1000 ids; naming both lists, or neither, is `400
invalid_field`. `X-Project-ID` is required and does not scope it. The answer is
`{"items": [{"id", "account_id", "origin", "external_id", "project_id", "status",
"source_id", "adopted_at"}]}`; `account_id` and `origin` let the caller drop any row that
is not of the account and origin it asked about.

- `{"origin", "external_ids": [...]}`: every row of the account with that origin and one
  of those ids, in any project and status.
- `{"origin", "source_ids": [...]}`: every **adopted** row of the account with that origin
  whose `source_id` is one of those ids: status `pending`, `active` or `suspended`, or any
  status but `discovered` with `adopted_at` set. A connector uses it to find the agents it
  adopted that its source no longer lists, wherever they were adopted.

A move leaves behind the identity's `attestation_records` and `proof_tokens`, which
carry the project they were made in: they stay with that `project_id`, pointing at an
identity now elsewhere. They mint nothing (attestation verification looks the identity up
in the record's project), so this is stale tenant data only, and accepted.

A merge keeps the agent's connector: a winner without a `source_id` takes a merged
same-origin row's.

No move and no reconcile ever clears `source_id`: adopt-into-project, dismiss,
relocate and a standing adoption keep it, and a reconcile sets it only on a row that has
none. Migration 080 also adds `idx_identities_account_origin_source ON identities
(account_id, origin, source_id) WHERE source_id IS NOT NULL` for locate by source and
the account-wide prune, release and purge.

### Listing by any-of / none-of metadata

`GET /identities` and `GET /agents/registry` take two repeated filters. A term
`key:value` matches a row when `metadata[key]` is the string `value` or an array
containing it. A number, boolean, object or null under the key never matches, and a row
without the key matches no term, so `metadata_none` keeps it.

- `metadata_any=key:value`: keeps the rows that match at least one term (the terms are
  OR'ed).
- `metadata_none=key:value`: drops the rows that match any term.

Both are AND'ed with each other and with every other filter, and the list stays pinned
to `X-Project-ID`, so `total` and pagination count exactly the filtered set. A caller
uses them to pick, out of the inbox, the agents whose connector wrote one of a set of
values (for example IdP group ids) into an array key, and none of another set. The key is
everything before the first `:`; the value is the rest, matched exactly (no trimming, no
case folding, no comma splitting). A `metadata_any` of at most 32 terms is two
containments per term (`metadata @> {"key":"value"}` or `{"key":["value"]}`), which the
GIN index on `metadata` serves: about 1 ms for one term over a 20,000-row inbox. Past 32
terms, and always for `metadata_none` (a negation cannot use the index), the terms are
grouped by key and each key is one hashed set lookup over that key's string values, run
inside the project's index scan: about 50 ms over that inbox, and 2×1000 terms about
0.1 s per statement. Both forms match the same rows.

| Status | `code`                          | When                                                                                                         |
| ------ | ------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| 400    | `too_many_metadata_any_values`  | more than 1000 `metadata_any` terms                                                                          |
| 400    | `too_many_metadata_none_values` | more than 1000 `metadata_none` terms                                                                         |
| 400    | `invalid_metadata_any`          | a term with no `:`, an empty key or an empty value, invalid UTF-8, or a NUL byte (Postgres cannot store one) |
| 400    | `invalid_metadata_none`         | the same, for `metadata_none`                                                                                |

The terms travel in the query string: 2×1000 group-id terms are roughly 100 KB of URL.
Go's HTTP server (ZeroID standalone, or embedded in AuthN) accepts a request line and
headers up to 1 MB, so an in-cluster caller is fine. A path through an nginx ingress
(`large_client_header_buffers`, 8 KB by default) or an Envoy sidecar (60 KB by default)
would refuse it with 414 or 431; call the service directly, or send fewer terms.

A discovered-identity reconcile replaces `metadata` wholesale whenever the ingest sends a
non-empty `metadata` (even `{}`), keeping only the first-contact and standing-adoption
records. A connector therefore removes a key, or empties an array, by sending its
current metadata without it; omitting `metadata` from the ingest leaves the stored one
unchanged.

## Ownership: relaxed for `discovered` only

The platform invariant "every NHI must have a human owner accountable for its lifecycle"
is **relaxed for `discovered` only**:
ownerless is the _posture signal_ discovery exists to surface, not a validation error.
**Owner becomes mandatory at `pending` (adoption) onward** — adoption _is_ the act of
making an external agent accountable. This matches CSA's explicit "Ownership Assignment"
phase and Entra Agent ID's "there is always a human accountable" model (with
auto-transfer-to-manager when an owner leaves).

**Owner from the platform after adoption.** A connector whose platform records who created
the agent may send `owner_overrides_adoption: true` with `owner_resolved: true` and a
non-empty, directory-verified `owner_user_id`. The ingest then sets that owner on a
`pending` or `active` row too, replacing the adopter's pick, but only on a row whose
`source_id` is already the request's (a request with no `source_id` changes no owner, and a
row with none takes the owner on the sync after the one that records its source). It never changes the trust
level of such a row, never clears an owner, and never touches a `suspended`, `expired` or
`deactivated` row. Only the deployer's trusted owner path may send it
(`WithTrustedOwnerWrite`, never a request made as an identity); otherwise the ingest is refused with 403 (in a batch, that
agent fails). The change is recorded by the identity audit trigger.

## Offboarding is the #1 obligation

OWASP ranks **improper offboarding NHI1** — the single highest NHI risk. SCIM (RFC 7644
§3.6) makes delete `SHALL`/`MUST`; NIST SP 800-63B-4 requires a CSP to **`SHALL` promptly
invalidate** authenticators when the subscriber account ceases to exist. We honor this via
the `deactivated`/`expired` (ISO "Archived") states: identities are **soft-deleted
and audit-retained** (consistent with the platform `is_active` convention), **never
hard-deleted** — recoverable via reactivation rather than strictly terminal — and the
`IsUsable()==active` gate guarantees an archived identity can never authenticate while in
that state.

## Standards basis (synthesis)

| State / concept                    | Primary standard                                          | Reinforced by                                                                               |
| ---------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `discovered`                       | ITIL/CMDB (discovered CI → reconcile)                     | CSA "Discovery", Okta "Discover unknown agents", CIEM "Account & Entitlements Discovery"    |
| adopt (`→pending`)                 | **ISO/IEC 24760-1** "Enrolment→Established"               | CSA **"Ownership Assignment"**, Entra owner/sponsor                                         |
| `pending` / Established            | **ISO/IEC 24760-1 "Established"**                         | "registered, not yet granted rights"                                                        |
| `active` / Active                  | **ISO/IEC 24760-1 "Active"** = **SCIM `active=true`**     | SPIFFE SVID-issued, NIST 800-63B "binding", key enrollment                                  |
| `suspended`                        | **ISO/IEC 24760-1 "Suspended"** = **SCIM `active=false`** | NIST SP 800-63B-4 authenticator suspension (reversible)                                     |
| `deactivated`/`expired` / Archived | **ISO/IEC 24760-1 "Archived"**                            | CSA "Decommissioning", **OWASP NHI1**, SCIM `DELETE SHALL`, NIST 800-63B "SHALL invalidate" |
| `ownerless` (flag)                 | CSA / IGA "orphaned"                                      | Entra auto-transfer-to-manager, OWASP NHI1                                                  |

**Why ISO/IEC 24760-1 is the backbone:** it is the only formal SDO with a true identity
_state_ lifecycle, and `Established` ("registered, not yet granted rights") vs `Active`
("granted rights") maps exactly onto our `pending`/`IsUsable=false` vs `active`/`IsUsable=true`
split. NIST SP 800-63-4 defines proofing/authenticator _events_, not account states; SP
800-207 is per-request and stateless; SCIM and SPIFFE/SPIRE assume the identity is already
authoritative and so model no pre-authoritative "discovered" state — that state is genuine
prior art from ITIL/CMDB and CSPM/CIEM, not ours to invent. CSA NHI Management contributes
the NHI-specific phase vocabulary, notably the explicit "Ownership Assignment" = adopt.

## Out of scope (here)

- **Source write-back** (revoke/disable a discovered agent in its home IdP) — requires its
  own design + security review.
- **In-path enforcement** of a discovered agent's traffic — the in-path enforcement
  gateway's domain, not the identity layer.
- **Connector mechanics** (per-IdP adapters, credential custody) — the discovery service,
  not ZeroID. ZeroID only owns the _inventory_ and its lifecycle.

## References

Standards & frameworks:

- ISO/IEC 24760-1:2025 — A framework for identity management (Clause 7.2, identity lifecycle): https://www.iso.org/standard/24760-1
- NIST SP 800-63-4 (Digital Identity Guidelines): https://csrc.nist.gov/pubs/sp/800/63/4/final · 800-63B-4 Authenticator Event Management: https://pages.nist.gov/800-63-4/sp800-63b/events/
- NIST/NCCoE — Accelerating the Adoption of Software and AI Agent Identity and Authorization (draft, Feb 2026): https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization
- SCIM — RFC 7643: https://www.rfc-editor.org/rfc/rfc7643.html · RFC 7644: https://www.rfc-editor.org/rfc/rfc7644.html
- CSA Non-Human Identity Management (8-phase lifecycle): https://cloudsecurityalliance.org/blog/2024/07/15/non-human-identity-management · Decommissioning orphaned/stale NHIs: https://cloudsecurityalliance.org/blog/2024/06/03/decommissioning-orphaned-and-stale-non-human-identities
- OWASP Non-Human Identities Top 10 (2025), NHI1 Improper Offboarding: https://owasp.org/www-project-non-human-identities-top-10/2025/1-improper-offboarding/
- ITIL/CMDB Identification & Reconciliation (discovered → authoritative): https://www.servicenow.com/community/cmdb-articles/cmdb-identification-reconciliation/ta-p/2301712
- IETF WIMSE architecture (workload identity provisioning/lifecycle): https://datatracker.ietf.org/doc/html/draft-ietf-wimse-arch-07 · SPIFFE/SPIRE concepts: https://spiffe.io/docs/latest/spire-about/spire-concepts/
- Microsoft Entra Agent ID (owner/sponsor, lifecycle): https://learn.microsoft.com/en-us/entra/agent-id/what-are-agent-identities
- Okta for AI Agents (Discover → Onboard → Protect → Govern): https://www.okta.com/products/govern-ai-agent-identity/
