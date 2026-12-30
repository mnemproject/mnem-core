"""The `request` yType — a governance request, stored exactly like an `agent`/conversation record.

Governance actions that need a HIGHER authority are requested ON-CHAIN, not messaged out-of-band.
A request is a small yObj in the owner's REQUEST book (a
channel whose actants are the tier below): `{kind, target, amount?, requester, status}` with `status ∈
{pending, in_progress, routed, answered, done, rejected, closed}`. The governing node runs a loop that lists
`pending` requests, acts (the extrinsic is always an explicit operator decision — never auto-signed), and
advances the status — so the request AND its fulfillment are both auditable on-chain. `routed`/`answered` are
the RELAY-HUB states: when the custodian does not hold the role a request needs, it RELAYS the request to a
role-holding operator (`routed`, carrying `routed_to`/`routed_at`); that operator's answer is recorded
(`answered`), and the custodian closes the exchange after delivering the answer.

Book-local, like `agent` (`content.book_local_types`): defined in the request book's `/.ytypes/`, resolved
local-first, never touching the global schema. This is PERMANENT governance infrastructure inside the subnet
boundary — NOT the beta/discontinuable framing the `agent` type carries. `PrincipalBook.define_request_type`
files this in; `file_request` / `list_requests` / `update_request_status` record + read + advance the requests
in the book's `requests/` area — **date-sharded** at `requests/<YYYY-MM>/<DD>/<uuid>.yobj` (keyed on the
request's stable `created_at`, like `conversations/`), so a governor's book scales to thousands of requests
over time without an unbounded flat folder. It lives alongside — not inside — the 7 infra folders.

THE RECORD, split from the archivist's `physical.requests` (B11 wave b, `docs/b11-split-plan.md` there): the type,
the kinds and statuses, every params wall, `build_request`, `respond_to_request` and the path helpers. The
GOVERNANCE half stays in the archivist and re-exports every name here: the pull-request review guard
(`approving_review_for`, `stale_approvals`, `PR_REVIEW_VERDICTS`), `pull_request_filer`, and the ingest filer
(`ingest_filer`, `register_ingest_filer`, which writes the archivist's ingest registry). Two archivist edges are
injected rather than imported: the decision-proof check (`respond_to_request(decision_checker=)`) and the
`file_shelf_records` params shape (`register_params_validator`). Without them this module refuses rather than
skips: a decision is never recorded unchecked, and a shelf filing is never built unvalidated.
"""
from __future__ import annotations

import hashlib
import json
import re

from typing import Any, Callable, Optional
from uuid import UUID, uuid5

# `domain_vocab` imports nothing from this module (it is the domain_mapping vocabulary, a leaf), so this is a leaf
# import, not a cycle. Taken so `link_domain`'s params are checked against THE tier/resource-kind vocabularies the
# record layer will judge them by, rather than against a second copy that can drift from it.
from .domain_vocab import RESOURCE_KINDS, TIERS, normalize_host

REQUEST_YTYPE = "/ytypes/request/"
_REQUEST_UUID_NAMESPACE = UUID("b7c8d9e0-1a2b-4c3d-8e4f-5a6b7c8d9e01")

# The closed `kind` enum, split by which authority fulfils it :
#   sudo request book (custodians → sudo): whitelist_address / revoke_address / grant_balance / add_validator
#   custodian request book (actants → custodian): create_book / grant_balance / grant_read / grant_write
#   `grant_read` / `grant_write` — an agent asks for access to an EXISTING book under this custodian
#                     (discovered via the request book's directory/ cards); target = that book's uuid.
#                     Fulfilment = `stack.grant_on_book(<book channel>, requester, tier="reader"|"writer")`
#                     (idempotent, bootstrap/stack.py) + the HUMAN-run `ops/seal-content-key.py` key seal —
#                     never in-process (read access = listener seat + sealed content key; write additionally
#                     scribe-gated on-chain).
#   `add_validator` — a would-be validator (already scribe'd + session-keyed + funded) files it UP into the
#                     sudo request book; sudo fulfils it as `Sudo.sudo(ValidatorSet.add_validator{who=target})`
#                     (a Root act). It is the federation "ask to join the validator set" — target = the
#                     joining validator's ss58 account. The session.setKeys + author_rotateKeys steps are the
#                     joiner's OWN node-local acts (not sudo), so they are NOT modeled as request-loop kinds.
#   decommission choreography (bidirectional):
#     `decommission`   — a governor files it DOWN into a subordinate's request book ("shut down gracefully");
#                        the subordinate's loop fulfils it (archive + report) + advances the status.
#     `decommissioned` — a subordinate files it UP into its governor's request book (a completion REPORT); the
#                        governor's gate reads these at status=done before it decommissions itself.
#   orchestration (custodian book; operators ask, custodians run):
#     `deploy_service`  — run a service for the requester (the graduated `run_service`); target =
#                         the service's purpose/name; `params` carries {service_kind, image?, state_book?,
#                         ingress?} plus the deploy-PLATFORM knobs {platform?, ae_env?, service?}
#                         (`allow_default_service` is RETIRED and refused — see
#                         `_validate_deploy_platform_params`). `platform`
#                         defaults to `cloud_run`; fulfilment = `physical.commission.commission_cloudrun`
#                         (deploy + record atomic; present-for-approval, or auto under a decision_policy
#                         quota). `platform="app_engine"` is NON-DELEGABLE — see the params-level wall in
#                         `physical.policy` (`gcloud app create --region` is irreversible and Flex holds a
#                         VM continuously, so no standing rule can ever auto-fulfil it).
#     `stop_service`    — suspend/retire a running service; target = its provider_ref. Fulfilment = the
#                         record's status flip (file_cloudrun_service supersedes) + the actual stop.
#     `resume_service`  — the INVERSE of stop_service: bring a suspended service back; target = its
#                         provider_ref. Fulfilment = the record's status flip back to running
#                         (file_cloudrun_service supersedes) + the actual resume — book-driven, intent
#                         recorded first (like stop_service). Spends cloud money, so ALWAYS human-gated
#                         (not on the auto-approver's supported kinds).
#     `expose_service`  — deploy_service PLUS a subdomain (the graduated `publish_application`): params adds
#                         {subdomain} and carries the SAME platform knobs as deploy_service; on `cloud_run`
#                         the custodian's Cloudflare API maps <subdomain> → the Cloud Run URL; the record
#                         carries both. `platform="app_engine"` is likewise NON-DELEGABLE.
#     `retire_domain`   — the INVERSE of expose_service's subdomain step: unmap a host the custodian
#                         published. target = the host FQDN (e.g. family-site.example.org). Fulfilment
#                         (`physical.publish.fulfil_retire_domain`): flip the `domain_mapping` record to
#                         status="retired" (book-driven — intent recorded first, like stop_service) THEN
#                         delete the CNAME so the host stops resolving. The PERMANENCE GATE refuses a
#                         MAINNET host (a mainnet URL binding is permanent — no retire). Touches DNS, so
#                         ALWAYS human-gated (not on the auto-approver's supported kinds — routes to a
#                         human even under an allow rule, exactly like stop_service).
#   envelope (custodian book; email as an ingress):
#     `issue_email_address` — an operator asks the custodian to issue an email ID under a held apex and
#                         map it to the OPERATOR's own principal (inbound mail then lands, sealed, in
#                         their correspondence). target = the full address requested (e.g.
#                         pat@mail.example.org); `params` = {local_part, mail_domain} (the CLOSED shape).
#                         Fulfilment (`physical.email_route.fulfil_issue_email_address`): resolve the held
#                         apex whose email block enables the mail_domain → file an `email_route` mapping the
#                         address to the REQUESTER's principal → update_request_status(done, {address}). The
#                         request loop's existing delivery carries the issued address to the operator.
#                         ALWAYS HUMAN-GATED for now — deliberately absent from the auto-approver's
#                         SUPPORTED_KINDS (issuing an address is a deliberate act); and deliberately NOT in
#                         physical.policy.NON_DELEGABLE_KINDS, so an operator-authored decision_policy CAN
#                         delegate it in a later build (auto-issuance is a documented follow-on).
#   media/stream (custodian book; self-serve stream capability):
#     `stream_capability` — a joiner who is the on-chain ACTANT of a media/stream book (e.g. a live-stream app)
#                         asks for a media-server PUSH capability so they can go live WITHOUT the
#                         custodian hand-minting one (the media server verifies with ONE deployment-wide
#                         key that must never be shared). target = the book_uuid to push to; requester =
#                         the streamer; `params` may carry {ttl_seconds} (default 3600, clamped <=86400).
#                         Fulfilment (the auto-approver): (1) re-verify the
#                         requester is a chain ACTANT of the target book's channel — the HARD security
#                         wall, re-checked at execution regardless of any policy (like the x:enum wall);
#                         (2) mint a SCOPED, short-lived capability token custodian-side
#                         (index.capability.CapabilityMinter over the deployment key); (3) deliver it
#                         SEALED to the requester's verified enc_key into THEIR principal book
#                         (content.capdelivery). The deployment capability key NEVER leaves the
#                         custodian's process; only scoped, short-lived, sealed tokens are delivered.
#   pull_request        — propose a CHANGE SET to a kilai repo book:
#                         the contributor pushed content WITHOUT flipping the target's
#                         MAIN (an actant's feature branch, or a non-actant's uploaded bundle) and
#                         asks the book's merger to review + merge. target = the book_uuid of the
#                         repo book; `params` carries {branch?, to_commit_kuri?, to_root_kuri?,
#                         merge_state_path?, delta_summary?} + the file-time-assigned pr_number.
#                         Filed at the PER-BOOK numbered queue `requests/<book>/pull-requests/<N>`
#                         (NOT the date shards — `pr_shard_path`; read via `list_pull_requests`).
#                         Fulfilment (the merger): review = GitBook.diff (Merkle-pruned, keyless);
#                         merge = vcs_merge / anchor_with_rebase (reconcile onto the LIVE root —
#                         the pinned-base rule) → MAIN + the
#                         chain root advance. ALWAYS HUMAN-GATED, by the WALL not the omission: it is
#                         in `physical.policy.NON_DELEGABLE_KINDS` (no standing rule can cover a merge —
#                         a rule expresses who and how much, a merge turns on whether the diff is right),
#                         AND not in the auto-approver's SUPPORTED_KINDS. A merge is never auto-signed.
#   reset_book          — RESET (clear/format) a mnembook: advance its main to a fresh root that DROPS
#                         the current content (the old content stays in immutable history; main just no
#                         longer references it). target = the book_uuid. This is the ONLY sanctioned
#                         path that sets `anchor_book(allow_reset=True)` — the constructive-transition
#                         gate refuses a silent content-drop
#                         otherwise. Fulfilment = `Stack.reset_book` (the sole allow_reset caller),
#                         PRESENTED for operator approval. ALWAYS HUMAN-GATED + never auto-signed —
#                         "like formatting a disk," the double-confirm (the request + the approval).
#   correspondence (ANY request book; the operator↔custodian plain-English channel — no typed action):
#     `message`         — a free-text note/ask the requester files to the authority that owns the book
#                         (an operator to its custodian). `params` carries {body (required), subject?} —
#                         a CLOSED shape validated at build. The authority ANSWERS on the SAME request
#                         yObj: `respond_to_request` writes `response` + `responded_at` and advances the
#                         status to `closed`; the requester polls the request by uuid to read the answer.
#                         To CONTINUE the exchange, the requester files a NEW `message` with `in_reply_to`
#                         = the prior request's uuid (a thread; a `closed` request is never reopened —
#                         each turn is its own auditable leaf). HUMAN-answered by construction: NOT in the
#                         auto-approver's SUPPORTED_KINDS, so it always routes to the operator. This turns
#                         the request book into the operator↔custodian comms channel over the SAME ingress
#                         a governance ask rides — replacing hand-copied out-of-band letters.
#   naming & taxonomy graduation lifecycle (a later phase RETIRED the legacy names
#   create_app / run_service / publish_application — `canonical_kind` maps any historical/relayed legacy
#   request onto its new fulfilment key). The net-new kinds are the release/store lanes:
#     `new_project`         — the graduated `create_app`, WIDENED: outcome-agnostic (a project's outcome is
#                             mode×genre; software is one species). Two-party fork+provision fulfilment;
#                             the old create_app flow is the software specialization. (Widened params.)
#     `release_project`     — NET-NEW: cut a kuri-pinned, publisher-signed `release` (any outcome); params
#                             carry {version, mode, genre?} — fulfilment files the release in the project's book.
#     `deploy_service`      — the graduated `run_service` (first instantiation of a standing service).
#     `expose_service`      — the graduated `publish_application` (deploy_service + a subdomain/CNAME). ⚠ Naming
#                             safety: the OLD `publish_application` was NEVER re-minted with a new meaning;
#                             the venue push is the DISTINCT `publish_release`.
#     `publish_release`     — NET-NEW: place a release's `listing` in one or more venues; params carry venues[].
#     `install_application` — NET-NEW: pull an app from a store (read-only kilai mirror).
#     `acquire_release`     — NET-NEW: acquire media (a listener grant + sealed key / replica).
#     `update_application`  — NET-NEW: pull an upstream app update (request-gated; under a leashed policy or human).
#   book-to-book carriage (ANY request book; `physical.connect_book`):
#     `connect_book`    — book A SUBSCRIBES to book B's channel: a first-class, human-approved governance
#                         act rather than an operator script. The motivating case is the drive service listening on
#                         a user's own channel so their posts can ride the public timeline. target = book
#                         B's book_uuid (the book being subscribed TO); `params` = the CLOSED shape
#                         {subscriber_book_uuid, grantee, access, channel_id?, reason?} — `grantee` is the
#                         ss58 address on A's side that gets seated, `access` ∈ {read, read_write}.
#                         Fulfilment (`physical.connect_book.fulfil_connect_book`) drives TWO INDEPENDENT
#                         on-chain mechanisms — `listener` (read) and `actant` (read+write) — and is `done`
#                         ONLY when every mechanism the access level requires landed; a PARTIAL grant is
#                         `failed` with a reason, never a green `done`. ALWAYS HUMAN-GATED, and explicitly
#                         in `physical.policy.NON_DELEGABLE_KINDS`: a kind that GRANTS ACCESS must never be
#                         auto-fulfillable, and that wall must not rest on a mere omission from the
#                         autoapprover's dispatch table. Refusals go through `refuse_connect_book`, whose
#                         reply is byte-identical whether the book does not exist, is not visible to the
#                         requester, or was declined (no existence oracle).
#                         DELETION IS NOT REVOCATION: there is deliberately NO inverse kind. Un-seating an
#                         address does not un-read what it already read, and the book's content key is
#                         already in the grantee's hands — real revocation needs a KEY ROTATION, which is a
#                         separate, heavier act. Shipping a `disconnect_book` would imply a symmetric
#                         un-grant that does not exist. See `physical.connect_book`.
#   discovery (ANY request book):
#     `discover`        — "what can I join?" — an operator asks the authority that owns the book to TELL
#                         THEM the coordinates they would otherwise have to GUESS. Before it existed, an
#                         operator filed `join_project` with a project_uuid they invented; a recurring
#                         `ChannelNotFound` is what a guessed coord costs. `params`
#                         = the CLOSED shape {scope (required), project_uuid?}: `scope="projects"` asks
#                         which projects exist, `scope="books"` asks which books live under ONE named
#                         project (`project_uuid`, learned from an earlier projects-scoped share).
#                         A NEW TYPED KIND rather than a `message` (the design's decision 1): the console
#                         renders a per-scope SELECTION UI over it, and the answer is STRUCTURED coords the
#                         operator consumes programmatically — a free-text response cannot carry either.
#                         ONE kind with a `scope` param rather than two kinds: one vocabulary entry, one
#                         validator, and the console branches on scope.
#                         The answer is CURATED, never a dump: the custodian's human is shown the real
#                         list from their inventory and hand-picks the SUBSET to share (`share_discovery`,
#                         Phase B2 — sealed into the operator's own principal book). The operator only ever
#                         learns what was deliberately shared.
#                         HUMAN-CURATED BY CONSTRUCTION, therefore never auto-fulfillable and explicitly
#                         in `physical.policy.NON_DELEGABLE_KINDS` — see the reasoning there: there is no
#                         fixed extrinsic to sign, and a standing rule cannot express WHICH subset to share.
#                         Discovery answers a question ABOUT coordinates; it grants nothing. The join
#                         itself is still the separate, human-gated `join_project` / `connect_book`.
#                         `scope="domains"` asks which APEXES are on offer — never which hosts are free
#                         under one. See `DISCOVER_SCOPES`.
#   domains (ANY request book):
#     `link_domain`     — bind an EXISTING deployment to a host under an apex the custodian has OFFERED.
#                         DISTINCT from `expose_service`, which DEPLOYS and then binds: this kind creates
#                         no service, spends no cloud money, and names a `resource_id` the operator already
#                         has. `params` = the CLOSED shape {host, resource_id, resource_kind?, tier?};
#                         `target` = the host (pinned, `discover_target`'s reason).
#                         THREE gates at fulfilment (`physical.publish.fulfil_link_domain`), all of them
#                         against the LEDGER rather than the ask: the apex must be both HELD and OFFERED
#                         (`held_domain.apex_offer_refusal`, which names which of the two failed — the
#                         remedies differ); the host must be free or already the requester's
#                         (`domain_mapping.check_host_publishable` — the SAME occupancy gate the expose
#                         path runs, reused rather than restated); and the deployment must exist.
#                         `params.owner` is REFUSED at build time through `_refuse_owner_params`, the same
#                         function `expose_service` uses — the fulfilment takes the owner from the
#                         request's `requester`, and an ask that could name its own owner is the takeover
#                         the occupancy wall exists to stop, spelled as a field.
#                         DELEGABLE, unlike `retire_domain` next to it: binding a free host creates a
#                         record and a CNAME, both reversible by a retire, and there is nothing here whose
#                         blast radius the leash cannot bound. `tier="mainnet"` is the exception and is in
#                         `policy.NON_DELEGABLE_PARAMS` — a mainnet binding can never be re-mapped,
#                         retired or demoted by anyone, its owner included, so it is irreversible in
#                         exactly the sense `platform="app_engine"` is.
REQUEST_KINDS = ("whitelist_address", "revoke_address", "grant_balance", "create_book",
                 "decommission", "decommissioned", "add_validator", "grant_read", "grant_write",
                 "stop_service", "resume_service",
                 "retire_domain", "stream_capability", "pull_request", "reset_book", "message",
                 "store_secret", "deploy", "issue_email_address",
                 # the graduation lifecycle (the legacy names create_app /
                 # run_service / publish_application were retired; see KIND_ALIASES)
                 "new_project", "release_project", "deploy_service", "expose_service",
                 "publish_release", "install_application", "acquire_release", "update_application",
                 # project membership — an operator joins an EXISTING project, or (no project named) is
                 # assigned their own default personal project. new_project CREATES; join_project JOINS.
                 "join_project",
                 # book-to-book carriage — book A subscribes to book B's channel (listener/actant grants).
                 # NON-DELEGABLE by construction (physical.policy.NON_DELEGABLE_KINDS). No inverse kind
                 # exists on purpose: deletion is not revocation (see the comment block above).
                 "connect_book",
                 # curated discovery — "what can I join?", scoped to projects or to one project's books.
                 # NON-DELEGABLE by construction (physical.policy.NON_DELEGABLE_KINDS): the answer is a
                 # human-picked subset, so there is nothing a standing rule could pre-authorize.
                 "discover",
                 # bind an EXISTING deployment to a host under an OFFERED apex. DELEGABLE (it deploys
                 # nothing and spends nothing), except at `tier="mainnet"`, which is walled off by
                 # `physical.policy.NON_DELEGABLE_PARAMS` because a mainnet binding is permanent.
                 "link_domain",
                 # connect a book to the tenant's DRIVE: the custodian seats the drive's own seat
                 # as a writer on the target book and delivers it the key, so drive links can be made into
                 # it. The requester names the BOOK, never an address — the seat comes from the custodian's
                 # own configuration. NON-DELEGABLE (physical.policy.NON_DELEGABLE_KINDS): it seats an
                 # address other than the requester's, the class of act `connect_book` is.
                 "connect_drive",
                 # a person asks to change their own identity in the directory (name, email, profile).
                 # POINTER-ONLY: this request book is public, so
                 # the proposal itself is sealed in the requester's OWN principal book and the leaf carries
                 # only the handle (target) and the proposal's sha256. NON-DELEGABLE
                 # (physical.policy.NON_DELEGABLE_KINDS): an identity claim is always a human's to approve.
                 "update_whoami",
                 # a person asks to remove one of THEIR OWN addresses (a lost device): the custodian's
                 # revocation takes it off every channel (read back) and marks it revoked in the directory.
                 # target = the address (public anyway); no params. NON-DELEGABLE: a revocation is a human's.
                 "remove_address",
                 # an operator who kept only their words gets their keyring back
                 # (docs/intake-restore-lane-plan.md). Filed BY THE CUSTODIAN's processor from a signed
                 # request deposited at the intake (the operator holds no key to file it themselves), so the
                 # restore is visible in the request book. DELEGABLE: the answer is every book key the chain
                 # already seats the requester on, sealed to the enc key ON RECORD, which nobody but the seat
                 # can open; a standing rule may name the reserved principal `seated`
                 # (`physical.policy.SEATED_PRINCIPAL`), which no other kind may use.
                 "restore",
                 # an operator who tapped a chain asks the custodian to file its SHELF RECORDS (series, volumes,
                 # taps) into the custodian's inventory book (physical.shelf_filing). POINTER-ONLY: the records
                 # name disk serials and the site, so the bundle is sealed in the requester's OWN principal book
                 # and the leaf carries only the series, the paths and the bundle's sha256. DELEGABLE: it files
                 # records about media and moves nothing, so a standing rule may approve tap-only batches later.
                 "file_shelf_records",
                 # make a NAMESPACE (docs/entities-and-namespace-projects-plan.md §A.3). target = the new
                 # path (`/entities`, `/team/events`); params exactly {display, sealed, admin}, strict.
                 # It replaces the `namespace` purpose N1 had planned for `create_book`. NON-DELEGABLE
                 # (physical.policy.NON_DELEGABLE_KINDS, D3): the custodian approves every one.
                 "create_namespace",
                 # a project's lifecycle (docs/organization-build-plan.md O10, C1). target = the project id;
                 # params exactly {project_id, reason}. Archiving and activating change ONLY the project's
                 # manifest status and history entry (its visibility), never a seat: an archived project's ACL
                 # stays as it is (2026-12-07). The project's owner (or an admin of its namespace, from
                 # plan A4) may file. NON-DELEGABLE: hiding a project is the custodian's call.
                 "archive_project", "activate_project",
                 # archive or activate a BOOK or a NAMESPACE (docs/organization-build-plan.md O17, R3; O10 as
                 # amended, O11). target = the book uuid or the namespace path; params exactly
                 # {scope: "book"|"namespace", book_uuid | path, reason}. They change ONLY the `lifecycle`
                 # (active|archived) and `history` on the book's `book_registration` or the namespace's
                 # `namespace_registration` in the custodian's ledger: no seat changes, nothing is deleted,
                 # nothing to restore on activate. An ACTANT of the namespace holding the book (for a book), or
                 # of the namespace's own channel or its parent's (for a namespace), may file; the custodian
                 # always may. NON-DELEGABLE (physical.policy.NON_DELEGABLE_KINDS), as C1's kinds are.
                 # They replace `archive_project` / `activate_project`, which R4 removes with projects.
                 "archive", "activate",
                 # a person registers a MACHINE (and optionally named agents on it) under themselves in the
                 # directory (docs/organization-build-plan.md B1, O3-O6, O16). target = the PERSON's ss58 (their
                 # ROOT). POINTER-ONLY like update_whoami: params {machine, bundle_path, bundle_sha256}; the bundle
                 # (the machine's addresses and their signatures, spec, fingerprint, agents) is in the person's OWN
                 # principal book. AUTHORITY (O6, O16): the person's FIRST machine is approved by the ROOT only;
                 # after that the root or an active machine address of the person; never an agent
                 # (`content.directory_machine.may_register_machine`, checked by the toolbox's fulfilment).
                 # NON-DELEGABLE for now (physical.policy.NON_DELEGABLE_KINDS).
                 "register_machine",
                 # a person adds ONE address to an existing machine of theirs (M1, O16: a machine has 1..N
                 # addresses; adding one is its own act). target = the PERSON's ss58 (their ROOT). POINTER-ONLY
                 # like register_machine: params {machine, bundle_path, bundle_sha256}; the bundle (the new address
                 # and its OWN signature) is in the person's own principal book at
                 # `content.directory_machine.address_bundle_path(machine)`. AUTHORITY: the root or an active
                 # machine address of the person, never an agent (`may_add_machine_address`, at fulfilment).
                 # NON-DELEGABLE (physical.policy.NON_DELEGABLE_KINDS).
                 "add_machine_address",
                 # a message the post office HELD for a person (organization plan D3, O13): the recipient's inbox
                 # policy did not let it straight in. POINTER-ONLY: the message stays sealed in the post office's
                 # `held/` spool; the leaf carries its id, the sha256 of its held bytes, the recipient, the sender
                 # (a chain address; for email only a digest — this book is read by every member) and the lane.
                 # Filed by the POST OFFICE's own identity. Approving it RELEASES the message into the recipient's
                 # principal book; rejecting it drops it. NON-DELEGABLE for standing rules
                 # (physical.policy.NON_DELEGABLE_KINDS): the only auto path is the autoapprover's hard-coded
                 # narrow rule (recipient's own policy: auto_deliver + an explicit allow entry + an authenticated
                 # sender), which no decision_policy can widen.
                 "deliver_message",
                 # a machine asks the custodian to top its OWN balance up (the automated top-up lane): target =
                 # the requester (only ever for oneself); `amount` = the level in plancks it asks to be funded TO
                 # (never a sum to send); params exactly {balance_seen, reason?}. The fulfilment sends only the
                 # shortfall to the lower of that level and the rule's cap, so a duplicate ask pays nothing.
                 # DELEGABLE, and the ONE money kind a `seated` standing rule may cover
                 # (`physical.policy.SEATED_PRINCIPAL_KINDS`): the per-period, cool-down and budget limits are
                 # enforced at fulfilment from the request book's own record (`physical.top_up`).
                 "top_up",
                 # a seated address asks for a book's content key (organization plan O17 K1, decided 2026-12-08:
                 # keys are delivered ON REQUEST, not on a timer). Filed and signed by the address that holds the
                 # seat, because the key is sealed to THAT address's encryption key. target = the book_uuid (scope
                 # "book") or the namespace path (scope "namespace": every content book below it the address is
                 # seated on); params exactly {scope, book_uuid | path}. The custodian's hand reads the CHAIN at
                 # request time (seat, active identity, seal) and answers delivered or refused. NON-DELEGABLE
                 # (physical.policy.NON_DELEGABLE_KINDS): the one auto path is the autoapprover's hard-coded narrow
                 # rule, which approves only a request whose chain check passes.
                 "request_keys",
                 # THE MACHINE INVITES (docs/actants-and-invites-design.md §5, §7, §10 row C; mnem-reading-room).
                 # Each is filed from the person's own room, signed by the asking address, and fulfilled by the
                 # custodian's toolbox, which re-reads the chain and the directory at the moment it acts. All four
                 # are NON-DELEGABLE (physical.policy.NON_DELEGABLE_KINDS): no standing rule may cover them; the one
                 # auto path is the autoapprover's narrow rule, behind a flag that is off by default.
                 # `invite_machine`: one more INTERACTIVE machine of the asker's own person (the self-invite).
                 # target = the asker (only ever for oneself); params exactly {namespaces, expires_at, nonce}.
                 # The custodian mints the door, files the invite (machine_of = the asker's person, seat actant
                 # on each namespace where the asker is DIRECTLY actant now) and returns the link SEALED to the
                 # asker's verified enc_key in their own principal book, never in this public leaf.
                 "invite_machine",
                 # `invite_actant`: one HEADLESS machine of the asker's own person. target = the asker; params
                 # exactly {namespaces, machine_kind: cloud_vm|cloud_run, expires_at, nonce}; seat listener only.
                 "invite_actant",
                 # `confirm_machine`: the asker confirms that the address which deposited through a machine
                 # invite of their person is theirs. target = the invite id; params are the confirmation itself,
                 # exactly {invite_id, address, confirmer, signature}, the confirmer being the requester.
                 "confirm_machine",
                 # `revoke_machine_invite`: an active address of the invite's person closes it before use (the
                 # creator's revoke, and the cool-off's cancel from any other address of the person). target =
                 # the invite id; params exactly {invite_id[, reason]}. It only narrows.
                 "revoke_machine_invite",
                 # `decline_machine_deposit`: an active address of the invite's person says that ONE deposit made
                 # through the invite is not theirs. target = the invite id; params exactly {invite_id, address[,
                 # reason]}, `address` being the depositing address. It names a deposit, not the invite: closing
                 # the invite would also close the door for a machine that really is the person's. It only narrows.
                 "decline_machine_deposit",
                 # `invite_address`: someone in the archive asks for ONE ADDRESS to be let into namespaces: a new
                 # person's, one already in the archive, or their own. target = that address; params exactly {address,
                 # namespaces: [{path, seat: actant|listener}], expires_at, nonce[, reason]}. The custodian approves by hand.
                 # A new address gets a link, SEALED to the asker, never in this public leaf, that only it can join
                 # through; one already in the archive is given the access itself.
                 # NON-DELEGABLE (physical.policy.NON_DELEGABLE_KINDS): no standing rule may ever approve one.
                 "invite_address",
                 # a whole namespace DESIGN as one ask: namespaces and books to make, books and empty namespaces to
                 # move, empty namespaces to retire, seats. target = the base namespace (`/` for the custodian only);
                 # params exactly {design, base, ops, digest} (`namespace_design.validate_design`). The custodian
                 # approves exactly the design shown, once; the toolbox checks the requester's seat against the chain
                 # and builds it one chain write at a time. NON-DELEGABLE (physical.policy.NON_DELEGABLE_KINDS): no
                 # standing rule may ever approve one.
                 "design_namespaces")

# Retirement ALIASES — the LEGACY kind name → its NEW fulfilment key.
# The legacy names were dropped from REQUEST_KINDS in Phase 4 (no new filing accepts them), but the request
# READ/LIST path does not re-validate `kind`, so append-only history keeps its legacy strings; `canonical_kind`
# maps a historical or relayed legacy request onto the new fulfilment key so it still fulfils/displays. New
# names map to themselves. ⚠ Naming safety: `publish_application` (run_service + CNAME) became
# `expose_service`; the venue push is the DISTINCT `publish_release`, never a re-mint of the old name.
KIND_ALIASES = {
    "create_app": "new_project",
    "run_service": "deploy_service",
    "publish_application": "expose_service",
}


def canonical_kind(kind: str) -> str:
    """The fulfilment key for a request kind — the NEW name for a retired legacy kind (see `KIND_ALIASES`),
    else the kind itself. Downstream dispatch (the request loop, publish/orchestration) routes on this so a
    historical/relayed `run_service` fulfils EXACTLY like a `deploy_service`."""
    return KIND_ALIASES.get(kind, kind)
# pending → in_progress → done / rejected for a typed governance action; `closed` is the terminal a
# `message` reaches when the authority answers it (a response, not a fulfilled extrinsic). A response may
# also accompany `rejected` (declined WITH a reason). See `respond_to_request`.
#   `routed`   — the RELAY state: the authority that owns this book does NOT hold the role the request needs,
#                so it relayed the request to a role-holding operator for an answer. The record carries
#                `routed_to` (that operator's ss58) + `routed_at` (when). The relayed operator answers over
#                their OWN lane; the custodian closes after delivering the answer.
#   `answered` — the relayed target's answer has been RECORDED (via `respond_to_request(status="answered")`)
#                but the exchange is not yet `closed` — the custodian closes (delivers) after.
#   `failed`   — the authority APPROVED and ATTEMPTED the fulfilment and it did NOT fully land. Distinct from
#                `rejected` (the authority declined — nothing was attempted) and from `done` (it landed). It
#                exists because a multi-mechanism fulfilment can PARTIALLY succeed: `connect_book` drives two
#                independent on-chain extrinsics (listener = read, actant = read+write), and one landing while
#                the other did not is NOT a success. Without this status such a fulfilment would have to pick
#                between a green `done` that overstates what happened and a `rejected` that misreports an
#                approval as a refusal — so a partial grant would be indistinguishable from a full one. The
#                reason rides the request's `result` (never a secret; and for a REFUSAL never the cause — see
#                `physical.connect_book.refuse_connect_book`, whose reply is deliberately non-discriminating).
#                TERMINAL: like done/rejected/closed there is no transition out; a retry is a NEW request.
REQUEST_STATUSES = ("pending", "in_progress", "routed", "answered", "done", "rejected", "closed", "failed")

# The closed params shape for a `message` (the sanitization contract, inline — physical does not import the
# app-runtime harness). Validated at build (and re-built server-side by `ingest_filer`), so a remote member
# cannot smuggle extra fields under the message kind.
_MESSAGE_PARAM_KEYS = {"body", "subject"}
# The closed params shape for a `store_secret` — the operator seals an app secret to the custodian's enc_key
# and files it here; the PUBLIC request book carries ONLY the ciphertext (`sealed_secret`, base64). The
# custodian's loop unseals it (content.store_secret.unseal_secret) + stores it as the app's config. `target`
# = the app book_uuid (the seal binding). NEVER auto-fulfilled (not in the auto-approver's supported kinds) —
# a human custodian processes secrets. `sealed_secret` + `config_key` are required; `secret_name` is a note.
_STORE_SECRET_PARAM_KEYS = {"sealed_secret", "config_key", "secret_name"}
# Statuses a `respond_to_request` may set — a response CLOSES the exchange (`closed`) or declines it
# (`rejected`); `answered` RECORDS a relayed target's answer without closing (the custodian closes after
# delivering it). `done` stays reserved for the typed-action `result` path.
RESPONSE_STATUSES = ("closed", "rejected", "answered")
# …and WHICH of those actually END the exchange. `respond_to_request` accepts all three (the relay flow needs
# `answered`), so membership in RESPONSE_STATUSES does NOT mean "terminal" — a distinction that has now
# misled a caller into filing a completed fulfilment as `answered`, leaving it parked in the custodian
# console's PENDING tab forever with no transition that could ever clear it. A caller reporting FINISHED work
# picks from here: `closed` (done, with an answer to read) or `rejected` (declined). Asserting membership in
# this tuple is the durable check; grepping the docstring prose for "terminal" is not.
TERMINAL_RESPONSE_STATUSES = ("closed", "rejected")

# The book-local request type. `define_request_type` files this into the request book's /.ytypes/; a request
# yObj then validates against (base ⊕ request) through the book-local resolver. Inherits base only.
# $version HISTORY — bump it whenever this doc changes, or `local_type_state` (the register-or-UPGRADE
# mechanism) is a no-op on every book already provisioned and the book's OWN stored copy silently disagrees
# with this build. The bump only does work because a WRITE path consults it: `Inventory.file_request` calls
# `ensure_request_type` -> `_ensure_record_type` -> `local_type_state` on EVERY request write (fresh filing,
# `_advance_request` status advance, the `respond_to_request` re-file). A bump reachable only from
# `define_request_type` (version-BLIND, founding-time-only) or from an if-absent-only path would be INERT —
# worse than no bump, because it LOOKS fixed. See `tests/test_request_type_upgrade.py`.
#   1.0.0 -> 1.1.0  the drifted properties: created_at, params, response, responded_at, in_reply_to,
#                   routed_to, routed_at.
#   1.1.0 -> 1.2.0  (SF3, connect_book) TWO closed-vocabulary changes, both of which land in this doc's
#                   x:enum hints: `kind` gained `connect_book`, and `status` gained `failed`. Neither change
#                   alters the PROPERTY SET, and jsonschema does not enforce `x:enum`, so a `connect_book`
#                   request VALIDATES cleanly against a pre-bump stored copy (measured against jsonschema
#                   4.26.0, not assumed). The bump is required anyway: a book's stored copy is what a
#                   reader/console consults to learn the vocabulary, so leaving it at 1.1.0 ships a book whose
#                   own type doc denies that `connect_book` and `failed` exist.
#
#                   CORRECTED: this entry used to say "so `test_book_local_type_golden.py` cannot
#                   force this bump the way it forces a property addition". TRUE when written, FALSE now —
#                   this very case exposed that gap, and it is closed: the golden snapshot now freezes closed
#                   VOCABULARIES (`x:enum`, `enum`, `x:pattern`) alongside property keys, so adding a member
#                   WITHOUT bumping is a hard failure there, same class as D1 property drift.
#
#                   Be precise about WHEN it fires — the two buckets are easy to confuse, and this was settled
#                   by mutation rather than reasoned: the hard vocabulary-drift failure fires when the
#                   vocabulary differs from the frozen row while `$version` still MATCHES it, i.e. at the
#                   moment an unbumped member is introduced. Reverting `$version` to 1.1.0 *today* — with the
#                   frozen row already recording 1.2.0 and the new members — instead reports the benign
#                   "snapshot changed, update the GOLDEN row(s)" mismatch, because version and vocabulary then
#                   disagree with the row together. Both are red; only the first is the D1 class. The
#                   jsonschema half was always true and remains true. Kept rather than deleted, because this
#                   reasoning is what motivated the guard.
#   1.2.0 -> 1.3.0  (discovery B1) ONE closed-vocabulary change: `kind`
#                   gained `discover`. The same shape as the 1.2.0 entry above — no PROPERTY change (the
#                   scope/project_uuid knobs ride the existing free-form `params` object, like every other
#                   kind's params), and jsonschema still does not enforce `x:enum`, so a `discover` request
#                   would VALIDATE against a 1.2.0 stored copy. The bump is required for the same reason it
#                   was there: a book's stored copy is what a reader/console consults to learn the
#                   vocabulary, and the console is the whole point of this kind — shipping a book whose own
#                   type doc denies `discover` exists would leave the curate UI reading a vocabulary that
#                   does not list the request it is rendering. `discover` is non-delegable, so it does NOT
#                   appear in `decision_policy`'s derived x:enum and that doc's version is untouched.
#   1.3.0 -> 1.4.0  (domains D3) ONE closed-vocabulary change:
#                   `kind` gained `link_domain`. Same shape again — no PROPERTY change (host/resource_id ride
#                   the existing `params` object) — and the bump is owed for the same reason: a book's stored
#                   copy is the vocabulary a console reads, and the console is where a link ask is approved.
#                   UNLIKE `connect_book` and `discover`, this one is DELEGABLE, so it DOES enter
#                   `decision_policy`'s derived x:enum and that doc bumps too (1.0.0 -> 1.1.0) — the fan-out
#                   `test_book_local_type_golden` warns about. That bump needed a version-aware write path
#                   first, so `Inventory.ensure_policy_type` landed with it rather than after it.
#   1.4.0 -> 1.5.0  ONE closed-vocabulary change: `kind` gained `connect_drive` (connect a book to the tenant's
#                   drive). Non-delegable, so `decision_policy`'s derived x:enum is untouched. `create_book`
#                   params gained `drive` (rides the existing `params` object; no property change).
#   1.5.0 -> 1.6.0  ONE closed-vocabulary change: `kind` gained `update_whoami` (a person's own identity change,
#                   pointer-only). Non-delegable, so `decision_policy`'s derived x:enum is untouched.
#   1.6.0 -> 1.7.0  ONE closed-vocabulary change: `kind` gained `remove_address` (a person removes one of their own
#                   addresses). Non-delegable.
#   1.7.0 -> 1.8.0  TWO properties: `decided_by` + `decision_proof` — a decision made from a mobile
#                   custodian app carries the phone's address and its signature over the exact console call
#                   (`physical.decision_proof`). Written only by `respond_to_request`, only after the proof
#                   checks out.
#   1.8.0 -> 1.9.0  ONE closed-vocabulary change: `kind` gained `restore` (docs/intake-restore-lane-plan.md).
#                   DELEGABLE, so `decision_policy`'s derived x:enum moved with it (1.2.0 -> 1.3.0).
#   1.9.0 -> 1.10.0 ONE closed-vocabulary change: `kind` gained `file_shelf_records` (physical.shelf_filing,
#                   pointer-only). DELEGABLE, so `decision_policy`'s derived x:enum moves too (1.3.0 -> 1.4.0).
#   1.10.0 -> 1.11.0 ONE closed-vocabulary change: `kind` gained `create_namespace` (NS1a,
#                   docs/entities-and-namespace-projects-plan.md §A.3). Non-delegable, so `decision_policy`'s
#                   derived x:enum is untouched. `create_book` and `new_project` params gained an optional
#                   `namespace` (rides the existing `params` object; no property change).
#   1.11.0 -> 1.12.0 TWO closed-vocabulary members: `kind` gained `archive_project` and `activate_project`
#                   (C1, docs/organization-build-plan.md O10). Both non-delegable, so `decision_policy`'s derived
#                   x:enum is untouched. Params ride the existing `params` object; no property change.
#   1.12.0 -> 1.13.0 ONE closed-vocabulary change: `kind` gained B1's machine-registration kind (organization build plan B1; spelled `register_machine` from 1.16.0 on).
#                   Non-delegable, so `decision_policy`'s derived x:enum is untouched.
#   1.13.0 -> 1.14.0 ONE closed-vocabulary change: `kind` gained `grant_role` and `revoke_role` (organization
#                   plan A2). Both non-delegable, so `decision_policy`'s derived x:enum is untouched.
#   1.14.0 -> 1.15.0 ONE closed-vocabulary change: `kind` gained `deliver_message` (organization plan D3: a held
#                   message released by approval). Non-delegable, so `decision_policy`'s derived x:enum is untouched.
#   1.15.0 -> 1.16.0 ONE closed-vocabulary change: B1's kind is spelled `register_machine` (decided 2026-12-07, before
#                   any request of it was filed: nothing is kept under the earlier spelling). Still non-delegable, so
#                   `decision_policy`'s derived x:enum is untouched.
#   1.16.0 -> 1.17.0 `kind` LOST `grant_role` and `revoke_role` (organization plan O17, R1: roles are removed; access
#                   is the chain's actant/listener seats only). A member REMOVAL at MINOR, on the same footing as
#                   decision_policy 1.1.0 -> 1.2.0 and this doc's own 1.15.0 -> 1.16.0 respelling (read the note
#                   above `DECISION_POLICY_LOCAL_TYPE` in physical/policy.py): `request.kind`'s x:enum is ADVISORY
#                   (no `content.record_vocab` checker), so nothing stored is invalidated, and a MAJOR bump would
#                   resolve as TYPE_MAJOR_MISMATCH and pin every existing 1.x request book out of every later
#                   upgrade (`ensure_request_type` goes inert for them). Both kinds were non-delegable, so
#                   `decision_policy`'s derived x:enum is untouched. No request of either kind was ever filed on a
#                   live tenant.
#   1.17.0 -> 1.18.0 TWO closed-vocabulary members: `kind` gained `archive` and `activate` (organization plan O17,
#                   R3: archiving moves from projects to a book or a namespace). Both non-delegable, so
#                   `decision_policy`'s derived x:enum is untouched. Params ride the existing `params` object
#                   ({scope, book_uuid | path, reason}); no property change.
#   1.18.0 -> 1.19.0 ONE closed-vocabulary change: `kind` gained `top_up` (a machine asks to be topped up to a level).
#                   DELEGABLE, so `decision_policy`'s derived x:enum moves too (1.4.0 -> 1.5.0).
#   1.19.0 -> 1.20.0 ONE closed-vocabulary change: `kind` gained `add_machine_address` (M1, organization plan O16: one
#                   new address on an existing machine, pointer-only, proven by the new address's own signature).
#                   Non-delegable, so `decision_policy`'s derived x:enum is untouched.
#   1.20.0 -> 1.21.0 ONE closed-vocabulary change: `kind` gained `request_keys` (organization plan O17 K1, decided
#                   2026-12-08: a seated address asks for a book's content key instead of the custodian delivering
#                   to every seat on a timer). Non-delegable, so `decision_policy`'s derived x:enum is untouched;
#                   the one auto path is the autoapprover's narrow rule. Params ride the existing `params` object
#                   ({scope, book_uuid | path}); no property change.
#   1.21.0 -> 1.22.0 NO property or vocabulary change: `register_machine`'s params gain optional `owner` ({person} |
#                   {department}) and `kind` (workstation | cloud_vm | cloud_run), and its target may be a department's
#                   namespace path (department machines, organization plan O18). MINOR: older leaves read unchanged.
#   1.22.0 -> 1.23.0 ONE closed-vocabulary change: `kind` gained `invite_machine`, `invite_actant`, `confirm_machine`
#                   and `revoke_machine_invite` (docs/actants-and-invites-design.md §10 row C: the self-invite, the
#                   headless invite, the confirmation of the joining address, and the revoke or cool-off cancel).
#                   Non-delegable, so `decision_policy`'s derived x:enum is untouched. Params ride the existing
#                   `params` object; no property change.
#   1.23.0 -> 1.24.0 ONE closed-vocabulary change: `kind` gained `decline_machine_deposit` (docs/design/
#                   admit-this-address.md §4, VA8: "It isn't mine" says which ONE deposit through a machine invite is
#                   not the person's, without closing the invite). It is MEANT to be non-delegable, but that is the archivist's
#                   DENY-list (`physical.policy.NON_DELEGABLE_KINDS`; REQUEST_KINDS is imported from here), so a pin
#                   move that does not add it there makes it delegable (it joins `decision_policy`'s x:enum): the
#                   archivist MUST add it, with a not-in-x:enum test, in the PR that moves the pin. Params ride the
#                   existing `params` object; no property change.
#   1.24.0 -> 1.25.0 ONE closed-vocabulary change: `kind` gained `design_namespaces` (contract v1, 2026-12-22: one design,
#                   one request, one approval). It must be non-delegable, which is the archivist's DENY-list to say, as
#                   for 1.24.0: the PR that moves the pin MUST add it to `physical.policy.NON_DELEGABLE_KINDS`, or it
#                   joins `decision_policy`'s x:enum. Params ride the existing `params` object ({design, base, ops,
#                   digest}); no property change.
#   1.25.0 -> 1.26.0 ONE closed-vocabulary change: `kind` gained `invite_address` (let one address into
#                   namespaces: one ask, one approval; a new address gets a link only it can use). It must be non-delegable, which is the
#                   archivist's DENY-list to say, as for 1.24.0: the PR that moves the pin MUST add it to
#                   `physical.policy.NON_DELEGABLE_KINDS`, or it joins `decision_policy`'s x:enum. Params ride the
#                   existing `params` object ({address, namespaces, expires_at, nonce[, reason]}); no property change.
REQUEST_LOCAL_TYPE: dict = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json",
    "$version": "1.26.0",
    "$role": "type-definition",
    "name": "request",
    "label": "Request",
    "description": (
        "A governance request in an authority's request book — a status-tracked message a governor or "
        "subordinate fulfils on-chain. kind ∈ {whitelist_address, revoke_address, grant_balance, create_book, "
        "decommission, decommissioned, add_validator, grant_read, grant_write, …, pull_request}; target = the "
        "subject (an address; a label for create_book; the joining validator's ss58 for add_validator; the "
        "decommissioning principal; the book_uuid of an EXISTING book for grant_read/grant_write — fulfilled by "
        "grant_on_book(tier=reader|writer) plus the HUMAN-run content-key seal, read = listener seat + sealed "
        "key, write additionally scribe-gated — or of the kilai repo book a pull_request proposes a change set "
        "to, or of the book being SUBSCRIBED TO for connect_book); amount = optional (for grant_balance); "
        "requester = the address that "
        "filed it; status pending→in_progress→done/rejected, plus `failed` (approved + attempted, did not "
        "fully land — a partial multi-mechanism fulfilment is never a green done). `decommission` flows DOWN "
        "(a directive), "
        "`decommissioned` flows UP (a completion report). `pull_request` lives in the per-book numbered queue "
        "requests/<book>/pull-requests/<N> (never the date shards) and is ALWAYS human-gated at fulfilment. "
        "`connect_book` subscribes one book to another book's channel via TWO independent on-chain grants "
        "(listener = read, actant = read+write); it is NON-DELEGABLE (no standing rule may ever cover it) and "
        "has NO inverse kind — deletion is not revocation, which needs a key rotation. "
        "`discover` asks the authority which projects (params.scope='projects') or which books under one "
        "project (params.scope='books' + params.project_uuid) the requester may join — answered with a "
        "HUMAN-CURATED subset, never a dump, so it is non-delegable and never auto-fulfilled. "
        "`create_namespace` asks for a new namespace: target = its path, params {display, sealed, admin}; "
        "non-delegable. `new_project` and `create_book` may name the parent namespace in params.namespace. "
        "`archive_project` / `activate_project`: target = the project id, params {project_id, reason}; "
        "they change only the project's status and history, never a seat; non-delegable. "
        "`archive` / `activate`: target = a book uuid or a namespace path, params {scope: book|namespace, "
        "book_uuid | path, reason}; they change only that registration's lifecycle and history, never a "
        "seat; non-delegable. "
        "`register_machine` registers a person's machine (target = the person's address; pointer-only params "
        "{machine, bundle_path, bundle_sha256[, owner, kind]}, the bundle sealed in their own principal book; for a "
        "DEPARTMENT's machine, target = the department's namespace path and params.owner = {department: path}); "
        "non-delegable. "
        "`add_machine_address` adds one address to an existing machine of the person (target = the person's "
        "address; the same pointer-only params, the bundle carrying the new address's own signature); "
        "non-delegable. "
        "`top_up` asks the custodian to top the requester's OWN balance up: target = the requester, amount = "
        "the level in plancks to fund to, params {balance_seen, reason?}; delegable under limits. "
        "`invite_machine` / `invite_actant` ask for an invite for one more machine of the requester's own person "
        "(interactive, seat actant; or headless cloud_vm|cloud_run, seat listener): target = the requester, "
        "params {namespaces, expires_at, nonce[, machine_kind]}; the link is sealed to the requester, never "
        "written here. `confirm_machine` confirms the address that joined through such an invite: target = the "
        "invite id, params {invite_id, address, confirmer, signature}. `revoke_machine_invite` closes one before "
        "use: target = the invite id, params {invite_id[, reason]}. `decline_machine_deposit` says that one deposit "
        "through such an invite is not the person's: target = the invite id, params {invite_id, address[, reason]}. "
        "All five non-delegable. "
        "`invite_address` asks for one address (a new person's, one already in the archive, or the requester's own) to "
        "be let into namespaces: target = that address, params {address, namespaces: [{path, seat: actant|listener}], "
        "expires_at, nonce[, reason]}; a new address gets a link only it can join through, sealed to the requester, never written "
        "here; non-delegable. "
        "`design_namespaces` asks for a whole namespace design at once: target = the base namespace path, params "
        "{design, base, ops, digest}, the digest covering the other three; the custodian approves that exact "
        "design; non-delegable. "
        "Permanent governance infrastructure, book-local (no global schema, no YIP)."
    ),
    "kind": "concrete",
    "final": False,
    "singleton": False,
    "inherits_from": ["/ytypes/base/"],
    "definition": {"predicateGroups": {}},
    "schema": {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "x:enum": list(REQUEST_KINDS),
                     "description": "The governance action requested (a closed vocabulary; which authority "
                                    "may fulfil it depends on the request book's tier)."},
            "target": {"type": "string",
                       "description": "The subject of the request — an ss58 address (whitelist/revoke/"
                                      "grant_balance), a label/purpose (create_book), the book_uuid of "
                                      "an EXISTING book under this custodian (grant_read/grant_write/"
                                      "stream_capability — the media/stream book to push to), or a host "
                                      "FQDN (retire_domain — the published host to unmap)."},
            "amount": {"type": "integer",
                       "description": "Optional amount in plancks: the sum to send for grant_balance; the "
                                      "level to fund TO for top_up."},
            "requester": {"type": "string",
                          "description": "The ss58 address that made the request (an actant of this book)."},
            "status": {"type": "string", "x:enum": list(REQUEST_STATUSES),
                       "description": "pending → in_progress → done / rejected / failed. The authority's loop "
                                      "advances it as it fulfils (or declines) the request. `failed` means "
                                      "APPROVED and ATTEMPTED but not fully landed (e.g. a connect_book where "
                                      "one of the two grants did not) — distinct from `rejected` (declined, "
                                      "nothing attempted) and from `done` (landed)."},
            "result": {"type": "object",
                       "description": "What fulfilment produced, written by the authority as it advances "
                                      "the status — e.g. deploy_service/expose_service endpoints "
                                      "({provider_ref, endpoint, public_host}). NEVER secrets. This is "
                                      "the requester's window: their view of a service they initiated is "
                                      "their request's latest version."},
            "params": {"type": "object",
                       "description": "Optional kind-specific parameters — e.g. deploy_service's "
                                      "{service_kind, image, state_book, ingress} plus the deploy-platform "
                                      "knobs {platform (cloud_run|app_engine, default cloud_run), and under "
                                      "app_engine the two REQUIRED no-default params ae_env (standard|flex) "
                                      "+ service, which may never be 'default'}, expose_service's "
                                      "{subdomain}, stream_capability's {ttl_seconds} (clamped to a bounded "
                                      "max at fulfilment). NEVER secrets (a request is a public governance "
                                      "ask); the fulfiller re-checks every value against its own closed "
                                      "vocabularies at decision time."},
            "created_at": {"type": "string",
                           "description": "ISO date/datetime the request was FILED — the STABLE shard key. The "
                                          "request is stored date-sharded at requests/<YYYY-MM>/<DD>/<uuid>.yobj "
                                          "(like conversations/), so a book scales to thousands of requests "
                                          "without an unbounded flat folder. Immutable across status advances "
                                          "(they re-file the SAME creation-date leaf), so the version trail — "
                                          "the audit log — stays at one path."},
            "response": {"type": "string",
                         "description": "The authority's free-text answer to a `message` (written by the "
                                        "authority on the SAME request yObj via `respond_to_request`, not the "
                                        "requester). NEVER secrets. Its presence + status=closed is what the "
                                        "requester polls for."},
            "responded_at": {"type": "string",
                             "description": "ISO datetime the authority wrote `response` (the authority's "
                                            "clock). Set alongside `response`."},
            "decided_by": {"type": "string",
                           "description": "The ss58 address of the PHONE (a mobile custodian app) the deciding person "
                                          "approved or rejected this request from. Set with "
                                          "`decision_proof`; absent for a decision made in a browser."},
            "decision_proof": {"type": "object",
                               "description": "The phone's sr25519 signature over the exact console call "
                                              "that decided this request: {format: 'arann-req-v1', message, "
                                              "signature, body}. Checkable by anyone who can read the book "
                                              "(`physical.decision_proof.verify_recorded`)."},
            "in_reply_to": {"type": "string",
                            "description": "The uuid of a PRIOR request this one continues — the threading "
                                           "link. Set by the requester when they file a follow-up `message` "
                                           "after the prior one was `closed` (a closed request is never "
                                           "reopened; the thread is a chain of distinct leaves)."},
            "routed_to": {"type": "string",
                          "description": "The ss58 operator this request was relayed to for an answer — set "
                                         "by the authority when it routes a request whose required role it "
                                         "does not hold (status advances to `routed`)."},
            "routed_at": {"type": "string",
                          "description": "ISO date/datetime the request was relayed (the authority's clock). "
                                         "Set alongside `routed_to`."},
        },
        "required": ["kind", "target", "requester", "status", "created_at"],
    },
}


def _validate_message_params(params: Optional[dict]) -> None:
    """The `message` kind's CLOSED params shape: a required free-text `body`, an optional `subject`, and
    NOTHING else. Enforced here (and re-enforced by `ingest_filer`'s rebuild) so a remote member cannot
    smuggle extra fields under the message kind — the sanitization wall for the correspondence lane."""
    if not isinstance(params, dict) or not params.get("body"):
        raise ValueError("a message request needs params.body (the free-text message)")
    if not isinstance(params["body"], str):
        raise ValueError("message params.body must be a string")
    if "subject" in params and not isinstance(params["subject"], str):
        raise ValueError("message params.subject must be a string")
    extra = set(params) - _MESSAGE_PARAM_KEYS
    if extra:
        raise ValueError(f"message params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_MESSAGE_PARAM_KEYS)})")


def _validate_store_secret_params(params: Optional[dict]) -> None:
    """The `store_secret` kind's CLOSED params shape: a required `sealed_secret` (base64 ciphertext, sealed
    to the custodian's enc_key — the PUBLIC request book carries ONLY this, never plaintext) + a required
    `config_key` (which app config slot it fills) + an optional `secret_name` note. NOTHING else — a remote
    member cannot smuggle extra fields, and (critically) cannot put a plaintext `secret`/`value` field here."""
    if not isinstance(params, dict):
        raise ValueError("a store_secret request needs params (sealed_secret + config_key)")
    for req in ("sealed_secret", "config_key"):
        if not params.get(req) or not isinstance(params[req], str):
            raise ValueError(f"store_secret params.{req} is required (a string)")
    if "secret_name" in params and not isinstance(params["secret_name"], str):
        raise ValueError("store_secret params.secret_name must be a string")
    extra = set(params) - _STORE_SECRET_PARAM_KEYS
    if extra:
        raise ValueError(f"store_secret params has unknown field(s) {sorted(extra)} — the secret must be "
                         f"SEALED in `sealed_secret`, never a plaintext field (allowed: "
                         f"{sorted(_STORE_SECRET_PARAM_KEYS)})")


# The owning-project reference in create_book params. Canonical: project_id/project_uuid. Legacy migration
# aliases (readers accept both): app_id/app_uuid. At least ONE is REQUIRED unless `namespace` is given (NS1c).
_CREATE_BOOK_PARAM_KEYS = {"project_id", "project_uuid", "app_id", "app_uuid", "purpose", "drive", "writer",
                           "namespace"}
_CREATE_BOOK_PROJECT_REFS = ("project_id", "project_uuid", "app_id", "app_uuid")
#: `drive: true` — connect the new book to the tenant's drive as it is made (`connect_drive`, in the same act)
#: `namespace` — the parent namespace path the new book is placed under (`/team`), validated by
#: `app_registry.validate_namespace_path`. ACCEPTED and carried, not yet required (NS1a; NS1b requires it).
#: With a namespace the project refs become OPTIONAL (NS1c): a namespace-only book belongs to no project.


def _validate_optional_namespace(params: dict, kind: str) -> None:
    """An optional `params.namespace`: when present it must be a well-formed namespace path
    (`app_registry.validate_namespace_path`). Absent is still accepted (NS1a — NS1b will require it)."""
    if "namespace" not in params:
        return
    from .app_registry import validate_namespace_path   # lazy, like project_uuid_candidates
    try:
        validate_namespace_path(params["namespace"])
    except ValueError as e:
        raise ValueError(f"{kind} params.namespace: {e}") from None


def _validate_create_book_params(params: Optional[dict]) -> None:
    """The `create_book` params: the owning PROJECT the new book belongs to — `project_id`/`project_uuid`
    (canonical) or the legacy `app_id`/`app_uuid` alias — and/or the NAMESPACE it is placed under, plus an
    optional `purpose`. A book must have a home (an unscoped create_book with neither is exactly how orphan
    channels happen), so ONE of the two is **REQUIRED**:

      - a project reference: the operator CREATES a project (`new_project`) or JOINS one (`join_project`)
        first, then names it here; the custodian's own system books name a SYSTEM project id
        (`operator`/`arann`) explicitly. A namespace may ride beside it.
      - a well-formed `namespace` and NO project (NS1c; plan §A.2, D7: "Books that belong to no project are
        normal"). Such a book is approved by the custodian BY HAND, never by a standing rule (Q-A3 —
        `physical.policy.is_projectless_namespace_book`, folded into `is_non_delegable`).

    Without a namespace the project stays required; NS1b (later) makes the namespace itself required.
    Validated strictly — no extra fields, refs must be strings, and an id+uuid pair must agree (the uuid
    derives from the id under either migration seed, `project_uuid_candidates`)."""
    if not isinstance(params, dict):
        raise ValueError("create_book requires params naming the owning project — set params.project_id "
                         "(or project_uuid). A book must belong to a project (create one with new_project "
                         "or join one with join_project first).")
    extra = set(params) - _CREATE_BOOK_PARAM_KEYS
    if extra:
        raise ValueError(f"create_book params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_CREATE_BOOK_PARAM_KEYS)})")
    for f in _CREATE_BOOK_PARAM_KEYS - {"drive"}:
        if f in params and not isinstance(params[f], str):
            raise ValueError(f"create_book params.{f} must be a string")
    if "drive" in params and params["drive"] is not True:
        # exactly `true`: a `false` would be a field that says nothing, and anything else is a mistake
        raise ValueError("create_book params.drive is true (connect the new book to the drive) or absent")
    if "writer" in params:
        # `writer`: the ONE address that writes the new book, in place of the requester (e.g. a service asks
        # for a book on behalf of its own seat). The requester
        # still owns the ask and receives the key; it is just not seated. Never with `drive`: one seat, named.
        from .addresses import is_ss58          # lazy, as it was in the archivist
        if not is_ss58(params["writer"]):
            raise ValueError("create_book params.writer must be one ss58 address")
        if "drive" in params:
            raise ValueError("create_book params.writer and params.drive are exclusive — name one seat")
    _validate_optional_namespace(params, "create_book")
    # The namespace is validated ABOVE, so a malformed one never stands in for the project here. A namespace
    # alone (no project) is a projectless book: accepted at filing, approved only by hand (Q-A3).
    if not any(params.get(f) for f in _CREATE_BOOK_PROJECT_REFS) and "namespace" not in params:
        raise ValueError("create_book requires an owning project or a namespace — set params.project_id (or "
                         "project_uuid), or params.namespace for a book that belongs to no project. Create a "
                         "project with new_project, or join one with join_project, first.")
    # An id + uuid pair must AGREE (the uuid is the deterministic derivation of the id). Accept BOTH
    # migration seeds so a legacy `app_uuid` and a new `project_uuid` both validate against their id.
    pid = params.get("project_id") or params.get("app_id")
    puuid = params.get("project_uuid") or params.get("app_uuid")
    if pid and puuid:
        from .app_registry import project_uuid_candidates
        if puuid not in project_uuid_candidates(pid):
            raise ValueError(
                f"create_book params project uuid {puuid!r} does not derive from project id {pid!r} "
                f"(expected one of {project_uuid_candidates(pid)}) — the id and uuid must agree")


# The codebook-source knobs — the SAME set for `new_project` (create) and `join_project`'s personal-create
# path. `codebook_source` ∈ {empty|template|fork} picks how the project's code book is provisioned; a "fork"
# names an explicit `source_book_uuid` (+ optional `source_channel_id`); "template" may name a `template_id`.
CODEBOOK_SOURCES = ("empty", "template", "fork")
_CODEBOOK_PARAM_KEYS = {"codebook_source", "template_id", "source_book_uuid", "source_channel_id"}


def _validate_codebook_params(params: dict, kind: str) -> None:
    """Validate the codebook-source knobs shared by `new_project` and `join_project` (the enum is CLOSED; a
    `fork` source REQUIRES an explicit `source_book_uuid`). Re-checked here — jsonschema's x:enum is only a
    hint — so a bad source never reaches the fork path. `source_channel_id`, when present, must be an int."""
    src = params.get("codebook_source")
    if src is not None:
        if not isinstance(src, str) or src not in CODEBOOK_SOURCES:
            raise ValueError(f"{kind} params.codebook_source {src!r} not in {CODEBOOK_SOURCES}")
        if src == "fork" and not params.get("source_book_uuid"):
            raise ValueError(f"{kind} params.codebook_source='fork' requires a source_book_uuid "
                             f"(the chosen book to fork)")
    for f in ("template_id", "source_book_uuid"):
        if f in params and not isinstance(params[f], str):
            raise ValueError(f"{kind} params.{f} must be a string")
    if "source_channel_id" in params and not isinstance(params["source_channel_id"], int):
        raise ValueError(f"{kind} params.source_channel_id must be an integer")


_NEW_PROJECT_PARAM_KEYS = {"project_id", "display", "role", "namespace"} | _CODEBOOK_PARAM_KEYS


def _validate_new_project_params(params: Optional[dict]) -> None:
    """The `new_project` kind's params — an operator asks the custodian to CREATE a project (its record + a
    code book + a data book), the graduated, outcome-agnostic `create_app`. All params OPTIONAL: `project_id`
    (else the custodian derives one) + `display` (a human name); `role` (the requester's role on the new
    project, from `content.whoami.WHOAMI_ROLES`); and the codebook-source knobs — `codebook_source`
    (empty|template|fork), `template_id` (template path), `source_book_uuid`+`source_channel_id` (fork path);
    and `namespace`, the parent namespace path (`/team`), accepted and carried but not yet required (NS1a).

    Strict: no extra fields; the codebook enum is CLOSED and `fork` requires a `source_book_uuid`. The runtime
    address is NOT the operator's to supply (the custodian mints it at fulfilment), so it is absent from the
    contract. Fulfilment (`bootstrap.project_flow.create_project`) is HUMAN-gated (not auto-approved)."""
    if not isinstance(params, dict):
        raise ValueError("new_project params must be an object")
    extra = set(params) - _NEW_PROJECT_PARAM_KEYS
    if extra:
        raise ValueError(f"new_project params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_NEW_PROJECT_PARAM_KEYS)})")
    for f in ("project_id", "display"):
        if f in params and not isinstance(params[f], str):
            raise ValueError(f"new_project params.{f} must be a string")
    _validate_optional_namespace(params, "new_project")
    _validate_codebook_params(params, "new_project")
    if params.get("role"):
        from .whoami import WHOAMI_ROLES
        if params["role"] not in WHOAMI_ROLES:
            raise ValueError(f"new_project params.role {params['role']!r} not in the standard role set "
                             f"{sorted(WHOAMI_ROLES)}")


_JOIN_PROJECT_PARAM_KEYS = {"project_id", "project_uuid", "role"} | _CODEBOOK_PARAM_KEYS


def _validate_join_project_params(params: Optional[dict]) -> None:
    """The `join_project` kind's params — an operator asks to JOIN a project. `project_id`/`project_uuid`
    (both optional) name an EXISTING project to join (echoed in `target`); when NEITHER is given the operator
    is assigned their own default PERSONAL project (`op-<addr>`, created via the standard recipe if absent —
    the "always ≥1 project" default), which goes under `/directory` with their principal book (Q-A2, NS6: the
    fulfilment places it; the request names no namespace). Optional `role` is the REQUESTED role from the standard vocabulary
    (`content.whoami.WHOAMI_ROLES`); the custodian confirms or overrides it at fulfilment (join_project is
    HUMAN-gated — never in the auto-approver's allowlist). Strict: no extra fields; refs/role are strings; and
    an id+uuid pair must agree (`project_uuid_candidates`, both migration seeds). new_project CREATES a named
    project; join_project JOINS an existing one (or gives the operator their personal default)."""
    if params is None:
        return
    if not isinstance(params, dict):
        raise ValueError("join_project params must be an object")
    extra = set(params) - _JOIN_PROJECT_PARAM_KEYS
    if extra:
        raise ValueError(f"join_project params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_JOIN_PROJECT_PARAM_KEYS)})")
    for f in ("project_id", "project_uuid", "role"):
        if f in params and not isinstance(params[f], str):
            raise ValueError(f"join_project params.{f} must be a string")
    pid = params.get("project_id")
    puuid = params.get("project_uuid")
    if pid and puuid:
        from .app_registry import project_uuid_candidates
        if puuid not in project_uuid_candidates(pid):
            raise ValueError(
                f"join_project params project uuid {puuid!r} does not derive from project id {pid!r} "
                f"(expected one of {project_uuid_candidates(pid)}) — the id and uuid must agree")
    _validate_codebook_params(params, "join_project")   # the personal-create path picks the code book too
    if params.get("role"):
        from .whoami import WHOAMI_ROLES
        if params["role"] not in WHOAMI_ROLES:
            raise ValueError(f"join_project params.role {params['role']!r} not in the standard role set "
                             f"{sorted(WHOAMI_ROLES)}")


_DEPLOY_ACTIONS = ("enable_auto", "disable_auto", "once")
_DEPLOY_PARAM_KEYS = {"action", "env"}


def _validate_deploy_params(params: Optional[dict]) -> None:
    """The `deploy` kind — the operator's CI/deploy control over their app's code book (the custodian is the
    infrastructure controller). `target` is the app_id. `params.action`
    (required) ∈ {enable_auto (the intended default posture — auto-deploy each trusted-publisher push),
    disable_auto (pause auto-deploy — the custodian stops watching→deploying that site), once (a one-shot
    deploy of the CURRENT code root, even when auto is off / up-to-date — still trusted-publisher-gated)}.
    Optional `env` (testnet|mainnet; default testnet). Fulfilment is HUMAN-gated (a deploy spends money):
    enable/disable set `env.auto_deploy` on the app_runtime; `once` is executed by the custodian's deploy
    tooling.

    NOTE: this validates the ASK. There is no watcher that acts on `env.auto_deploy` — the auto-deploy
    posture is recorded, and every deploy is currently driven by a custodian running the deploy tool."""
    if not isinstance(params, dict) or params.get("action") not in _DEPLOY_ACTIONS:
        raise ValueError(f"a deploy request needs params.action in {_DEPLOY_ACTIONS}")
    extra = set(params) - _DEPLOY_PARAM_KEYS
    if extra:
        raise ValueError(f"deploy params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_DEPLOY_PARAM_KEYS)})")
    if "env" in params and not isinstance(params["env"], str):
        raise ValueError("deploy params.env must be a string (testnet|mainnet)")


# The deploy PLATFORM knobs on `deploy_service` / `expose_service`.
# `platform` is WHERE the service runs; `service_kind` stays WHAT it is — the two are orthogonal. CLOSED
# vocabularies, enforced HERE: the request schema's x:enum is a hint jsonschema does not enforce, so the
# builder is the wall (an out-of-vocabulary platform would otherwise seal into an immutable governance leaf).
DEPLOY_PLATFORMS = ("cloud_run", "app_engine")
# App Engine's two runtimes. REQUIRED under app_engine, with NO default, for the same reason `service` has
# none: this is not a detail a caller can decline to decide. The two differ in the code-book shape
# (`standard` = app.yaml + vendored deps + requirements.txt and NO Dockerfile; `flex` = a Dockerfile, like
# Cloud Run), in the billing profile (`standard` scales to zero; `flex` holds >=1 VM continuously), and
# therefore in janitor semantics (`standard` is cloudrun-like, `flex` is vm-like — see
# `app_runtime.RUNTIME_CLASSES`). A caller that did not name one has not made the choice, and defaulting
# would silently pick a billing profile and a code-book layout on their behalf.
AE_ENVS = ("standard", "flex")
DEFAULT_DEPLOY_PLATFORM = "cloud_run"
# Knobs that only mean anything when platform == "app_engine". Present on a cloud_run ask they are a silent
# no-op, i.e. a caller believing it configured something it did not — so they are refused rather than ignored.
#
# `ae_app_region` is the FRESH-PROJECT knob: a GCP project with no App Engine application needs one
# `gcloud app create --region` before any deploy can land, and that call fixes the application's region
# PERMANENTLY (the only way to change it is to delete the project). It rides its OWN key rather than reusing
# the Cloud Run `region` param precisely so that a permanent decision is never made as a side effect of a
# flag that means something else on the other platform — and being listed here means a cloud_run ask
# carrying it is refused rather than silently ignored, which is this tuple's whole job.
_AE_ONLY_PARAM_KEYS = ("ae_env", "service", "allow_default_service", "ae_app_region")
# The App Engine service name that must never be deployed to by default: App Engine ALWAYS provisions a
# `default` service, so in any real project it is already occupied by live traffic. Overwriting it is
# the platform's sharpest footgun, and it is now refused OUTRIGHT — not opt-in-able. The
# opt-in it used to have could never be honoured downstream, which is what made it worse than no hatch.
_AE_RESERVED_SERVICE = "default"


# The params keys an ask may NEVER carry on any kind that BINDS A HOST. Data rather than an inline tuple so
# a third binding kind adds itself to the wall by calling `_refuse_owner_params`, not by remembering the list.
_OWNER_SMUGGLING_KEYS = ("owner", "requester")


def _refuse_owner_params(params: dict, kind: str) -> None:
    """AN ASK MAY NOT NAME ITS OWN OWNER — refuse `params.owner` / `params.requester` on any kind that binds
    a host. THE mechanism, shared by `expose_service`/`deploy_service` and `link_domain`, not copied into
    each: a wall that exists once per kind is a wall that is missing on the next kind.

    A host binding records WHOSE it is, and the occupancy wall (`physical.domain_mapping.host_occupancy`)
    decides every later write at that host by comparing against that field. The fulfilment takes it from the
    request RECORD's `requester` — an authenticated fact about who filed — and the fulfilling hand splats
    `params` as keyword arguments, so an `owner`/`requester` key in `params` would arrive at the same
    parameter and let an ask name a principal it is not. That is not a smaller version of the takeover this
    wall exists to stop; it is the takeover, expressed as a field. Refused rather than dropped, the
    `allow_default_service` house rule: a caller who set it believes it authorizes something."""
    for smuggled in _OWNER_SMUGGLING_KEYS:
        if smuggled in params:
            raise ValueError(
                f"{kind} params.{smuggled} is refused — an ask does not get to say whose the binding is. "
                f"The fulfilment takes the owner from the request's own `requester`, which is a fact about "
                f"who filed rather than a value they chose, and the occupancy gate decides who may take a "
                f"host by comparing against exactly that field.")


# The CLOSED params shape of a `link_domain` — bind an EXISTING deployment to a host under an offered apex.
# Closed (unlike `deploy_service`'s open set) because this kind is new: there are no in-flight asks carrying
# fields this validator has not been told about, so closing it now costs nothing and never can again.
_LINK_DOMAIN_PARAM_KEYS = frozenset({"host", "resource_id", "resource_kind", "tier"})


def _validate_link_domain_params(params: Optional[dict], target: Optional[str] = None) -> None:
    """The `link_domain` kind's CLOSED params shape — "bind this host to this deployment I already have".

    `host` and `resource_id` are both REQUIRED and neither is derivable from the other: the host is the name
    the operator wants (a full FQDN, because the apex it sits under is what the offer is granted on — a bare
    label would leave the fulfilment guessing which of several offered apexes was meant), and `resource_id`
    is the EXISTING deployment's `provider_ref`. `target` must equal the host, for `discover_target`'s reason:
    `target` is in the uuid seed, so a free target files the same ask twice as two indistinguishable rows.

    `tier` is optional and defaults testnet at fulfilment. A `tier="mainnet"` link is walled off from any
    standing rule by `physical.policy.NON_DELEGABLE_PARAMS` — see there; the short version is that a mainnet
    binding is PERMANENT and a leash cannot bound a permanent act.

    WHAT THIS VALIDATOR CANNOT ASK, and where it is asked instead. Nothing here reads an inventory, so
    "is this apex offered?" and "is this host already somebody else's?" are not answerable at build time — a
    filed request is only a question. Both are decided at fulfilment (`publish.fulfil_link_domain`), against
    the ledger, at the moment the act would happen. Filing is deliberately not the gate: a build-time check
    against a snapshot of the offer set would go stale between filing and approval, and the approval is what
    the operator's host actually depends on."""
    if not isinstance(params, dict):
        raise ValueError("a link_domain request needs params (host and resource_id)")
    # THE SAME WALL `expose_service` carries, reached through the SAME function. `link_domain` files a
    # `domain_mapping` with an `owner`, exactly as the expose path does, so an ask that could name its own
    # owner would be the identical takeover — and closing it with a second copy of the check is how the two
    # drift.
    #
    # It runs FIRST, before the closed-set refusal that would also catch it. `owner` is not in
    # `_LINK_DOMAIN_PARAM_KEYS`, so an "unknown field" refusal covers the SHAPE either way — but a caller who
    # set `owner` believes it authorizes something, and "unknown field(s) ['owner']" tells them they made a
    # typo where "an ask does not get to say whose the binding is" tells them they attempted the takeover.
    # It also keeps the wall from resting on the closed set: were `_LINK_DOMAIN_PARAM_KEYS` ever widened by
    # someone adding a legitimate field, this refusal would still be here.
    _refuse_owner_params(params, "link_domain")
    extra = set(params) - _LINK_DOMAIN_PARAM_KEYS
    if extra:
        raise ValueError(f"link_domain params has unknown field(s) {sorted(extra, key=repr)} "
                         f"(allowed: {sorted(_LINK_DOMAIN_PARAM_KEYS)})")
    host = params.get("host")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("link_domain params.host is required (the full FQDN to bind, e.g. "
                         "app.example.org) — the apex it sits under is what the offer is granted on")
    rid = params.get("resource_id")
    if not isinstance(rid, str) or not rid.strip():
        raise ValueError("link_domain params.resource_id is required (the EXISTING deployment's "
                         "provider_ref) — link_domain binds a deployment that already runs; use "
                         "expose_service to deploy AND bind")
    kind_ = params.get("resource_kind")
    if kind_ is not None and kind_ not in RESOURCE_KINDS:
        raise ValueError(f"link_domain params.resource_kind {kind_!r} not in {RESOURCE_KINDS}")
    tier = params.get("tier")
    if tier is not None and tier not in TIERS:
        raise ValueError(f"link_domain params.tier {tier!r} not in {TIERS}")
    if target is not None and normalize_host(target) != normalize_host(host):
        raise ValueError(f"link_domain target {target!r} must be the host {host!r} — the target is in the "
                         f"request's uuid seed, so a free target files the SAME ask twice as two "
                         f"indistinguishable rows")


def _validate_deploy_platform_params(params: Optional[dict], kind: str) -> None:
    """The platform knobs on a `deploy_service`/`expose_service` ask. Back-compat is the load-bearing part:
    `params` absent, or `platform` absent, means EXACTLY today's Cloud Run behaviour — this validator only
    ever adds refusals for asks that name a platform explicitly.

    For `platform="app_engine"`, TWO params are REQUIRED with NO default — `service` (the App Engine service
    name) and `ae_env` (standard|flex). A missing either raises. A convenience default would let a routine
    deploy silently overwrite whichever live service already occupies `default` in the target GCP project, or
    silently pick a billing profile (flex holds a VM continuously) and a code-book layout the requester never
    chose.

    `service="default"` raises UNCONDITIONALLY, and `allow_default_service: true` is refused as retired.
    It used to be the opt-in override, mirroring how `ingress`/`state_book` are opt-in-only here — but that
    was a wall this layer could open and the fulfilment layer could not: `physical.appengine.deploy_appengine`
    has always refused `default` with no flag reaching it, so an ask accepted here could never be fulfilled.
    The hatch was REMOVED rather than
    added lower down, since no legitimate case exists — `default` carries live tenant traffic in every real
    project by platform design, not by policy.

    Does NOT close the param key set for these kinds — `deploy_service` never had one, and inventing one now
    would reject in-flight asks (and their status advances) that carry fields this validator has not been
    told about. It validates the knobs it owns."""
    if params is None:
        return
    if not isinstance(params, dict):
        raise ValueError(f"{kind} params must be an object")

    _refuse_owner_params(params, kind)

    # A `code_book` NEEDS ITS CHANNEL, ON EVERY PLATFORM. This check used to sit at the bottom of the
    # app_engine branch, where it was written — the App Engine arm is what introduced `code_book` as a
    # source. But `deploy_service` forks the code book on EVERY platform and refuses without the channel
    # in its own words ("a book uuid does not locate its content without the channel it lives on"), so a
    # CLOUD RUN ask carrying a book and no channel passed this validator, filed cleanly, waited for a
    # human to approve it, and died at the hand — with nothing said to whoever filed it.
    #
    # A refusal that
    # cannot reach the ask it exists to refuse is the "declared, tested, unreachable" shape in miniature:
    # the rule was right, tested, and guarded one of the two doors.
    #
    # SCOPED TO THE CASE WHERE THE BOOK IS THE SOURCE, which is what makes "refuses nothing previously
    # valid" true rather than nearly true. `deploy_service` forks the book only when no `image` or
    # `dep_dir` was given (`deploy.py`: `if code_book and not dep_dir and not image_or_source`); with an
    # image supplied the book rides along as PROVENANCE and its channel is legitimately absent — the
    # record stamps `code_channel: None` on purpose. So an ask naming both an image and a book is
    # fulfillable today, and a blanket check would refuse it for a channel nothing would have used.
    if params.get("code_book") and not params.get("code_channel") \
            and not params.get("image") and not params.get("dep_dir"):
        raise ValueError(
            f"{kind} params.code_book also needs `code_channel` — a book uuid does not locate its content "
            f"without the channel it lives on.")

    # `region` / `service_account` — the two Cloud Run PLACEMENT knobs an ask may state
    # ("per-request region"). Both optional: absent means the custodian's own default (CHAIN_DEPLOY_REGION /
    # CHAIN_DEPLOY_SA), exactly as before. Only their SHAPE is judged here; WHICH values a custodian allows
    # is the custodian's allowlist (CHAIN_DEPLOY_REGIONS / CHAIN_DEPLOY_SERVICE_ACCOUNTS), enforced at the
    # approve gate and again at fulfilment — this layer cannot know a tenant's list.
    _check_cloud_run_placement_params(params, kind)

    platform = params.get("platform")
    if platform is None:
        # No platform named ⇒ cloud_run, exactly as before. But an app-engine-only knob with no platform to
        # apply it to is a caller mistake worth surfacing, not silently dropping.
        _refuse_ae_only_knobs(params, kind, platform=DEFAULT_DEPLOY_PLATFORM)
        return
    if platform not in DEPLOY_PLATFORMS:
        raise ValueError(f"{kind} params.platform {platform!r} not in {DEPLOY_PLATFORMS}")

    if platform != "app_engine":
        _refuse_ae_only_knobs(params, kind, platform=platform)
        return

    # `service` first: it is the one that can take live traffic, so it is the most useful thing to report.
    service = params.get("service")
    if not service or not isinstance(service, str):
        raise ValueError(
            f"{kind} params.service is required (a non-empty string) when platform='app_engine' — the App "
            f"Engine service name has no default, because the only available default ('default') already "
            f"carries live traffic in every project App Engine has ever provisioned")
    if "allow_default_service" in params and not isinstance(params["allow_default_service"], bool):
        raise ValueError(f"{kind} params.allow_default_service must be a boolean")
    if service == _AE_RESERVED_SERVICE:
        raise ValueError(
            f"{kind} params.service={_AE_RESERVED_SERVICE!r} is refused — App Engine's `default` service "
            f"already serves live traffic in the target project (another live app) and "
            f"deploying over it would take that traffic. Name a distinct service. There is NO override: "
            f"`allow_default_service` no longer authorizes this.")
    if params.get("allow_default_service") is True:
        # RETIRED, and REFUSED rather than ignored. A caller who sets this believes it authorizes something;
        # accepting it silently would be the same defect found in the fulfilment layer, where
        # Cloud-Run-only knobs on an App Engine ask were dropped instead of refused. It is also the house
        # rule `_AE_ONLY_PARAM_KEYS` already applies one layer up: a knob that cannot take effect is a
        # refusal, not a no-op. `false` and absent stay valid — they agree with the behaviour.
        raise ValueError(
            f"{kind} params.allow_default_service=true is no longer honoured and authorizes nothing. The "
            f"escape hatch was REMOVED rather than plumbed through: "
            f"`physical.appengine.deploy_appengine` has always refused the `default` service "
            f"UNCONDITIONALLY, so an ask this layer accepted could never actually be fulfilled — the two "
            f"walls disagreed, and this was the wrong one to keep. Drop the param; deploying over `default` "
            f"at all is an explicit operator act outside the governed path.")

    if params.get("ae_env") not in AE_ENVS:
        raise ValueError(
            f"{kind} params.ae_env is required (one of {AE_ENVS}) when platform='app_engine' — got "
            f"{params.get('ae_env')!r}. There is no default: `standard` and `flex` differ in the code-book "
            f"shape (app.yaml + vendored deps vs a Dockerfile), in cost (scale-to-zero vs >=1 VM held "
            f"continuously), and in janitor semantics, so it is not a choice to make on the requester's "
            f"behalf.")



    # `code_book` NAMES THE SOURCE IN TERMS A REQUESTER CAN KNOW. App Engine builds from a TREE, and the
    # only source the hand previously accepted was `dep_dir` — a path on the FULFILLING instance's
    # ephemeral disk, which no requester can name and nothing in the console produces. So the App Engine
    # arm was accepted here and then refused at fulfilment. `code_book` is the same coordinate pair every
    # other request uses for a book; the hand forks it (`fork_codebook`) at fulfilment.
    #
    # A MISSING SOURCE IS NOT REFUSED HERE, deliberately. This validator "validates the knobs it owns" and
    # does not close the param set, precisely so a tightening cannot reject asks already in flight — and a
    # required-source rule added here would refuse asks that were legal when they were filed. The
    # unfulfillable-ask refusal belongs at APPROVE time, where it reaches a human before they spend the
    # click on something that can never land.
    #
    # (The `code_book`/`code_channel` pair check that used to live here is hoisted to the top of this
    # validator — it is not an App Engine concern. See there.)
# The Cloud-Run-only placement knobs (`region`, `service_account`). The REVERSE wall of
# `_AE_ONLY_PARAM_KEYS`: App Engine has no per-deploy region (it is fixed at `gcloud app create`, which is
# `ae_app_region`'s job) and takes its runtime identity from app.yaml, so either on an App Engine ask would be
# silently ignored — the fulfilment layer refuses them for that reason,
# and refusing here tells the requester at filing instead of after a human spent an approval on it.
_CLOUD_RUN_PLACEMENT_KEYS = ("region", "service_account")


def _check_cloud_run_placement_params(params: dict, kind: str) -> None:
    """`region` / `service_account`, when present: a non-empty string, and only on Cloud Run."""
    for key in _CLOUD_RUN_PLACEMENT_KEYS:
        if key not in params or params[key] is None:
            continue
        value = params[key]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{kind} params.{key} must be a non-empty string when given (absent means the "
                             f"custodian's default)")
        if any(c.isspace() for c in value.strip()) or value != value.strip():
            raise ValueError(f"{kind} params.{key} {value!r} must not contain whitespace")
        if params.get("platform") == "app_engine":
            raise ValueError(
                f"{kind} params.{key} applies only to platform='cloud_run' — App Engine has no per-deploy "
                f"region (use `ae_app_region` for a fresh project) and takes its runtime identity from "
                f"app.yaml, so it would be silently ignored")


def _refuse_ae_only_knobs(params: dict, kind: str, *, platform: str) -> None:
    """Refuse App-Engine-only knobs on a non-app_engine ask — they would be silently ignored otherwise."""
    stray = [k for k in _AE_ONLY_PARAM_KEYS if k in params]
    if stray:
        raise ValueError(f"{kind} params {stray} apply only when platform='app_engine' "
                         f"(this ask is platform={platform!r}) — they would be silently ignored")


_ISSUE_EMAIL_PARAM_KEYS = {"local_part", "mail_domain"}


def _validate_issue_email_params(params: Optional[dict]) -> None:
    """The `issue_email_address` kind's CLOSED params shape: EXACTLY `local_part` + `mail_domain`, both
    required non-empty strings, NOTHING else. `local_part` must contain no `@` or whitespace (it is the part
    BEFORE the @ — the full address is local_part@mail_domain). Enforced here (and re-enforced by
    `ingest_filer`'s rebuild) so a remote member cannot smuggle extra fields under the kind — the
    sanitization wall for the envelope lane."""
    if not isinstance(params, dict):
        raise ValueError("an issue_email_address request needs params (local_part + mail_domain)")
    for req in ("local_part", "mail_domain"):
        if not params.get(req) or not isinstance(params[req], str):
            raise ValueError(f"issue_email_address params.{req} is required (a non-empty string)")
    if "@" in params["local_part"] or any(c.isspace() for c in params["local_part"]):
        raise ValueError("issue_email_address params.local_part must contain no '@' or whitespace "
                         "(it is the part before the @)")
    extra = set(params) - _ISSUE_EMAIL_PARAM_KEYS
    if extra:
        raise ValueError(f"issue_email_address params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_ISSUE_EMAIL_PARAM_KEYS)})")


# The `connect_book` ACCESS LEVELS — which of the two on-chain mechanisms the connection needs. This is
# deliberately NOT a boolean `write` flag: `listener` (read) and `actant` (read+write) are two SEPARATE
# extrinsics that fail INDEPENDENTLY, so the level names a mechanism SET and fulfilment reports each
# mechanism's outcome on its own (`physical.connect_book.ACCESS_MECHANISMS`). A flag would collapse a
# partial grant into a single true/false and lose exactly the distinction that must render as `failed`.
CONNECT_ACCESS_LEVELS = ("read", "read_write")
_CONNECT_BOOK_PARAM_KEYS = {"subscriber_book_uuid", "grantee", "access", "channel_id", "reason"}


_CONNECT_DRIVE_PARAM_KEYS = {"reason"}
_UPDATE_WHOAMI_PARAM_KEYS = {"proposal_sha256"}
_HANDLE_RE = re.compile(r"^[0-9a-hjkmnp-tv-z]{8}\Z")      # content.directory_identity handles (Crockford, 8)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


_RESTORE_PARAM_KEYS = frozenset({"intake_uuid", "nonce", "signed_at", "signature"})


def _validate_restore_params(params: Optional[dict], target: Optional[str], requester: Optional[str]) -> None:
    """The `restore` kind's CLOSED params shape (docs/intake-restore-lane-plan.md). The record carries PUBLIC
    facts only: which intake request it came from, its nonce, when it was signed, and the signature itself
    (public evidence that the address asked). There is deliberately NO enc key: where the keyring is sealed is
    the enc key on record, never anything the request says. `target` is the requester's own address — a
    restore is only ever for oneself."""
    if not isinstance(params, dict):
        raise ValueError("restore params is an object {intake_uuid, nonce, signed_at, signature}")
    if set(params) != _RESTORE_PARAM_KEYS:
        raise ValueError(f"restore params must be exactly {sorted(_RESTORE_PARAM_KEYS)} "
                         f"(got {sorted(params)}) — a restore names no enc key and no book")
    for k in sorted(_RESTORE_PARAM_KEYS):
        if not isinstance(params[k], str) or not params[k]:
            raise ValueError(f"restore params.{k} must be a non-empty string")
    if target != requester:
        raise ValueError("a restore's target is its requester — a restore is only ever for oneself")


_TOP_UP_PARAM_KEYS = frozenset({"balance_seen", "reason"})
TOP_UP_REASON_MAX = 500


def _validate_top_up(params: Optional[dict], target: Optional[str], requester: Optional[str],
                     amount: Optional[int]) -> None:
    """The `top_up` kind's CLOSED shape. `target` is the requester: a machine only ever asks for its OWN balance
    (a top-up that names another address is a grant_balance, which a `seated` rule never covers). `amount` is the
    level to fund TO, a positive whole number of plancks. `params.balance_seen` is the balance the requester read
    when it asked (a plain fact for the custodian; the fulfilment reads the chain again and never trusts it);
    `params.reason` is optional free text."""
    if target != requester:
        raise ValueError("a top_up's target is its requester — a machine asks only for its own balance")
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("a top_up names the level to fund to: amount, a positive whole number of plancks")
    if not isinstance(params, dict):
        raise ValueError("top_up params is an object {balance_seen, reason?}")
    extra = set(params) - _TOP_UP_PARAM_KEYS
    if extra:
        raise ValueError(f"top_up params has unknown field(s) {sorted(extra)} — only balance_seen and reason")
    seen = params.get("balance_seen")
    if isinstance(seen, bool) or not isinstance(seen, int) or seen < 0:
        raise ValueError("top_up params.balance_seen is the balance read when asking: a whole number of plancks, >= 0")
    if seen >= amount:
        raise ValueError("a top_up asks for a level above the balance it saw (balance_seen < amount)")
    reason = params.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > TOP_UP_REASON_MAX):
        raise ValueError(f"top_up params.reason is text of at most {TOP_UP_REASON_MAX} characters")


def _validate_connect_drive_params(params: Optional[dict], target: Optional[str] = None) -> None:
    """The `connect_drive` kind's CLOSED params shape. `target` (outside params) is the book to connect. The
    only param is an optional `reason` for the custodian. There is deliberately NO grantee: the address that is
    seated is the tenant's drive seat, read by the fulfiller from the custodian's own configuration — a
    requester who could name it could seat any address on any book they write."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("connect_drive names the book to connect as its target (a book uuid)")
    if params is None:
        return
    if not isinstance(params, dict):
        raise ValueError("connect_drive params is an object ({reason?})")
    extra = set(params) - _CONNECT_DRIVE_PARAM_KEYS
    if extra:
        raise ValueError(f"connect_drive params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_CONNECT_DRIVE_PARAM_KEYS)}) — the drive's seat is never named "
                         f"by the requester")
    if "reason" in params and not isinstance(params["reason"], str):
        raise ValueError("connect_drive params.reason must be a string")


def _validate_update_whoami_params(params: Optional[dict], target: Optional[str] = None) -> None:
    """The `update_whoami` kind's CLOSED params shape. `target` is the requester's directory HANDLE (opaque,
    nothing personal); the only param is `proposal_sha256`, the digest of the proposal the requester sealed in
    their own principal book. NOTHING else may ride the leaf: this book is public, and a name or an email here
    would be published to every reader of it."""
    if not isinstance(target, str) or not _HANDLE_RE.match(target):
        raise ValueError("update_whoami names the requester's directory handle as its target")
    if not isinstance(params, dict):
        raise ValueError("update_whoami params is an object ({proposal_sha256})")
    extra = set(params) - _UPDATE_WHOAMI_PARAM_KEYS
    if extra:
        raise ValueError(f"update_whoami params has unknown field(s) {sorted(extra)} — only proposal_sha256 "
                         f"rides this public leaf; the proposal itself stays sealed in the requester's book")
    if not isinstance(params.get("proposal_sha256"), str) or not _SHA256_RE.match(params["proposal_sha256"]):
        raise ValueError("update_whoami params.proposal_sha256 is the proposal's sha256 (64 lowercase hex)")


def _validate_remove_address_params(params: Optional[dict], target: Optional[str] = None) -> None:
    """The `remove_address` kind's CLOSED shape: `target` is the ss58 address to remove; there are NO params —
    a reason would be free text on a public leaf, and the requester's identity is the leaf's `requester`."""
    if not isinstance(target, str) or not re.match(r"^5[1-9A-HJ-NP-Za-km-z]{40,50}\Z", target):
        raise ValueError("remove_address names the address to remove as its target (an ss58 address)")
    if params not in (None, {}):
        raise ValueError("remove_address takes no params — nothing but the address rides this public leaf")


def _validate_connect_book_params(params: Optional[dict], target: Optional[str] = None) -> None:
    """The `connect_book` kind's CLOSED params shape — book A subscribes to book B's channel.

    `target` (outside params) is book B, the book being subscribed TO. Required params:
      * `subscriber_book_uuid` — book A, the SUBSCRIBER. Must differ from `target`: a book subscribing to
        its own channel is a no-op the approver should never be asked to reason about.
      * `grantee` — the ss58 address on A's side that actually gets seated on B's channel. The chain grants
        an ADDRESS, not a book, so this is named explicitly rather than inferred: inferring it would make
        the approver approve a seat for a principal the request never showed them.
      * `access` ∈ `CONNECT_ACCESS_LEVELS` — the mechanism SET (read = listener; read_write = listener +
        actant), re-checked here because jsonschema's x:enum is only a hint.
    Optional: `channel_id` (an int hint when the requester knows B's channel — the fulfiller RE-RESOLVES it
    and never trusts this value) and `reason` (free text for the approver).

    NOTHING else — a remote member cannot smuggle extra fields under the kind (the same sanitization wall
    `message`/`store_secret`/`issue_email_address` carry, re-enforced by `ingest_filer`'s rebuild)."""
    if not isinstance(params, dict):
        raise ValueError("a connect_book request needs params (subscriber_book_uuid + grantee + access)")
    extra = set(params) - _CONNECT_BOOK_PARAM_KEYS
    if extra:
        raise ValueError(f"connect_book params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_CONNECT_BOOK_PARAM_KEYS)})")
    for req in ("subscriber_book_uuid", "grantee"):
        if not params.get(req) or not isinstance(params[req], str):
            raise ValueError(f"connect_book params.{req} is required (a non-empty string)")
    if params.get("access") not in CONNECT_ACCESS_LEVELS:
        raise ValueError(f"connect_book params.access {params.get('access')!r} not in "
                         f"{CONNECT_ACCESS_LEVELS}")
    if "channel_id" in params and not isinstance(params["channel_id"], int):
        raise ValueError("connect_book params.channel_id must be an integer (book B's channel)")
    if "reason" in params and not isinstance(params["reason"], str):
        raise ValueError("connect_book params.reason must be a string")
    if target and params["subscriber_book_uuid"] == target:
        raise ValueError(f"connect_book params.subscriber_book_uuid {target!r} equals the target — a book "
                         f"cannot subscribe to its own channel")


# The questions discovery can ask. CLOSED: the console branches its selection UI on this value, so
# an unknown scope is a request no UI can render — refused at filing rather than left for the human to
# puzzle over.
#
# `domains` ASKS WHICH APEXES ARE ON OFFER, and it is the only domain question discovery can express. There
# is deliberately no scope that asks which HOSTS are free under an apex: that answer is an enumeration
# oracle over other operators' deployments — the same class as the reject-path oracle already tracked — and
# it is not made safe by curation, because the custodian curating it would be hand-copying exactly the
# listing the operator must not have. "Is THIS host free?" is answered once, for one named host, by filing
# the `link_domain` and reading its refusal. The shape enforces this rather than a comment: the share's
# entries carry an `apex` and nothing else (`content.correspondence._DOMAIN_ENTRY_REQUIRED`), so there is no
# field a host listing could ride in, and a share whose entries nest under one another is refused outright.
DISCOVER_SCOPES = ("projects", "books", "domains")

_DISCOVER_PARAM_KEYS = frozenset({"scope", "project_uuid"})


def discover_target(params: dict) -> str:
    """The CANONICAL `target` for a `discover` ask — the single value `_validate_discover_params` enforces.

    WHY this is pinned rather than left free (B1 review finding 3). `target` is in `build_request`'s uuid
    seed (`request:{kind}:{target}:{requester}:{amount}` + params), so an UNCONSTRAINED target makes the SAME
    question filed twice — once with `target="projects"`, once with the operator's own ss58, once with the
    custodian book's uuid — land as DIFFERENT uuids: two or three identical rows in the curate queue, each
    demanding its own human curation, and indistinguishable from each other as duplicates. Discovery's whole
    cost is human attention, so duplicate-collapse is the property that matters most here. Pinning target
    makes an identical re-ask supersede, which is exactly what the seed was designed to do.

    The convention follows this book's existing one — `target` is the SUBJECT of the request (a book_uuid for
    grant_read/grant_write, book B for connect_book):
      * `scope="books"`  -> the `project_uuid`. The subject is the project whose books are being asked about.
      * `scope="projects"` -> the literal `"projects"`. There is no narrower subject: the ask is about the
        authority's own holdings, so the question names itself.
      * `scope="domains"` -> the literal `"domains"`, for the same reason — the ask is "which apexes are on
        offer to me", which has no narrower subject either. It must NOT collapse onto the `"projects"`
        target: two different questions sharing one target share one uuid seed, so filing both would make
        the second SUPERSEDE the first, and an operator asking about domains would silently delete their
        pending projects ask (or be answered with the wrong checklist).
    Callers should build the target with THIS function rather than re-deriving it, so a caller can never
    disagree with the validator."""
    scope = params.get("scope")
    return params["project_uuid"] if scope == "books" else ("domains" if scope == "domains" else "projects")


def _validate_discover_params(params: Optional[dict], target: Optional[str] = None) -> None:
    """The `discover` kind's CLOSED params shape — "what can I join?", scoped.

    `scope` is REQUIRED and ∈ `DISCOVER_SCOPES`; it is the whole contract, because it names WHICH question
    is being asked and therefore which checklist the custodian console renders:
      * `projects` — which projects exist for me to join. The console's list comes from `list_projects`.
      * `domains`  — which APEXES the authority has offered to operators. The console's list comes from
                     `Inventory.offered_apexes()` — the registry's offered records, never `held_domains()`,
                     which would include the custodian's own infrastructure apexes. It carries no
                     `project_uuid` (it asks about the authority's supply, not about one project) and it
                     CANNOT ask about hosts: there is no host-scoped question in this vocabulary, because
                     the answer to one would be an enumeration oracle over other operators' deployments.
      * `books`    — which books live under ONE project, named by the REQUIRED `project_uuid`. This is the
                     PROJECT's uuid (not a book's): the operator learned it from an earlier projects-scoped
                     share, and the console's books checklist is literally `list_books(project_uuid)`. Without
                     it the question has no subject — there is no "all books everywhere" answer to curate.

    `scope="projects"` must NOT carry `project_uuid`: it would name a question the request is not asking, and
    a human curating from the projects checklist would never see it — a silently-ignored field in a
    governance record is worse than a refusal. Refused, so the operator re-files the ask they meant.

    Type-checked here because these values arrive off a request payload from a remote member (the same
    sanitization wall `message`/`connect_book` carry, re-enforced by `ingest_filer`'s rebuild), and re-checked
    against the CLOSED scope tuple because jsonschema's x:enum is only a hint.

    NOTE what this validator does NOT gate: whether the requester may LEARN any of it. Nothing here reads the
    inventory — a filed `discover` is only a question. WHAT gets answered is the custodian human's curation
    (Phase B2's `share_discovery`), which is why this kind is human-gated end to end.

    `target` (outside params) is checked against `discover_target` when given — see there for why a free
    target would fragment one question into several indistinguishable curate-queue rows."""
    if not isinstance(params, dict):
        raise ValueError("a discover request needs params (scope, and project_uuid when scope='books')")
    extra = set(params) - _DISCOVER_PARAM_KEYS
    if extra:
        raise ValueError(f"discover params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(_DISCOVER_PARAM_KEYS)})")
    scope = params.get("scope")
    if not isinstance(scope, str) or scope not in DISCOVER_SCOPES:
        raise ValueError(f"discover params.scope {scope!r} not in {DISCOVER_SCOPES} "
                         f"(it names which question is being asked)")
    puuid = params.get("project_uuid")
    if puuid is not None and not isinstance(puuid, str):
        raise ValueError("discover params.project_uuid must be a string (the PROJECT's uuid)")
    if scope == "books" and not puuid:
        raise ValueError("discover params.scope='books' requires a project_uuid (the project whose books "
                         "are being asked about) — there is no all-books-everywhere answer")
    # PRESENCE, not truthiness: `{"scope": "projects", "project_uuid": ""}` and `…: None` are exactly the
    # silently-ignored field this refusal exists to prevent — build_request would store the key and nothing
    # would ever read it. A key that is present at all is a question this ask is not asking.
    if scope != "books" and "project_uuid" in params:
        raise ValueError(f"discover params.scope={scope!r} must not carry a project_uuid — it names a "
                         f"question this request is not asking (use scope='books' to ask about one project)")
    if target is not None and target != discover_target(params):
        raise ValueError(f"discover target {target!r} must be {discover_target(params)!r} for "
                         f"scope={scope!r} — the target is in the request's uuid seed, so a free target "
                         f"files the SAME question twice as two indistinguishable rows to curate")


# `create_namespace` (NS1a, docs/entities-and-namespace-projects-plan.md §A.3): params are EXACTLY these three,
# each typed. Strict and closed, like `discover`: the custodian reads every field at approval.
CREATE_NAMESPACE_PARAMS = {"display": str, "sealed": bool, "admin": bool}


def _validate_create_namespace_params(params: Optional[dict], target: Optional[str]) -> None:
    """The `create_namespace` kind: `target` is the NEW namespace path (`/entities`, `/team/events`),
    validated by `app_registry.validate_namespace_path`; params are exactly `display` (a non-empty human
    name), `sealed` (bool) and `admin` (bool: seat the requester as an admin of it). No other field."""
    from .app_registry import validate_namespace_path
    try:
        validate_namespace_path(target)
    except ValueError as e:
        raise ValueError(f"create_namespace target: {e}") from None
    if not isinstance(params, dict):
        raise ValueError("create_namespace needs params {display, sealed, admin}")
    extra = set(params) - set(CREATE_NAMESPACE_PARAMS)
    if extra:
        raise ValueError(f"create_namespace params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {sorted(CREATE_NAMESPACE_PARAMS)})")
    missing = set(CREATE_NAMESPACE_PARAMS) - set(params)
    if missing:
        raise ValueError(f"create_namespace params is missing {sorted(missing)} "
                         f"(required: {sorted(CREATE_NAMESPACE_PARAMS)})")
    for f, t in CREATE_NAMESPACE_PARAMS.items():
        # `type(...) is` so a bool never passes for a str and an int never passes for a bool
        if type(params[f]) is not t:
            raise ValueError(f"create_namespace params.{f} must be a {t.__name__}")
    if not params["display"].strip():
        raise ValueError("create_namespace params.display must not be empty")


# `archive_project` / `activate_project` (C1, docs/organization-build-plan.md O10): params are EXACTLY these two.
PROJECT_LIFECYCLE_KINDS = ("archive_project", "activate_project")
PROJECT_LIFECYCLE_PARAMS = ("project_id", "reason")
PROJECT_LIFECYCLE_REASON_MAX = 500


def _validate_project_lifecycle_params(kind: str, params: Optional[dict], target: Optional[str]) -> None:
    """`archive_project` / `activate_project`: params exactly `project_id` (a non-empty string, equal to
    `target`) and `reason` (non-empty, at most 500 characters: it is kept in the manifest's history)."""
    if not isinstance(params, dict):
        raise ValueError(f"{kind} needs params {{project_id, reason}}")
    extra = set(params) - set(PROJECT_LIFECYCLE_PARAMS)
    if extra:
        raise ValueError(f"{kind} params has unknown field(s) {sorted(extra)} "
                         f"(allowed: {list(PROJECT_LIFECYCLE_PARAMS)})")
    pid, reason = params.get("project_id"), params.get("reason")
    if not isinstance(pid, str) or not pid.strip() or pid.strip() != pid:
        raise ValueError(f"{kind} params.project_id must be a non-empty string with no surrounding space")
    if target != pid:
        raise ValueError(f"{kind} target must be the project id params.project_id ({pid!r}), got {target!r}")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError(f"{kind} params.reason must be a non-empty string (it is kept in the project's history)")
    if len(reason) > PROJECT_LIFECYCLE_REASON_MAX:
        raise ValueError(f"{kind} params.reason is at most {PROJECT_LIFECYCLE_REASON_MAX} characters "
                         f"(got {len(reason)})")


# `archive` / `activate` (O17 R3): a BOOK or a NAMESPACE, by `scope`. Params are CLOSED: exactly `scope`, the one
# key that scope names (`book_uuid` for a book, `path` for a namespace), and `reason`; `target` repeats the key.
ARCHIVE_KINDS = ("archive", "activate")
ARCHIVE_SCOPES = {"book": "book_uuid", "namespace": "path"}
ARCHIVE_REASON_MAX = PROJECT_LIFECYCLE_REASON_MAX


def _validate_archive_params(kind: str, params: Optional[dict], target: Optional[str]) -> None:
    """`archive` / `activate`: params exactly `{scope, book_uuid, reason}` (scope "book") or `{scope, path,
    reason}` (scope "namespace"). The key is a non-empty string with no surrounding space and equals `target`;
    a path must be a well-formed namespace path; `reason` is non-empty and at most 500 characters (it is kept in
    the registration's history, and — O17 R3b — copied into the namespace books' `children/` entry and a
    namespace's own `/lifecycle.yobj`, so the namespace's MEMBERS read it: write it for them)."""
    if not isinstance(params, dict):
        raise ValueError(f"{kind} needs params {{scope, book_uuid | path, reason}}")
    scope = params.get("scope")
    if scope not in ARCHIVE_SCOPES:
        raise ValueError(f"{kind} params.scope must be one of {sorted(ARCHIVE_SCOPES)} (got {scope!r})")
    key = ARCHIVE_SCOPES[scope]
    allowed = ("scope", key, "reason")
    extra = set(params) - set(allowed)
    if extra:
        raise ValueError(f"{kind} params has unknown field(s) {sorted(extra)} for scope {scope!r} "
                         f"(allowed: {list(allowed)})")
    value, reason = params.get(key), params.get("reason")
    if not isinstance(value, str) or not value.strip() or value.strip() != value:
        raise ValueError(f"{kind} params.{key} must be a non-empty string with no surrounding space")
    if scope == "namespace":
        from .app_registry import validate_namespace_path
        validate_namespace_path(value)
    if target != value:
        raise ValueError(f"{kind} target must be params.{key} ({value!r}), got {target!r}")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError(f"{kind} params.reason must be a non-empty string (it is kept in the {scope}'s history)")
    if len(reason) > ARCHIVE_REASON_MAX:
        raise ValueError(f"{kind} params.reason is at most {ARCHIVE_REASON_MAX} characters (got {len(reason)})")


REQUEST_KEYS_SCOPES = {"book": "book_uuid", "namespace": "path"}


def _validate_request_keys_params(params: Optional[dict], target: Optional[str]) -> None:
    """`request_keys`: params exactly `{scope, book_uuid}` (scope "book") or `{scope, path}` (scope "namespace"),
    the key a non-empty string with no surrounding space that equals `target`. A namespace path must be a
    well-formed namespace path. Nothing else rides the leaf: the key is sealed to the requester's own encryption
    key and filed in their principal book, never written here."""
    if not isinstance(params, dict):
        raise ValueError("request_keys needs params {scope, book_uuid | path}")
    scope = params.get("scope")
    if scope not in REQUEST_KEYS_SCOPES:
        raise ValueError(f"request_keys params.scope must be one of {sorted(REQUEST_KEYS_SCOPES)} (got {scope!r})")
    key = REQUEST_KEYS_SCOPES[scope]
    extra = set(params) - {"scope", key}
    if extra:
        raise ValueError(f"request_keys params has unknown field(s) {sorted(extra)} for scope {scope!r} "
                         f"(allowed: ['scope', {key!r}])")
    value = params.get(key)
    if not isinstance(value, str) or not value.strip() or value.strip() != value:
        raise ValueError(f"request_keys params.{key} must be a non-empty string with no surrounding space")
    if scope == "namespace":
        from .app_registry import validate_namespace_path
        validate_namespace_path(value)
    if target != value:
        raise ValueError(f"request_keys target must be params.{key} ({value!r}), got {target!r}")


# `register_machine` (organization build plan B1): POINTER-ONLY, the `update_whoami` pattern. The request book is
# public, so the machine's spec and fingerprint never ride the leaf: the person files the bundle in their OWN
# principal book (`content.directory_machine.bundle_path`) and the leaf carries the machine name, that path and
# the bundle's sha256. The toolbox's fulfilment reads the bundle there, checks the digest, runs the walls.
REGISTER_MACHINE_PARAM_KEYS = frozenset({"machine", "bundle_path", "bundle_sha256"})
#: 1.22.0: optional `owner` ({person: <target>} or {department: <target path>}) and `kind` (workstation | cloud_vm |
#: cloud_run). A department machine names the DEPARTMENT's namespace path as its target.
REGISTER_MACHINE_OPTIONAL_PARAM_KEYS = frozenset({"owner", "kind"})


def _validate_register_machine_params(params: Optional[dict], target: Optional[str]) -> None:
    """The `register_machine` kind's CLOSED pointer shape: `target` is the PERSON's ss58; params are exactly
    `machine` (a slug), `bundle_path` (`/machines/pending/<machine>.json`, the SAME machine) and
    `bundle_sha256` (64 lowercase hex). Nothing else may ride this public leaf.

    WHO may file it (O6, O16: the root for the first machine; then the root or an active machine address of the
    person; never an agent) is NOT checked here — filing has no view of the directory. `content.directory_machine.may_register_machine` is that check, for the fulfilment."""
    from . import directory_machine as dd       # lazy, as it was in the archivist
    from .addresses import is_ss58
    if not isinstance(params, dict):
        raise ValueError("register_machine params is an object {machine, bundle_path, bundle_sha256}")
    owner = params.get("owner")
    if owner is not None:
        if not isinstance(owner, dict) or len(owner) != 1 or set(owner) - {"person", "department"}:
            raise ValueError("register_machine params.owner is exactly one of {person} or {department}, never both")
        if "department" in owner:
            try:
                dd.check_department(owner["department"])
            except ValueError as e:
                raise ValueError(f"register_machine params.owner: {e}") from None
            if target != owner["department"]:
                raise ValueError("register_machine for a department names the department's path as its target "
                                 "and as params.owner.department")
        elif target != owner["person"]:
            raise ValueError("register_machine params.owner.person is the target person")
    if "kind" in params and params["kind"] not in dd.MACHINE_KINDS:
        raise ValueError(f"register_machine params.kind must be one of {list(dd.MACHINE_KINDS)}")
    is_department = isinstance(owner, dict) and "department" in owner
    if not is_department and (not isinstance(target, str) or not is_ss58(target)):
        raise ValueError("register_machine names the person as its target (an ss58 address), or the department "
                         "(its namespace path) with params.owner.department")
    extra = set(params) - REGISTER_MACHINE_PARAM_KEYS - REGISTER_MACHINE_OPTIONAL_PARAM_KEYS
    if extra:
        raise ValueError(f"register_machine params has unknown field(s) {sorted(extra)} — only the machine name, "
                         f"the bundle's path and its sha256 ride this public leaf; the bundle itself stays in "
                         f"the person's own principal book")
    missing = REGISTER_MACHINE_PARAM_KEYS - set(params)
    if missing:
        raise ValueError(f"register_machine params is missing {sorted(missing)}")
    if isinstance(owner, dict) and "person" in owner and not is_ss58(target):
        raise ValueError("register_machine names the person as its target (an ss58 address)")
    try:
        dd.check_name(params["machine"])
    except ValueError as e:
        raise ValueError(f"register_machine params: {e}") from None
    if dd.machine_of_bundle_path(params["bundle_path"]) != params["machine"]:
        raise ValueError(f"register_machine params.bundle_path is {dd.BUNDLE_FOLDER}/<machine>.json for the same "
                         f"machine, got {params['bundle_path']!r}")
    if not isinstance(params["bundle_sha256"], str) or not _SHA256_RE.match(params["bundle_sha256"]):
        raise ValueError("register_machine params.bundle_sha256 is the bundle's sha256 (64 lowercase hex)")


def _validate_add_machine_address_params(params: Optional[dict], target: Optional[str]) -> None:
    """The `add_machine_address` kind's CLOSED pointer shape (M1, O16): `target` is the PERSON's ss58; params are
    exactly `machine` (a slug), `bundle_path` (`/machines/pending/add-address/<machine>.json`, the SAME machine) and
    `bundle_sha256` (64 lowercase hex). The new address itself never rides this public leaf.

    WHO may file it (the root or an active machine address of the person; never an agent) is NOT checked here.
    `content.directory_machine.may_add_machine_address` is that check, for the fulfilment."""
    from . import directory_machine as dd       # lazy, as it was in the archivist
    from .addresses import is_ss58
    if not isinstance(target, str) or not is_ss58(target):
        raise ValueError("add_machine_address names the person as its target (an ss58 address)")
    if not isinstance(params, dict):
        raise ValueError("add_machine_address params is an object {machine, bundle_path, bundle_sha256}")
    extra = set(params) - REGISTER_MACHINE_PARAM_KEYS
    if extra:
        raise ValueError(f"add_machine_address params has unknown field(s) {sorted(extra)} — only the machine name, "
                         f"the bundle's path and its sha256 ride this public leaf; the new address stays in the "
                         f"person's own principal book")
    missing = REGISTER_MACHINE_PARAM_KEYS - set(params)
    if missing:
        raise ValueError(f"add_machine_address params is missing {sorted(missing)}")
    try:
        dd.check_name(params["machine"])
    except ValueError as e:
        raise ValueError(f"add_machine_address params: {e}") from None
    if dd.machine_of_address_bundle_path(params["bundle_path"]) != params["machine"]:
        raise ValueError(f"add_machine_address params.bundle_path is {dd.ADDRESS_BUNDLE_FOLDER}/<machine>.json for "
                         f"the same machine, got {params['bundle_path']!r}")
    if not isinstance(params["bundle_sha256"], str) or not _SHA256_RE.match(params["bundle_sha256"]):
        raise ValueError("add_machine_address params.bundle_sha256 is the bundle's sha256 (64 lowercase hex)")


# ---- the machine invites (docs/actants-and-invites-design.md §5, §7; §10 row C) ----------------------------------
#: The kinds that ask for an invite for one more machine of the asker's own person.
MACHINE_INVITE_KINDS = ("invite_machine", "invite_actant")
#: The headless kinds `invite_actant` may ask for (never `workstation`: only the custodian's tick writes that).
INVITE_ACTANT_MACHINE_KINDS = ("cloud_vm", "cloud_run")
#: The most namespaces one machine invite names (a picker of the asker's own direct seats; the cap is generous).
MACHINE_INVITE_MAX_NAMESPACES = 32
REVOKE_MACHINE_INVITE_REASON_MAX = 500
_INVITE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}\Z")          # the intake's `jti` (content.invite_prefill)
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")
_UTC_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_SIG_RE = re.compile(r"^(?:0x)?[0-9a-f]{128}\Z")
CONFIRM_MACHINE_PARAM_KEYS = frozenset({"invite_id", "address", "confirmer", "signature"})


def _check_invite_id(value: Any, kind: str) -> str:
    if not isinstance(value, str) or not _INVITE_ID_RE.match(value):
        raise ValueError(f"{kind} params.invite_id is an invite id (8 to 64 of A-Z a-z 0-9 _ -)")
    return value


def _validate_machine_invite_params(kind: str, params: Optional[dict], target: Optional[str],
                                    requester: Optional[str]) -> None:
    """`invite_machine` / `invite_actant`: the CLOSED shape. `target` is the requester itself (an invite is only
    ever for one more machine of one's OWN person, and the request carries no target address because there is
    none yet). params exactly `{namespaces, expires_at, nonce}` (`invite_machine`) or with `machine_kind`
    (`invite_actant`: `cloud_vm` | `cloud_run`). `namespaces`: a list of distinct well-formed namespace paths
    (empty: a plain join with no seat). `expires_at`: a UTC instant `YYYY-MM-DDTHH:MM:SSZ`. `nonce`: 16 to 64 of
    `A-Z a-z 0-9 _ -`, so two asks are two leaves.

    NOT checked here (filing has no view of the chain or the directory): that the requester is an active,
    interactive address of an active person, DIRECTLY actant on each namespace, within the caps, and that the
    expiry is within the self-invite's limit. The toolbox's fulfilment checks each, at the moment it acts."""
    from .addresses import is_ss58
    if not isinstance(target, str) or not is_ss58(target):
        raise ValueError(f"{kind} names the requester as its target (an ss58 address)")
    if requester is not None and requester != target:
        raise ValueError(f"{kind} is only ever for one more machine of the requester's own person: target must be "
                         f"the requester")
    if not isinstance(params, dict):
        raise ValueError(f"{kind} params is an object {{namespaces, expires_at, nonce"
                         + (", machine_kind" if kind == "invite_actant" else "") + "}")
    allowed = {"namespaces", "expires_at", "nonce"} | ({"machine_kind"} if kind == "invite_actant" else set())
    extra = set(params) - allowed
    if extra:
        raise ValueError(f"{kind} params has unknown field(s) {sorted(extra)} (allowed: {sorted(allowed)}); the "
                         f"person, the tier and the kind are fixed by the custodian, never asked")
    missing = allowed - set(params)
    if missing:
        raise ValueError(f"{kind} params is missing {sorted(missing)}")
    ns = params["namespaces"]
    if not isinstance(ns, list) or len(ns) > MACHINE_INVITE_MAX_NAMESPACES:
        raise ValueError(f"{kind} params.namespaces is a list of at most {MACHINE_INVITE_MAX_NAMESPACES} paths")
    from .app_registry import validate_namespace_path
    for p in ns:
        if not isinstance(p, str):
            raise ValueError(f"{kind} params.namespaces holds namespace paths (strings)")
        validate_namespace_path(p)
    if len(set(ns)) != len(ns):
        raise ValueError(f"{kind} params.namespaces names a namespace twice")
    if not isinstance(params["expires_at"], str) or not _UTC_Z_RE.match(params["expires_at"]):
        raise ValueError(f"{kind} params.expires_at is a UTC instant YYYY-MM-DDTHH:MM:SSZ")
    if not isinstance(params["nonce"], str) or not _NONCE_RE.match(params["nonce"]):
        raise ValueError(f"{kind} params.nonce is 16 to 64 of A-Z a-z 0-9 _ -")
    if kind == "invite_actant" and params["machine_kind"] not in INVITE_ACTANT_MACHINE_KINDS:
        raise ValueError(f"invite_actant params.machine_kind must be one of {list(INVITE_ACTANT_MACHINE_KINDS)} "
                         f"(an interactive machine is asked for with invite_machine; never workstation)")


def _validate_confirm_machine_params(params: Optional[dict], target: Optional[str],
                                     requester: Optional[str]) -> None:
    """`confirm_machine`: params are the confirmation itself, exactly `{invite_id, address, confirmer, signature}`
    (the object the seat reads, `content.machine_confirm`), the confirmer being the requester and never the
    address it confirms; `target` is the invite id. Whether the confirmer is an active, interactive address of
    the invite's person and the signature verifies is the fulfilment's check."""
    from .addresses import is_ss58
    if not isinstance(params, dict):
        raise ValueError("confirm_machine params is the confirmation {invite_id, address, confirmer, signature}")
    extra, missing = set(params) - CONFIRM_MACHINE_PARAM_KEYS, CONFIRM_MACHINE_PARAM_KEYS - set(params)
    if extra:
        raise ValueError(f"confirm_machine params has unknown field(s) {sorted(extra)}")
    if missing:
        raise ValueError(f"confirm_machine params is missing {sorted(missing)}")
    inv = _check_invite_id(params["invite_id"], "confirm_machine")
    if target != inv:
        raise ValueError(f"confirm_machine target must be params.invite_id ({inv!r}), got {target!r}")
    for k in ("address", "confirmer"):
        if not isinstance(params[k], str) or not is_ss58(params[k]):
            raise ValueError(f"confirm_machine params.{k} is an ss58 address")
    if params["address"] == params["confirmer"]:
        raise ValueError("confirm_machine: a machine never confirms itself (address == confirmer)")
    if requester is not None and params["confirmer"] != requester:
        raise ValueError("confirm_machine params.confirmer is the requester: the confirmation is signed and filed by "
                         "the same address")
    if not isinstance(params["signature"], str) or not _SIG_RE.match(params["signature"]):
        raise ValueError("confirm_machine params.signature is a 64-byte hex signature")


def _validate_revoke_machine_invite_params(params: Optional[dict], target: Optional[str]) -> None:
    """`revoke_machine_invite`: params exactly `{invite_id[, reason]}`, `target` the invite id. Who may file it (an
    active address of the invite's person) is the fulfilment's check."""
    if not isinstance(params, dict):
        raise ValueError("revoke_machine_invite params is an object {invite_id[, reason]}")
    extra = set(params) - {"invite_id", "reason"}
    if extra:
        raise ValueError(f"revoke_machine_invite params has unknown field(s) {sorted(extra)}")
    inv = _check_invite_id(params.get("invite_id"), "revoke_machine_invite")
    if target != inv:
        raise ValueError(f"revoke_machine_invite target must be params.invite_id ({inv!r}), got {target!r}")
    reason = params.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > REVOKE_MACHINE_INVITE_REASON_MAX):
        raise ValueError(f"revoke_machine_invite params.reason is text of at most "
                         f"{REVOKE_MACHINE_INVITE_REASON_MAX} characters")


def _validate_decline_machine_deposit_params(params: Optional[dict], target: Optional[str],
                                             requester: Optional[str]) -> None:
    """`decline_machine_deposit`: params exactly `{invite_id, address[, reason]}`, `target` the invite id, `address`
    the depositing address the requester says is not theirs (never the requester's own: a machine does not decline
    itself). It names ONE deposit, never the invite. Who may file it (an active address of the invite's person) and
    whether that address did deposit are the fulfilment's checks."""
    from .addresses import is_ss58
    if not isinstance(params, dict):
        raise ValueError("decline_machine_deposit params is an object {invite_id, address[, reason]}")
    extra = set(params) - {"invite_id", "address", "reason"}
    if extra:
        raise ValueError(f"decline_machine_deposit params has unknown field(s) {sorted(extra)}")
    if "address" not in params:
        raise ValueError("decline_machine_deposit params is missing address")
    inv = _check_invite_id(params.get("invite_id"), "decline_machine_deposit")
    if target != inv:
        raise ValueError(f"decline_machine_deposit target must be params.invite_id ({inv!r}), got {target!r}")
    if not isinstance(params["address"], str) or not is_ss58(params["address"]):
        raise ValueError("decline_machine_deposit params.address is an ss58 address")
    if requester is not None and params["address"] == requester:
        raise ValueError("decline_machine_deposit: a machine does not decline itself (address == requester)")
    reason = params.get("reason")
    if reason is not None and (not isinstance(reason, str) or len(reason) > REVOKE_MACHINE_INVITE_REASON_MAX):
        raise ValueError(f"decline_machine_deposit params.reason is text of at most "
                         f"{REVOKE_MACHINE_INVITE_REASON_MAX} characters")


# ---- `invite_address`: let ONE ADDRESS into namespaces ---------------------------------------------------------------
INVITE_ADDRESS_PARAM_KEYS = frozenset({"address", "namespaces", "expires_at", "nonce"})
INVITE_ADDRESS_SEATS = ("actant", "listener")
#: `reason`: the requester's own words to the custodian, optional. Like the whole leaf, it is read by the request book.
INVITE_ADDRESS_REASON_MAX = 500
#: The most namespaces one address invite names (the machine invites' own cap).
INVITE_ADDRESS_MAX_NAMESPACES = MACHINE_INVITE_MAX_NAMESPACES


def _validate_invite_address_params(params: Optional[dict], target: Optional[str], requester: Optional[str]) -> None:
    """`invite_address`: params exactly `{address, namespaces, expires_at, nonce[, reason]}`, `target` the address. `address`: a
    full chain address in its ONE accepted spelling (prefix 42, checksum checked); it may be the requester's own (they ask
    for access for themselves). `namespaces`: 1 to 32 of exactly `{path, seat: actant|listener}`, each
    path once. `expires_at`: a UTC instant `YYYY-MM-DDTHH:MM:SSZ`. `nonce`: 16 to 64 of `A-Z a-z 0-9 _ -`.
    `reason`: at most 500 characters of the requester's own words, not blank when it is there; newlines are allowed, but
    no other control or line-separator character, and no bidirectional embedding, override or isolate (as a design's `note`).

    NOT checked here (filing has no view of the chain, the directory or the clock): that the requester is an active
    address of an active person, whether the address is in the archive already, that each namespace may be granted by an
    invite, the caps, and that the expiry is at most 7 days on. The toolbox's fulfilment checks each when it acts."""
    from .app_registry import validate_namespace_path
    from .namespace_design import _check_shown, _is_address, _is_visible
    kind = "invite_address"
    if not isinstance(params, dict):
        raise ValueError(f"{kind} params is an object {{address, namespaces, expires_at, nonce[, reason]}}")
    extra, missing = set(params) - INVITE_ADDRESS_PARAM_KEYS - {"reason"}, INVITE_ADDRESS_PARAM_KEYS - set(params)
    if extra:
        raise ValueError(f"{kind} params has unknown field(s) {sorted(map(str, extra))} (allowed: "
                         f"{sorted(INVITE_ADDRESS_PARAM_KEYS | {'reason'})})")
    if missing:
        raise ValueError(f"{kind} params is missing {sorted(missing)}")
    address = params["address"]
    if not _is_address(address):
        raise ValueError(f"{kind} params.address is a full chain address (ss58, starting with 5), copied exactly")
    if target != address:
        raise ValueError(f"{kind} target must be params.address")
    ns = params["namespaces"]
    if not isinstance(ns, list) or not 1 <= len(ns) <= INVITE_ADDRESS_MAX_NAMESPACES:
        raise ValueError(f"{kind} params.namespaces is a list of 1 to {INVITE_ADDRESS_MAX_NAMESPACES} of {{path, seat}}")
    seen: set = set()
    for n in ns:
        if not isinstance(n, dict) or set(n) != {"path", "seat"}:
            raise ValueError(f"{kind} params.namespaces holds exactly {{path, seat}} each")
        if not isinstance(n["path"], str):
            raise ValueError(f"{kind} params.namespaces[].path is a namespace path (a string)")
        validate_namespace_path(n["path"])
        if not isinstance(n["seat"], str) or n["seat"] not in INVITE_ADDRESS_SEATS:
            raise ValueError(f"{kind} params.namespaces[].seat must be one of {list(INVITE_ADDRESS_SEATS)}")
        if n["path"] in seen:
            raise ValueError(f"{kind} params.namespaces names a namespace twice")
        seen.add(n["path"])
    if not isinstance(params["expires_at"], str) or not _UTC_Z_RE.match(params["expires_at"]):
        raise ValueError(f"{kind} params.expires_at is a UTC instant YYYY-MM-DDTHH:MM:SSZ")
    if not isinstance(params["nonce"], str) or not _NONCE_RE.match(params["nonce"]):
        raise ValueError(f"{kind} params.nonce is 16 to 64 of A-Z a-z 0-9 _ -")
    if "reason" in params:
        reason, where = params["reason"], f"{kind} params.reason"
        _check_shown(reason, where, most=INVITE_ADDRESS_REASON_MAX, note=True)      # the custodian decides on what is SHOWN
        if not any(map(_is_visible, reason)):
            raise ValueError(f"{where} must not be blank: leave it out, or write at least one visible character")


# `deliver_message` (organization plan D3): the CLOSED pointer shape. The message itself never rides this leaf.
DELIVER_MESSAGE_PARAM_KEYS = frozenset({"held_id", "held_sha256", "recipient", "sender", "lane"})
DELIVER_MESSAGE_LANES = ("agent", "email")
_HELD_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_EMAIL_SENDER_REF_RE = re.compile(r"^email:hmac-sha256:[0-9a-f]{64}\Z")


def email_sender_ref(address: str, secret: bytes) -> str:
    """How a `deliver_message` leaf names an EMAIL sender: an HMAC-SHA256 of the AUTHENTICATED address (lower-cased)
    under the post office's per-deployment `secret`. Never the address, and never an unsalted digest a member
    could confirm a guess against — the request book is read by every member (gate L4). No request is ever filed
    for an unauthenticated email sender (gate B2), so there is no form for one."""
    import hmac as _hmac
    if not address or not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("an email sender reference needs an authenticated address and a secret of 16+ bytes")
    return "email:hmac-sha256:" + _hmac.new(bytes(secret), address.strip().lower().encode("utf-8"),
                                            hashlib.sha256).hexdigest()


def deliver_message_params(*, held_id: str, held_sha256: str, recipient: str, sender: str, lane: str) -> dict:
    """The params of a `deliver_message` request, checked (`_validate_deliver_message_params`)."""
    params = {"held_id": held_id, "held_sha256": held_sha256, "recipient": recipient, "sender": sender,
              "lane": lane}
    _validate_deliver_message_params(params, recipient)
    return params


def _validate_deliver_message_params(params: Optional[dict], target: Optional[str]) -> None:
    """`deliver_message`'s CLOSED pointer shape: params exactly {held_id, held_sha256, recipient, sender, lane};
    `held_id` the held packet's uuid; `held_sha256` 64 lowercase hex; `recipient` a PERSON's canonical (prefix-42,
    checksummed) chain address and equal to the target (nothing is ever delivered to a namespace, so no request names one); `lane` agent | email; `sender` the
    agent's ss58 (agent) or `email_sender_ref` (email)."""
    from .directory_machine import is_canonical_address as is_ss58     # one key, one spelling (gate B1)
    if not isinstance(params, dict):
        raise ValueError("deliver_message params is an object {held_id, held_sha256, recipient, sender, lane}")
    extra = set(params) - DELIVER_MESSAGE_PARAM_KEYS
    if extra:
        raise ValueError(f"deliver_message params has unknown field(s) {sorted(extra)} — the message stays sealed in "
                         f"the post office; only a pointer rides this leaf")
    missing = DELIVER_MESSAGE_PARAM_KEYS - set(params)
    if missing:
        raise ValueError(f"deliver_message params is missing {sorted(missing)}")
    if not isinstance(params["held_id"], str) or not _HELD_ID_RE.match(params["held_id"]):
        raise ValueError("deliver_message params.held_id is the held message's uuid (lowercase)")
    if not isinstance(params["held_sha256"], str) or not _SHA256_RE.match(params["held_sha256"]):
        raise ValueError("deliver_message params.held_sha256 is the held bytes' sha256 (64 lowercase hex)")
    recipient = params["recipient"]
    if not isinstance(recipient, str) or not is_ss58(recipient):
        raise ValueError("deliver_message params.recipient is a person's chain address (ss58); nothing is delivered "
                         "to a namespace")
    if target != recipient:
        raise ValueError("deliver_message names its recipient as its target")
    lane = params["lane"]
    if lane not in DELIVER_MESSAGE_LANES:
        raise ValueError(f"deliver_message params.lane must be one of {list(DELIVER_MESSAGE_LANES)}")
    sender = params["sender"]
    if lane == "agent" and not (isinstance(sender, str) and is_ss58(sender)):
        raise ValueError("deliver_message params.sender is the agent's chain address (ss58) on the agent lane")
    if lane == "email" and not (isinstance(sender, str) and _EMAIL_SENDER_REF_RE.match(sender)):
        raise ValueError("deliver_message params.sender is email:hmac-sha256:<hex> on the email lane (never the "
                         "address: this book is read by every member)")


def _validate_design_namespaces_params(params: Optional[dict], target: Optional[str]) -> None:
    """`design_namespaces`: params exactly `{design, base, ops, digest}` and `target` equal to `base.path`. The whole
    shape, its duplicates and its digest are `namespace_design.validate_design`'s, which the design screen and the
    toolbox call too. NOT checked here (filing has no view of the chain): see that module's docstring."""
    from .namespace_design import validate_design
    try:
        validate_design(params, target)
    except ValueError as e:
        raise ValueError(f"design_namespaces {e}") from None


#: Params walls whose shape belongs to a module outside mnem-core, registered by that module:
#: `kind -> validator(params, target)`, which raises `ValueError` to refuse. The archivist's `physical.requests`
#: registers `file_shelf_records` (its `physical.shelf_filing.validate_params`) when it is imported.
PARAMS_VALIDATORS: dict = {}


def register_params_validator(kind: str, validator: Callable[[Optional[dict], Optional[str]], None]) -> None:
    """Install the params wall for `kind` (idempotent: the last registration wins)."""
    PARAMS_VALIDATORS[kind] = validator


def _params_validator(kind: str) -> Callable[[Optional[dict], Optional[str]], None]:
    """The registered wall for `kind`. None registered refuses the request: an unvalidated shape is never built."""
    fn = PARAMS_VALIDATORS.get(kind)
    if fn is None:
        raise ValueError(f"kind={kind!r} needs its params validator registered "
                         f"(register_params_validator); none is, so the request is refused")
    return fn


def build_request(kind: str, target: str, requester: str, *, created_at: str,
                  amount: Optional[int] = None, params: Optional[dict] = None,
                  status: str = "pending", in_reply_to: Optional[str] = None,
                  routed_to: Optional[str] = None, routed_at: Optional[str] = None,
                  name: Optional[str] = None,
                  label: Optional[str] = None, description: Optional[str] = None,
                  uuid: Optional[str] = None) -> dict:
    """Build a `/ytypes/request/` yObj (book-local). `kind`/`target`/`requester`/`created_at` are required;
    `status` defaults to `pending`. Enforces the closed `kind`/`status` vocabularies (jsonschema cannot —
    x:enum hints). `amount` (plancks) is included only when given. Validate it against the book-local resolver
    (`PrincipalBook.file_request` does). NEVER carries anything secret — it is a public governance ask.

    `created_at` (the caller's clock, like `committed_at`) is the STABLE date-shard key: the request is filed
    at `requests/<YYYY-MM>/<DD>/<uuid>.yobj`, so a book scales to thousands of requests without a flat folder.
    It is set once and preserved across status advances (they re-file the SAME creation-date leaf)."""
    if kind not in REQUEST_KINDS:
        raise ValueError(f"kind={kind!r} not in {REQUEST_KINDS}")
    if status not in REQUEST_STATUSES:
        raise ValueError(f"status={status!r} not in {REQUEST_STATUSES}")
    if not target:
        raise ValueError("target is required (the subject of the request)")
    if not requester:
        raise ValueError("requester is required (the address that made the request)")
    if not created_at or len(created_at) < 10:
        raise ValueError("created_at is required — an ISO date (YYYY-MM-DD…); it is the stable date-shard key")
    if kind == "message":
        _validate_message_params(params)
    if kind == "store_secret":
        _validate_store_secret_params(params)
    # Validate the owning-project requirement only on a FRESH filing (status pending, forced at deposit).
    # A status ADVANCE re-files the SAME leaf through build_request; grandfathering non-pending leaves means
    # advancing/responding to a PRE-migration create_book (filed target-only before this rule) never raises —
    # the ask was already settled, and a human/relay closing or rejecting it must not be blocked.
    if kind == "create_book" and status == "pending":
        _validate_create_book_params(params)
    if canonical_kind(kind) == "new_project":     # new_project — the widened, outcome-agnostic params
        _validate_new_project_params(params)
    if kind == "join_project":
        _validate_join_project_params(params)
    if kind == "deploy":
        _validate_deploy_params(params)
    if kind == "issue_email_address":
        _validate_issue_email_params(params)
    if canonical_kind(kind) in ("deploy_service", "expose_service"):   # the deploy-platform knobs
        _validate_deploy_platform_params(params, kind)
    # Through `canonical_kind`, like `new_project`/`deploy_service`/`expose_service` above — NOT `kind ==`.
    # No alias routes to `connect_book` today, so this bypasses nothing live; the point is that if one is ever
    # added, a request filed under the alias must still hit the CLOSED params wall. A raw `kind ==` check is
    # exactly how such an alias would silently become a hole (the sanitization wall is the reason the closed
    # shape exists), and `is_non_delegable` already reads this kind through `canonical_kind` — so leaving the
    # build path inconsistent with the policy path is a gap waiting for a future executor to open.
    if canonical_kind(kind) == "connect_book":
        _validate_connect_book_params(params, target)
    # Through `canonical_kind` for CONSISTENCY with the `connect_book` guard directly above, not because it
    # currently protects anything: be precise, because the sibling comment overstates it. `kind not in
    # REQUEST_KINDS` raises several lines up, and no `KIND_ALIASES` KEY is a member of REQUEST_KINDS (that is
    # what retiring a name means), so a request filed under an alias never reaches here — the alias branch is
    # unreachable TODAY by construction, for `connect_book` too. What the form actually buys is that the day
    # a `discover` alias is added (the retirement path re-admits the old name), this line already reads the
    # canonical kind; a raw `kind ==` would then silently stop walling the aliased filings, and the fix would
    # have to be remembered rather than already written. `is_non_delegable` reads the kind the same way, so
    # this also keeps the build path and the policy path spelling the kind identically.
    if canonical_kind(kind) == "discover":
        _validate_discover_params(params, target)
    # Through `canonical_kind` for the same consistency reason as the two guards above.
    if canonical_kind(kind) == "link_domain":
        _validate_link_domain_params(params, target)
    if canonical_kind(kind) == "connect_drive":
        _validate_connect_drive_params(params, target)
    if canonical_kind(kind) == "update_whoami":
        _validate_update_whoami_params(params, target)
    if canonical_kind(kind) == "remove_address":
        _validate_remove_address_params(params, target)
    if canonical_kind(kind) == "restore":
        _validate_restore_params(params, target, requester)
    if canonical_kind(kind) == "file_shelf_records":
        _params_validator("file_shelf_records")(params, target)   # the shared shape, registered by its owner
    if canonical_kind(kind) == "create_namespace":
        _validate_create_namespace_params(params, target)
    if canonical_kind(kind) in PROJECT_LIFECYCLE_KINDS:
        _validate_project_lifecycle_params(kind, params, target)
    if canonical_kind(kind) in ARCHIVE_KINDS:
        _validate_archive_params(kind, params, target)
    if canonical_kind(kind) == "register_machine":
        _validate_register_machine_params(params, target)
    if canonical_kind(kind) == "add_machine_address":
        _validate_add_machine_address_params(params, target)
    if canonical_kind(kind) == "deliver_message":
        _validate_deliver_message_params(params, target)
    if canonical_kind(kind) == "top_up":
        _validate_top_up(params, target, requester, amount)
    if canonical_kind(kind) == "request_keys":
        _validate_request_keys_params(params, target)
    if canonical_kind(kind) in MACHINE_INVITE_KINDS:
        _validate_machine_invite_params(canonical_kind(kind), params, target, requester)
    if canonical_kind(kind) == "confirm_machine":
        _validate_confirm_machine_params(params, target, requester)
    if canonical_kind(kind) == "revoke_machine_invite":
        _validate_revoke_machine_invite_params(params, target)
    if canonical_kind(kind) == "decline_machine_deposit":
        _validate_decline_machine_deposit_params(params, target, requester)
    if canonical_kind(kind) == "invite_address":
        _validate_invite_address_params(params, target, requester)
    if canonical_kind(kind) == "design_namespaces":
        _validate_design_namespaces_params(params, target)

    # A request's uuid is deterministic in (kind, target, requester, amount) so a resubmitted IDENTICAL ask
    # supersedes rather than duplicates — but a DIFFERENT amount (a distinct grant_balance) gets its own uuid
    # and coexists (folding `amount` into the key avoids silently overwriting a legitimate second funding ask).
    # `created_at` is NOT in the uuid: a same-day identical re-file supersedes (same shard path); a re-ask on a
    # LATER day is a distinct leaf under its own date shard (a legitimate re-ask, visible in the trail).
    # Pass an explicit `uuid` to force distinctness on any axis.
    # `params` joins the determinism seed (canonically serialized) so two run_service asks with DIFFERENT
    # params coexist, while an identical re-ask still supersedes. `in_reply_to` joins it so a threaded reply
    # is a DISTINCT leaf from the original.
    #
    # `created_at` JOINS THE SEED FOR EVERY KIND: one filing, one identity.
    #
    # It used not to, on the reasoning that an identical re-ask is the same standing request and should
    # supersede rather than hand the custodian a second row to decide twice. That reasoning treats "the
    # same question" as the same ASK, and it is not: two "which projects may I join?" asks days apart are
    # two questions with different reasons behind them, each curated separately by the custodian. The old
    # comment conceded the collision and called it harmless — "a re-ask on a LATER day is a distinct leaf
    # under its own date shard (a legitimate re-ask, visible in the trail)". It is not visible. The uuid is
    # the identity key EVERYWHERE downstream — the operator's seen-set, `walk_all_leaves`' dedupe, the
    # discovery delivery path — so a second leaf carrying the first one's uuid is not a trail entry, it is
    # a leaf that some reader will silently discard. Otherwise one uuid can land in several date shards
    # and a reader shows a stale answer.
    #
    # WHAT THE SEED STILL BUYS, and why this is not just `uuid4()`. The determinism is what makes filing
    # IDEMPOTENT: `created_at` is pinned ONCE per filing by the caller, so an at-least-once retry of the
    # same filing resolves to the same uuid and lands on the same leaf instead of duplicating it. That is
    # uniqueness per ASK, not per call — and it is the property a random uuid would cost, leaving every
    # retried filing a duplicate unless something else carried an idempotency key.
    #
    # WHAT IT COSTS: a genuine double-click is two filings with two timestamps, so it is now two rows. That
    # is the honest reading — they are two asks — and the custodian closes the one they do not want.
    # `params` and `in_reply_to` remain in the seed for their own reasons (distinct params coexist; a
    # threaded reply is a distinct leaf). Pass an explicit `uuid` to force distinctness on any axis.
    seed = f"request:{kind}:{target}:{requester}:{amount}"
    if params is not None:
        seed += ":" + json.dumps(params, sort_keys=True, separators=(",", ":"))
    if in_reply_to:
        seed += f":reply:{in_reply_to}"
    seed += f":at:{created_at}"
    yobj: dict = {
        "ytype": REQUEST_YTYPE,
        "ytype_label": "Request",
        "name": name or f"{kind}-{requester}",
        "label": label or f"{kind} ({status})",
        "description": description or f"{kind} request by {requester} targeting {target} [{status}]",
        "uuid": uuid or str(uuid5(_REQUEST_UUID_NAMESPACE, seed)),
        "kind": kind,
        "target": target,
        "requester": requester,
        "status": status,
        "created_at": created_at,
        "graph": [],
    }
    if amount is not None:
        yobj["amount"] = int(amount)
    if params is not None:
        yobj["params"] = dict(params)
    if in_reply_to:
        yobj["in_reply_to"] = in_reply_to
    # routed_to/routed_at are the relay AUDIT — a status-advance annotation set by the authority, NOT part of
    # the uuid seed (they must not change a request's identity: a request that gets relayed is the SAME
    # request). Emitted only when set (the `amount` idiom).
    if routed_to is not None:
        yobj["routed_to"] = routed_to
    if routed_at is not None:
        yobj["routed_at"] = routed_at
    return yobj


def respond_to_request(request_yobj: dict, response: str, *, at: str, status: str = "closed",
                       decision: Optional[dict] = None,
                       decision_checker: Optional[Callable[..., dict]] = None) -> dict:
    """The authority ANSWERS a request on the SAME yObj (the operator↔custodian correspondence lane). Writes
    a free-text `response` + `responded_at` and advances `status` to a terminal state (`closed` by default,
    or `rejected` to decline with a reason). Returns a NEW yObj that preserves `uuid`/`created_at`/`kind`/
    `target`/`requester` — so the authority re-files it at the SAME leaf (`derive_request_path` is a pure
    function of uuid+created_at): the version trail at that path is the exchange's audit log, and the
    requester polling the request by uuid reads the answer. Never carries secrets.

    A `closed`/`rejected` request is terminal — to continue, the requester files a NEW `message` with
    `in_reply_to` = this uuid; the authority does NOT reopen this one.

    `decision_checker(decision, request_uuid=, status=)` verifies a phone's decision proof and returns the fields
    to record (the archivist passes `physical.decision_proof.check_decision`). A `decision` with no checker is
    refused (`ValueError`): a proof is never recorded unchecked."""
    if not response or not isinstance(response, str):
        raise ValueError("a response must be non-empty text")
    if status not in RESPONSE_STATUSES:
        raise ValueError(f"a response closes the exchange — status must be one of {RESPONSE_STATUSES}, "
                         f"not {status!r}")
    if not at or len(at) < 10:
        raise ValueError("responded_at is required — an ISO datetime")
    out = {**request_yobj, "response": response, "responded_at": at, "status": status}
    # A stale proof from an earlier version of this leaf never survives a re-answer.
    out.pop("decided_by", None)
    out.pop("decision_proof", None)
    if decision is not None:
        # Recorded only if it proves this phone made THIS decision on THIS request. It raises
        # `BadDecisionProof` otherwise; the fulfilling caller catches that and answers WITHOUT the proof, because by
        # then a grant may already have happened and the leaf must close either way. Dropping a proof loses
        # attribution; it can never add a false one.
        if decision_checker is None:
            raise ValueError("a decision proof needs a decision_checker to verify it; none was given")
        out.update(decision_checker(decision, request_uuid=request_yobj.get("uuid", ""), status=status))
    out["label"] = f"{request_yobj.get('kind', 'request')} ({status})"   # keep the label in step (cosmetic)
    return out


def shard_path(created_at: str, uuid: str) -> str:
    """The request leaf's date-shard path — `requests/<YYYY-MM>/<DD>/<uuid>.yobj`, keyed on the
    STABLE `created_at`, so a remote-filed request lands exactly where the owning authority's loop
    reads. Both filing paths reach it through `derive_request_path` (the kind-aware router).
    (`pull_request` is the ONE kind that does NOT live here — see `pr_shard_path`.)"""
    return f"/requests/{created_at[:7]}/{created_at[8:10]}/{uuid}.yobj"


# --- the per-book pull-request queue — added structure; the date shards continue --------

def pr_prefix(target_book: str) -> str:
    """The target book's numbered PR queue inside the request book —
    `requests/<book_uuid>/pull-requests/`. Per-book so a merger reads ONE book's queue in order and
    PR numbers are meaningful within their target ('PR #3 of a given book')."""
    if not target_book:
        raise ValueError("a pull_request targets a book — target_book is required")
    return f"/requests/{target_book}/pull-requests/"


def pr_shard_path(target_book: str, number: int) -> str:
    """One pull request's leaf — `requests/<book_uuid>/pull-requests/<N>.yobj`. `N` is assigned at
    FILE time (max existing + 1 under the target's queue) and is the request's stable identity there;
    status advances re-file the SAME numbered leaf (the version trail is the review's audit log)."""
    n = int(number)
    if n < 1:
        raise ValueError(f"pr number must be >= 1, not {number!r}")
    return f"{pr_prefix(target_book)}{n}.yobj"


def next_pr_number(book, target_book: str) -> int:
    """The next PR number for `target_book`'s queue: max existing N + 1 (1 when the queue is empty).
    Reads the tree's paths only — no decrypt."""
    prefix = pr_prefix(target_book)
    numbers = [int(p[len(prefix):-len(".yobj")]) for p, _k in book.walk()
               if p.startswith(prefix) and p.endswith(".yobj")
               and p[len(prefix):-len(".yobj")].isdigit()]
    return max(numbers, default=0) + 1


def derive_request_path(tree, request_yobj: dict) -> tuple[dict, str]:
    """The ONE kind-aware routing both filing paths share — `PrincipalBook.file_request` (a local
    authority recording/advancing a request) and `ingest_filer` (a remote member's ask over the
    generic HTTP ingress). Extracted so the two CANNOT diverge: a `pull_request` filed either way
    must land in its target book's numbered queue (where the merger's `list_pull_requests` reads),
    never the date shards where it'd be invisible + un-numbered. Returns `(request_yobj, path)` —
    the yObj may be REBUILT (pull_request gets its `pr_number` written into params):
    - `pull_request` → `pr_shard_path(target, N)`, with `N` assigned at file time (max existing + 1)
      and written into params — its stable identity in the queue; a re-file carrying `pr_number`
      (a status advance) supersedes the SAME numbered leaf;
    - every other kind → `shard_path(created_at, uuid)`, the date shard keyed on stable `created_at`.
    `tree` needs `.walk()` (both `TreeBook` and `PrincipalBook._tree` provide it)."""
    uuid = request_yobj["uuid"]
    created_at = request_yobj.get("created_at")
    if not created_at or len(created_at) < 10:
        raise ValueError(f"request {uuid!r} has no created_at — cannot date-shard it "
                         f"(physical.requests.build_request sets it)")
    if request_yobj.get("kind") == "pull_request":
        params = dict(request_yobj.get("params") or {})
        number = int(params.get("pr_number") or next_pr_number(tree, request_yobj["target"]))
        params["pr_number"] = number
        request_yobj = {**request_yobj, "params": params}
        return request_yobj, pr_shard_path(request_yobj["target"], number)
    return request_yobj, shard_path(created_at, uuid)


# --- the pull-request queue path, read back ---------

def pr_number_from_path(path: str) -> int:
    """`/requests/<book>/pull-requests/<N>.yobj` -> `N`. The inverse of `pr_shard_path`, and the reason
    the caller can trust it: `file_request` returns the path it actually wrote, so parsing it reports
    the slot the leaf holds rather than a number re-derived against a since-moved queue."""
    tail = path.rsplit("/", 1)[-1]
    stem = tail[:-len(".yobj")] if tail.endswith(".yobj") else tail
    if not stem.isdigit():
        raise ValueError(f"not a pull-request queue path (expected .../pull-requests/<N>.yobj): {path!r}")
    return int(stem)

