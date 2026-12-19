# Frontend milestone 5: approvals, case files and the audit log

## What we built

- **Approvals** (`/approvals`): every response action an investigation has
  proposed (reset a password, block an IP, isolate a host...), with tabs for
  pending, approved and rejected. Each card says what the action would do in
  plain words, why it was proposed, which investigation and case it came
  from, and, while pending, offers **Approve** and **Reject** with a note.
- **Case files** on incident pages: when an incident is linked to a case in
  the incident response store, its page shows the case's severity reasoning,
  latest notes and how many actions wait for approval.
- **Audit log** (`/audit`): who did what and when, newest first. Admins only.
- The overview shows a banner when actions are waiting, and an investigation's
  proposed actions link to the approvals screen.

## Key ideas

### Human in the loop, by construction

SentinelX separates **investigation** from **response**. Investigations and
the AI agent can only *request* an action; the request is recorded as
pending. Only a person with the **admin** role can decide it, on this screen,
and even an approved action is a record for a human responder: SentinelX
executes nothing.

The dashboard reflects each part of that:

- buttons appear only when the dashboard's identity is an admin (`GET /me`);
  otherwise the card says why you can't decide;
- the backend is still the authority: if a lower role sends a decision anyway,
  the backend answers `403` and the screen explains it. Hiding a button is
  convenience; the server-side check is the security;
- a decision can be made once. A second attempt gets `409 Conflict` and the
  screen says someone already decided;
- a rejection needs a reason, so the record explains itself later.

### One form, two buttons

Approve and Reject are two submit buttons in one form, each with
`name="decision"` and its own `value`. The browser sends the value of the
button you press. `useFormStatus` disables both while the decision is saving,
so a double click can't send two decisions.

### Validating a Server Action's input

`decideApproval` checks the id against `APR-` followed by digits (so a crafted
id like `../etc` never reaches a URL), the decision against the two allowed
values, and the note's length. It turns backend errors into sentences an
analyst can act on.

### Linking two systems' identifiers

Approvals belong to **case files** in the incident response store, whose ids
look like `INC-0001`. Dashboard incidents have numeric ids and store the case
id in `case_ref`. The approvals page builds a map from `case_ref` to incident
so each card can link to the right incident page. Joining records from two
systems by a shared key is everyday integration work.

### The audit log

The backend writes an append-only record for every change: imports,
investigations started, approval decisions, key changes. The dashboard only
reads it. When the identity may not read it (`401` or `403`), the client
returns `null` and the page says it needs an admin key, instead of failing.

### Demo mode

In mock mode the dashboard acts as `demo-admin`, so the whole approval flow
can be tried without a backend. The recorded approvals, cases and audit
events come from a real backend run: two investigations that filed cases,
with one action approved. A decision in mock mode updates the approval, its
copy in the case file, and adds an audit event, as the backend does.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/src/app/approvals/page.tsx` | Approvals with status tabs |
| `frontend/src/components/approvals/ApprovalCard.tsx` | One proposed action and its decision |
| `frontend/src/components/approvals/DecisionForm.tsx` | Approve / Reject form |
| `frontend/src/app/audit/page.tsx` | Audit log |
| `frontend/src/app/actions.ts` | `decideApproval` |
| `frontend/src/lib/api/mock/cases.ts`, `store.ts` | Recorded cases, approvals and audit; decision rules |
| `frontend/src/app/incidents/[id]/page.tsx` | Case file card |

## Commands

```shell
# from the repository root: an admin key for deciding approvals
uv run --locked python -m sentinelx.backend create-key --name lead --role admin
# in frontend/
SENTINELX_API_URL=http://127.0.0.1:8000 SENTINELX_API_KEY=sx_... npm run dev
npm test     # 83 tests
```

To fill the approvals screen on a live backend, start an engine investigation
with "File a case" ticked; malicious verdicts propose actions.

## Tests

- `approvals.test.ts`: pending list, a decision is saved once and appears in
  the case file and the audit log, role ordering, case links.
- `decide.test.ts`: the Server Action refuses bad ids and decisions, needs a
  reason to reject, and explains `403` and `409`.
- `ApprovalCard.test.tsx`: buttons for admins, an explanation for other
  roles, and the decision record once decided.
- Against a local backend: with an analyst key the approvals page showed no
  buttons and the audit page asked for an admin key; with an admin key both
  worked, and the integration test decided an approval and got `409` on a
  second decision.

## Knowledge check

1. Why is hiding the Approve button not enough on its own?
2. What does an approved `isolate_host` action actually do in SentinelX?
3. Why does a rejection need a note?
4. How does the approvals page find the incident for a case id?

## Definition of done

Admins can approve or reject each pending action with a note, other roles see
why they can't, decided actions show who decided and why, incidents show
their case file, admins can read the audit log; all CI checks pass.
