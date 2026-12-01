# Access requests

People ask for access to a tenant for a while, someone allowed to approve it does, and the access ends by itself.
Approving gives the person a [timed access entry](TIMED-ACCESS.md) on the tenant, so everything that already happens
when timed access ends happens here too: they are signed out of the tenant's applications, and no token or SSH
certificate outlives it.

Typical uses:

- **Support access to a customer.** The customer's organization signs in your support staff through an
  [organization provider](sign-in/providers.md#users-of-another-organization-guest-accounts), whose own tenant in your
  organization lets in only the people on its access list. Access to that tenant is access to the customer.
- **Your own tools.** An engineer asks for a production tooling tenant for a few hours.

## Setting it up

Administrators set it up for their own organization, on **Groups**:

1. Make (or choose) the group whose members **approve**, for example *CST Approval*, and under **Access requests** turn
   on **Members approve access requests**.
2. Edit the group whose members may **ask**, for example *CST*. Under **Access requests**, turn on **Members can
   request access**, choose the approver group in **Approved by** (it lists only groups that approve), and the
   lengths they may ask for: 1 hour, 4 hours, 8 hours, 1 day, 3 days, 1 week, 2 weeks or 1 month (none ticked: all of
   them).
3. Optionally turn on **Service accounts can approve**, for a bot (below). Changing it applies to the requests already
   waiting too.

Only administrators (and provisioning by an administrator) can change who is in a group with either switch on: a
manager cannot add themselves, or anyone else, and approve their own way in. A group that approves keeps approving,
and cannot be deleted, while a group names it in **Approved by**.

People can ask for any **members-only** tenant of the organization (the ones only the people given access can use).

The account menu shows **Request access** and **Approvals** to the members of these groups. Who sees them is kept for
an hour and worked out again whenever a group changes (its settings or its members), so a change shows at once, on
every server. Servers that share a database without change notices (`cluster.notify`) are not told of each other's
changes, so they keep it only 5 seconds, as they do their other caches. The pages themselves (`/account/requests`,
`/account/approvals`) always check the groups as they are.

### What approved access gives

What a person gets on a tenant, beyond being let in, is the tenant's **defaults for new access**: on the tenant's page,
the **Access** card's **Edit defaults** sets roles, tags and authorization details. They are copied into every new
access entry that does not give its own, however it is made (by hand, through the API, or by an approved request), so
changing them later changes no existing access. Approved access always covers all of the tenant's clients.

## Asking

Members of a requester group see **Request access** in their account menu; on that page, **Request access** opens the
form. They choose the tenant (type its name), **Request approval from** (only when their groups have more than one
approver group), how long, and why: a ticket number and what they need to do. The approvers get an email. A guest
signed in from another organization asks in their own organization, not here.

They cannot ask for a tenant they have access to with no end, and only once at a time for each tenant. A request for a
tenant they hold until a time asks to extend it. A request nobody decides within a day lapses. One person may have 10
requests waiting at once; the server's `limits.access_requests_waiting` changes that ([RUNNING.md](RUNNING.md)).

The same page lists their requests, a page at a time: waiting (they can cancel), active (with the end, and **End
now**), and past.

## Approving

Every member of a group that approves sees **Approvals** in their account menu: the requests waiting for them, oldest first and a
page at a time, with who asked, for which tenant, how long and why. An approver who asked for access themselves sees
their own request there too, marked as theirs: someone else decides it. **Approve** or **Deny**, with an optional note that the person sees. Before
deciding, they confirm it is them (their password and second factor, or a passkey), unless they did within the last
5 minutes. Nobody decides their own request, and a guest from another organization never approves.

Approving gives the person access to the tenant from now until the end of the length they asked for:

- no access yet: a new timed entry, for all of the tenant's clients, with the tenant's defaults;
- access until a time: its end moves later (never earlier), and nothing else changes;
- access with no end (given meanwhile by an administrator): nothing changes, and the request says so.

The person gets an email either way. The page also lists **Your groups' decisions**, whoever in the groups made them,
newest first: **Active** (access that runs, with **End now**; where it starts), **Ended** (it ran to its end, or was
ended early), **Denied**, or **All**, and a search finds them by the person's name or email, the tenant or the reason
(each by how it starts). A group that approves but that no group names any more still sees its decisions, and may end
the access it gave; turning **Members approve access requests** off takes Approvals away from its members. When the access reaches its end, the request shows as **Expired**.

The Request access and Approvals pages follow each other live, as the caller verification pages do: each person's
browser keeps a stream open (Server-Sent Events, at `/o/<org>/api-internal/account/events`) that says only that an
access request they made, or one their approver groups decide, changed, never what, and the page then asks again
through the account API. An approver sees a request the moment it is sent, cancelled or ended, and the person who asked
sees the decision the moment it is made. The Approvals page also looks again every 30 seconds, and both pages do when
the tab comes back, for a browser or proxy that does not keep the stream open, and for someone who joined an approver
group after opening the page.

## Ending early

The person themselves (**End now** on their Request access page), a member of the approver group, a service account
that may decide its requests, or an administrator can end the access a request gave. It is removed at once, and the person is signed out of the tenant's applications.
Someone else ending it emails the person.

An administrator who removes the access on the tenant's **Access** card instead (or through the API) takes it away just
as surely, but the request is not told: it keeps showing **Active** on the Request access, Approvals and console pages
until its end time passes. Use **End now** on the request to end access a request gave, so the request, the emails and
the audit log all agree. If the access was removed already, **End now** on the request still marks it ended.

## Emails

Three emails, which each organization can change under **Emails** like the others: **Access request** (to the
approvers), **Access request decided** and **Access ended** (to the person who asked).

## Through the API

| Call | Who |
| --- | --- |
| `GET/POST /api/orgs/{org}/access-requests`, `GET …/options`, `POST …/{id}/cancel`, `POST …/{id}/end` | the person, with a personal API token holding `access_requests` (or `admin`) |
| `GET …/pending`, `POST …/{id}/approve`, `POST …/{id}/deny`, `POST …/{id}/end` | a service account with `access_requests:approve`, for the groups that allow service accounts; `GET …/pending` also an approver signed in (their browser session) |
| `GET …/all?state=` | administrators, or a service account with `access` |

The lists take `offset` and `limit` and answer `{"items": [...], "total": n}`. A personal API token never approves: it
cannot show a recent second factor. The [Scriptling](../scriptling/README.md)
library wraps these calls, and `examples/approve_requests.py` is an approval bot that approves the requests whose
reason starts with a ticket prefix. A bot reads every page of the waiting requests before deciding any
(`pending_access_requests` does): each decision takes a request off the list, which moves the pages.

## Records and audit

Requests are kept for 90 days after they close (their access ends, or they are denied, cancelled or lapse); the
server's `limits.access_requests_kept_days` changes that ([RUNNING.md](RUNNING.md)), for the requests that close from
then on. The audit log keeps the history:
`access_request.create`, `.approve`, `.deny`, `.cancel`, `.lapse`, `.end`, and the `tenant.access.add`,
`tenant.access.update` and `tenant.access.remove` an approval or an early end makes (with the request's id and reason).
The console's **Access requests** page lists every request of the organization: **Active** (its access runs),
**Expired** (it ran to its end), **Ended early**, and the waiting, denied, cancelled and lapsed ones.
