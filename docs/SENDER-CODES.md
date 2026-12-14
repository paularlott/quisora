# Sender codes

The person who got a message checks that it really came from its sender. The sender makes a short code for that
person's address and sends it with the message, texts it, or reads it out; the person opens the sign-in page they
already use, chooses **Verify a sender**, enters the sender's address, their own and the code, and sees who sent it,
from which organization, when, and what it is for.

It is for messages whose sender is worth faking: a change of bank details, an invoice, a request to act now. A
look-alike address or a copied signature cannot make a code that verifies.

## Setting it up

A super administrator sets it up, in each organization's settings (**Organizations** → edit → **Sender codes**):

- **Who may make them**: nobody (the default), the members of chosen groups, or everyone in the organization. They make
  them on **Sender codes**, in the left menu of their account.
- **Codes work for (days)**: how long a code works, and is kept, from 1 to 30. Left empty, the server's
  `limits.sender_code_days` applies (3 days unless set; [RUNNING.md](RUNNING.md)).
- **Suggest addresses** (off by default): as people type an address on Sender codes (making a code, or checking one),
  suggest the organization's active people, by name or address, after two characters, eight at most. It shows them
  their colleagues' addresses, which is why it is off until chosen. Either way they are offered the addresses they
  made codes for before, and anything typed is kept: suggestions only save typing. Look-ups are limited (300 an hour
  a person) so the addresses cannot be paged through, and the public `/verify` page never suggests anything.

Codes already made keep working until they run out, whatever is chosen later; the sender can withdraw them.

## Making a code

On **Sender codes**, the sender enters the address they are sending the message to and, optionally, what it is for
(for example "Invoice 4471"), which the recipient sees when they check. They confirm it is them (as for other changes
to the account), and get the code, six letters and digits shown as two groups of three (`K7M-4QX`), to add to the message, text or read
out (**Copy code** copies it). The recipient checks it under Verify a sender on the sign-in page they already use. A
message that links to the page that checks it could link to a fake one, so a genuine message never does.

The code is shown once. The page lists the sender's codes until they run out: whom each is for, when it was made, when
it runs out, and whether it is live, checked (and when) or withdrawn. **Withdraw** stops a live code verifying.

The alphabet has no I, L, O or U, so a code reads out without confusion; the check takes it in either case, with or
without the dash, and reads O as 0 and I or L as 1.

## Checking a code

Codes are checked in two places, each checking the codes of every organization on the server:

- Signed in: **Sender codes** in the left menu of the account, where the organization or the primary one has sender
  codes on. The page checks codes (the person's own address filled in, which they can change for a shared one, such
  as a team's) and, if their organization lets them, makes them and lists theirs.
- Without an account: **Verify a sender**, the server's own page at `/verify`, linked from sign-in pages (and the
  server's home page) under the same rule, but not while confirming it is you or signing in to an application.
  Someone signed in who opens `/verify` is taken to their Sender codes page.

They enter the sender's address, their own and the code (six boxes, as for an authenticator code):

- **Verified**: who sent it (name, address and organization), when the code was made, and the note. The code is then
  used up.
- **Already checked**: the code was checked before, and when. A code works once, so a second check means someone else
  had it: the page says not to trust the message, and to contact the sender another way.
- **Not verified**: anything else (a wrong code, another recipient's or sender's, one withdrawn or run out), told the
  same way whatever the reason.

People should reach the page from the sign-in page they already use, or a bookmark, never from a link in the message
being checked: a fake message can link to a fake page. The page says so.

## Security

- A code works for one sender and one recipient address, once, until it runs out. A code seen in someone else's
  message vouches for nothing.
- Only a hash of the sender's address, the recipient's and the code is kept, never the code.
- Wrong checks are limited: 5 an hour for one sender and recipient, wherever they come from, and 20 every ten minutes
  from one client address. A guess at a code is then about one chance in 200 million an hour for a given recipient.
- Making a code needs a recent confirmation that it is the account holder, as other changes to the account do, and at
  most 60 are made an hour.
- What a code proves is that its sender meant to contact that address recently, with that note: not the rest of the
  message. Someone who has taken over the sender's account can make codes too; every code made is audited.

## Records and audit

Codes are kept in the sender's organization until they run out (live, used or withdrawn alike), then housekeeping
removes them. The audit log records `sender_code.create` (the recipient and note), `sender_code.revoke`,
`sender_code.check` (verified: by the recipient address given, and the client address) and `sender_code.recheck` (a
used code checked again), in the sender's organization. Checks that do not verify are counted, not recorded.
