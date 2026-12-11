# Password expiry and asking for a new password

Two ways to make someone choose a new password the next time they sign in with it:

- **Password expiry**, per organization: passwords expire a set number of days after they were set.
- **Ask for a new password**, per user: someone who manages the user asks for one, for example after the password
  may have been seen by someone else.

Both only hold up a sign-in **with the password**. A sign-in with a passkey on its own, or through a sign-in provider,
never typed the password and goes straight through; the next one with the password asks.

## Password expiry

Off by default, and there is no server-wide setting. NIST SP 800-63B (rev 4) says a service should not make people
change their passwords on a schedule: they pick predictable variations (`Summer2026!`, then `Autumn2026!`), which
makes passwords weaker. Some policies and audits still require it (PCI DSS 4.0 requirement 8.3.9 asks for a change at
least every 90 days where a password is the only factor), so an organization can turn it on for itself.

A super admin sets it in the console (**Organizations**, edit, **Passwords and lockout**):

- **Passwords expire after (days)**: 1 to 3650; empty for never. In the API, `settings.password_max_age_days` (0:
  never).
- **Not when a second factor is used**: a sign-in that also gives an authenticator code, a passkey or an emailed
  code is not held up by an expired password (`settings.password_max_age_skip_mfa`). It matches PCI DSS, which asks for
  the change only where the password is the only factor.

A password's age counts from when it was last set, or from when expiry was switched on, whichever is later
(`settings.password_max_age_since`, kept by the server). Switching it on therefore does not expire every old password
that day: everyone gets the full period. Changing the number of days while it stays on keeps that date; switching it
off and on again starts it afresh.

The organization's overview shows the setting, and a user's page in the console shows when their password expires.
On their account page, users see when their password expires, with a warning in the last 14 days, and can change it
there before it does.

## Asking for a new password

On a user's page in the console, **Ask for a new password** (only for a user with a password, and never your own).
In the API, `PATCH /api/orgs/{org}/users/{id}` with `{"password_must_change": true}`; `false` stops asking. It can
also be set when creating a user with an imported password hash, so imported users choose a new password when they
first sign in.

Asking does not sign the user out. If the password may be known to someone else, also use **Sign out everywhere**, or
**Remove password** to stop the password working at once.

Setting a password clears the request: the user changing it on their account page, at sign-in, through a reset link or
an invitation. So does removing the password.

## What the user sees

After the password, and after the second factor where there is one, the sign-in asks for a new password before it
goes on, with the reason: the password has expired, or an administrator asked for a new one. The second factor comes
first, so whoever has only the password cannot choose the new one.

The new password follows the organization's rules (its shortest length, and the checks for common and easily guessed
passwords) and cannot be the one just used. Saving it ends every other session of the account, then signs the user
in. The step lasts 10 minutes; after that, or if the account changed meanwhile, the user starts the sign-in again.

## Audit

- `login.password_change_due`: a sign-in was held for a new password, with the `reason` (`required` or `expired`).
- `user.password`: the new password was set, by the user.
- `user.update` with `changed.password_must_change`: someone asked for a new password, or stopped asking.
- `org.update` with `changed.settings.password_max_age_days`: the organization's expiry changed.
