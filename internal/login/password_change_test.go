package login_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/service"
)

const newUserPassword = "tangerine-lighthouse-quarrel"

// askNewPassword sets the user's request for a new password as an administrator would.
func (e *env) askNewPassword(t *testing.T, u *model.User, on bool) {
	t.Helper()
	if _, err := e.Svc.UpdateUser(context.Background(), service.System, u.ID, service.UserInput{PasswordMustChange: &on}); err != nil {
		t.Fatal(err)
	}
}

// agePassword makes u's password, and the organization's expiry, start days ago.
func (e *env) agePassword(t *testing.T, org *model.Org, u *model.User, days int) {
	t.Helper()
	ctx := context.Background()
	then := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	o, err := e.Svc.Orgs.Get(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	o.Settings.PasswordMaxAgeSince = &then
	if err := e.Svc.Orgs.Update(ctx, o); err != nil {
		t.Fatal(err)
	}
	e.Svc.InvalidateOrgs()
	fresh, err := e.Svc.Users.Get(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	fresh.PasswordChangedAt = &then
	if err := e.Svc.Users.Update(ctx, fresh); err != nil {
		t.Fatal(err)
	}
}

// A password sign-in of a user asked for a new password stops at the new_password step: no session until a new one,
// held to the organization's rules and not the one just used, is set. Setting it clears the request, ends the
// account's other sessions and signs the browser in; the next sign-in with it goes straight through.
func TestMustChangePasswordAtSignIn(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "acme", nil)
	alice := e.user(t, org, "alice", model.RoleUser)
	other := e.signedIn(t, alice) // a session from before, perhaps whoever else knows the password
	e.askNewPassword(t, alice, true)

	b := e.browser(t)
	res, out := b.login("acme", "alice", userPassword)
	wantStatus(t, res, out, 200)
	if str(out, "step") != "new_password" || str(out, "reason") != "required" || str(out, "ticket") == "" || b.hasSession() {
		t.Fatalf("sign-in with a password to change: %v (session %v)", out, b.hasSession())
	}
	if n := len(e.audits(t, "login.password_change_due")); n != 1 {
		t.Fatalf("login.password_change_due audits: %d", n)
	}
	ticket := str(out, "ticket")
	np := func(pw string) (int, map[string]any) {
		res, out := b.post("/o/acme/api-internal/login/new-password", map[string]any{"ticket": ticket, "password": pw})
		return res.StatusCode, out
	}
	if st, out := np("short"); st != 422 || str(out, "field") != "password" {
		t.Fatalf("too short: %d %v", st, out)
	}
	if st, out := np(userPassword); st != 422 || str(out, "field") != "password" {
		t.Fatalf("the same password: %d %v", st, out)
	}
	if b.hasSession() {
		t.Fatal("a session before the new password was set")
	}
	st, out := np(newUserPassword)
	if st != 200 || str(out, "next") == "" || !b.hasSession() {
		t.Fatalf("new password: %d %v", st, out)
	}
	u, err := e.Svc.Users.Get(context.Background(), alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordMustChange || u.PasswordChangedAt == nil || !u.PasswordChangedAt.After(alice.PasswordChangedAt.Add(-time.Second)) {
		t.Fatalf("after the change: must change %v, changed %v", u.PasswordMustChange, u.PasswordChangedAt)
	}
	if ok, _ := e.Svc.VerifyPassword(context.Background(), org.ID, u, newUserPassword); !ok {
		t.Fatal("the new password does not verify")
	}
	// the earlier session ended; this browser's is the account's only one
	if s, err := e.Svc.Sessions.Get(context.Background(), other.sessionID()); err == nil && u.SessionHolds(s.Epoch) {
		t.Fatal("the session from before the change still counts")
	}
	if res, _ := b.get("/account"); res.StatusCode != 200 {
		t.Fatalf("account after the change: %d", res.StatusCode)
	}
	// the ticket worked once
	if st, out := np(newUserPassword + "x"); st != 401 {
		t.Fatalf("ticket used again: %d %v", st, out)
	}
	// the next sign-in goes straight through
	b2 := e.browser(t)
	res, out = b2.login("acme", "alice", newUserPassword)
	if res.StatusCode != 200 || str(out, "next") == "" || !b2.hasSession() {
		t.Fatalf("next sign-in: %d %v", res.StatusCode, out)
	}
}

// A sign-in with no password (a passkey on its own) is not held up by the request; the request stays for the next
// sign-in with the password. The new_password step comes after the second factor.
func TestMustChangePasswordOnlyForPasswordSignIns(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "acme", nil)
	pat := e.user(t, org, "pat", model.RoleUser)
	signed := e.signedIn(t, pat)
	signed.registerPasskey("Laptop")
	e.askNewPassword(t, pat, true)

	b := e.browser(t)
	b.auth = signed.auth
	status, out := b.passkeyLogin(map[string]any{"org": "acme"})
	if status != 200 || str(out, "next") == "" || !b.hasSession() {
		t.Fatalf("passkey sign-in with a password to change: %d %v", status, out)
	}

	// With an authenticator app: the code first, then the new password.
	sam := e.user(t, org, "sam", model.RoleUser)
	secret := e.giveTOTP(t, sam)
	e.askNewPassword(t, sam, true)
	b2 := e.browser(t)
	res, out := b2.login("acme", "sam", userPassword)
	if res.StatusCode != 200 || str(out, "step") != "totp" {
		t.Fatalf("password step: %d %v", res.StatusCode, out)
	}
	res, out = b2.post("/o/acme/api-internal/login/totp", map[string]any{"ticket": str(out, "ticket"), "code": totpAt(secret, time.Now())})
	if res.StatusCode != 200 || str(out, "step") != "new_password" || b2.hasSession() {
		t.Fatalf("after the code: %d %v", res.StatusCode, out)
	}
	res, out = b2.post("/o/acme/api-internal/login/new-password", map[string]any{"ticket": str(out, "ticket"), "password": newUserPassword})
	if res.StatusCode != 200 || !b2.hasSession() {
		t.Fatalf("new password: %d %v", res.StatusCode, out)
	}
	sess, _ := e.Svc.Sessions.Get(context.Background(), b2.sessionID())
	if sess == nil || len(sess.AMR) < 3 || sess.AMR[0] != "pwd" || sess.AMR[1] != "otp" {
		t.Fatalf("session amr after the step: %+v", sess)
	}
}

// Only someone who manages the user asks, and only of an account with a password; never of yourself.
func TestMustChangePasswordWhoMay(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "acme", nil)
	ctx := context.Background()
	alice := e.user(t, org, "alice", model.RoleUser)
	if err := e.Svc.RemovePassword(ctx, service.System, alice.ID); err != nil {
		t.Fatal(err)
	}
	on := true
	_, err := e.Svc.UpdateUser(ctx, service.System, alice.ID, service.UserInput{PasswordMustChange: &on})
	var fe *service.FieldError
	if !errors.As(err, &fe) || fe.Field != "password_must_change" {
		t.Fatalf("asked of an account without a password: %v", err)
	}
	bob := e.user(t, org, "bob", model.RoleUser)
	_, err = e.Svc.UpdateUser(service.SelfService(ctx), service.ActorForUser(bob, ""), bob.ID, service.UserInput{PasswordMustChange: &on})
	if !errors.As(err, &fe) || fe.Field != "password_must_change" {
		t.Fatalf("asked of yourself: %v", err)
	}
	// an administrator may, and it is audited as a change of the user
	admin := e.user(t, org, "ada", model.RoleAdmin)
	if _, err := e.Svc.UpdateUser(ctx, service.ActorForUser(admin, ""), bob.ID, service.UserInput{PasswordMustChange: &on}); err != nil {
		t.Fatalf("an administrator asks: %v", err)
	}
	found := false
	for _, a := range e.audits(t, "user.update") {
		if a.Detail["changed.password_must_change"] != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("no audited change of password_must_change")
	}
}

// Passwords of an organization with password_max_age_days expire that many days after they were set, counted from
// when expiry was switched on at the earliest; a sign-in with an expired one must choose a new one, unless the
// organization spares sign-ins with a second factor and this one used one.
func TestPasswordExpiry(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "acme", nil)
	alice := e.user(t, org, "alice", model.RoleUser)

	// switched on now: an old password does not expire today
	old := time.Now().Add(-400 * 24 * time.Hour)
	u, _ := e.Svc.Users.Get(context.Background(), alice.ID)
	u.PasswordChangedAt = &old
	if err := e.Svc.Users.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	e.setSettings(t, org, func(s *model.OrgSettings) { s.PasswordMaxAgeDays = 30 })
	o, _ := e.Svc.Orgs.Get(context.Background(), org.ID)
	if o.Settings.PasswordMaxAgeSince == nil || time.Since(*o.Settings.PasswordMaxAgeSince) > time.Minute {
		t.Fatalf("password_max_age_since %v", o.Settings.PasswordMaxAgeSince)
	}
	b := e.browser(t)
	if res, out := b.login("acme", "alice", userPassword); res.StatusCode != 200 || str(out, "next") == "" {
		t.Fatalf("sign-in just after expiry was switched on: %d %v", res.StatusCode, out)
	}
	// changing the number of days keeps the date; the request's value is never taken
	since := *o.Settings.PasswordMaxAgeSince
	e.setSettings(t, o, func(s *model.OrgSettings) {
		s.PasswordMaxAgeDays = 60
		far := time.Now().Add(time.Hour * 24 * 365)
		s.PasswordMaxAgeSince = &far
	})
	o, _ = e.Svc.Orgs.Get(context.Background(), org.ID)
	if o.Settings.PasswordMaxAgeSince == nil || !o.Settings.PasswordMaxAgeSince.Equal(since) {
		t.Fatalf("since moved: %v, want %v", o.Settings.PasswordMaxAgeSince, since)
	}

	// 61 days on: expired
	e.agePassword(t, o, alice, 61)
	b = e.browser(t)
	res, out := b.login("acme", "alice", userPassword)
	if res.StatusCode != 200 || str(out, "step") != "new_password" || str(out, "reason") != "expired" || b.hasSession() {
		t.Fatalf("expired password: %d %v", res.StatusCode, out)
	}
	res, out = b.post("/o/acme/api-internal/login/new-password", map[string]any{"ticket": str(out, "ticket"), "password": newUserPassword})
	if res.StatusCode != 200 || !b.hasSession() {
		t.Fatalf("new password: %d %v", res.StatusCode, out)
	}
	if res, out := e.browser(t).login("acme", "alice", newUserPassword); res.StatusCode != 200 || str(out, "next") == "" {
		t.Fatalf("sign-in with the new password: %d %v", res.StatusCode, out)
	}

	// sparing sign-ins with a second factor
	sam := e.user(t, org, "sam", model.RoleUser)
	secret := e.giveTOTP(t, sam)
	e.setSettings(t, o, func(s *model.OrgSettings) { s.PasswordMaxAgeSkipMFA = true })
	o, _ = e.Svc.Orgs.Get(context.Background(), org.ID)
	e.agePassword(t, o, sam, 61)
	b = e.browser(t)
	res, out = b.login("acme", "sam", userPassword)
	if str(out, "step") != "totp" {
		t.Fatalf("password step: %d %v", res.StatusCode, out)
	}
	res, out = b.post("/o/acme/api-internal/login/totp", map[string]any{"ticket": str(out, "ticket"), "code": totpAt(secret, time.Now())})
	if res.StatusCode != 200 || str(out, "next") == "" || !b.hasSession() {
		t.Fatalf("expired password with a second factor, spared: %d %v", res.StatusCode, out)
	}

	// switched off: nothing expires, and the date is cleared
	e.setSettings(t, o, func(s *model.OrgSettings) { s.PasswordMaxAgeDays = 0 })
	o, _ = e.Svc.Orgs.Get(context.Background(), org.ID)
	if o.Settings.PasswordMaxAgeSince != nil || o.Settings.PasswordMaxAgeSkipMFA {
		t.Fatalf("after switching off: %+v", o.Settings)
	}
}

// The organization's settings refuse an expiry out of bounds.
func TestPasswordExpiryBounds(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "acme", nil)
	for _, days := range []int{-1, model.MaxPasswordMaxAge + 1} {
		s := org.Settings
		s.PasswordMaxAgeDays = days
		_, err := e.Svc.UpdateOrg(context.Background(), service.System, org.ID, service.OrgInput{Settings: &s})
		var fe *service.FieldError
		if !errors.As(err, &fe) || fe.Field != "password_max_age_days" {
			t.Errorf("%d days: %v", days, err)
		}
	}
}

// The sign-in page carries the new-password step, with the organization's shortest password.
func TestNewPasswordStepMarkup(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "acme", func(s *model.OrgSettings) { s.PasswordMinLength = 20 })
	_, body := e.browser(t).get("/o/acme/login")
	for _, want := range []string{`id="f-npassword"`, `autocomplete="new-password"`, `x-show="isNewPassword"`, `At least 20 characters. Not the one you just used.`} {
		if !strings.Contains(body, want) {
			t.Errorf("sign-in page lacks %s", want)
		}
	}
	// an invitation never asks for it: its page has no such field
	_, page := e.invitee(t, org, "ivy")
	res, body := e.browser(t).get(page)
	if res.StatusCode != 200 || strings.Contains(body, `id="f-npassword"`) {
		t.Fatalf("invitation page: %d", res.StatusCode)
	}
}
