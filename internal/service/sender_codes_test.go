package service_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/service"
)

// senderWorld: the primary organization (with bea, who may make codes as a member of Sales) and an organization acme
// where everyone may (ann); cid of acme and dan of the primary organization may not.
type senderWorld struct {
	*verifyWorld
	acme          *model.Org
	sales         *model.Group
	bea, dan, ann *model.User
}

func newSenderWorld(t *testing.T) *senderWorld {
	t.Helper()
	vw := newVerifyWorld(t)
	w := &senderWorld{verifyWorld: vw, acme: vw.org("acme")}
	w.bea = w.user(w.vendor.ID, "bea", model.RoleUser)
	w.dan = w.user(w.vendor.ID, "dan", model.RoleUser)
	w.ann = w.user(w.acme.ID, "ann", model.RoleUser)
	var err error
	if w.sales, err = w.svc.CreateGroupWithMembers(w.ctx, service.System, w.vendor.ID, service.GroupInput{DisplayName: ptr("Sales")},
		[]string{w.bea.ID}); err != nil {
		t.Fatal(err)
	}
	w.settings(t, w.vendor, func(s *model.OrgSettings) {
		s.SenderCodes, s.SenderCodeGroups = model.APITokensGroups, []string{w.sales.ID}
	})
	w.settings(t, w.acme, func(s *model.OrgSettings) { s.SenderCodes = model.APITokensEveryone })
	return w
}

// The whole of it: bea makes a code for a recipient, who checks it once (verified, with who and why), then a second
// time (it says when it was used); a wrong code, another recipient or another sender does not verify.
func TestSenderCodes(t *testing.T) {
	w := newSenderWorld(t)
	ctx := w.ctx
	if ok, err := w.svc.SenderCodesAllowed(ctx, w.bea); err != nil || !ok {
		t.Fatalf("bea, in Sales, may not make codes: %v", err)
	}
	if ok, _ := w.svc.SenderCodesAllowed(ctx, w.dan); ok {
		t.Fatal("dan, outside the chosen groups, may make codes")
	}
	if _, _, err := w.svc.MakeSenderCode(ctx, actor(w.dan), service.SenderCodeInput{Recipient: "x@example.org"}); !errors.Is(err, service.ErrForbidden) {
		t.Fatalf("dan made a code: %v", err)
	}

	c, code, err := w.svc.MakeSenderCode(ctx, actor(w.bea), service.SenderCodeInput{Recipient: "Pat@Example.ORG", Note: " Invoice 4471 "})
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 7 || code[3] != '-' || c.Recipient != "pat@example.org" || c.Note != "Invoice 4471" || c.State != model.SenderCodeLive {
		t.Fatalf("code %q, record %+v", code, c.SenderCode)
	}
	if d := time.Until(c.Expires); d < 71*time.Hour || d > 73*time.Hour {
		t.Fatalf("a code works for the server's 3 days, not %v", d)
	}
	if strings.Contains(c.CodeKey, strings.ReplaceAll(code, "-", "")) {
		t.Fatal("the record holds the code")
	}

	// wrong: another code, another recipient, another sender; and a code that is not one
	notIt := []struct{ sender, recipient, code string }{
		{"bea@example.com", "pat@example.org", flip(code)},
		{"bea@example.com", "kim@example.org", code},
		{"dan@example.com", "pat@example.org", code},
	}
	for _, n := range notIt {
		if _, err := w.svc.CheckSenderCode(ctx, n.sender, n.recipient, n.code); !errors.Is(err, service.ErrNotFound) {
			t.Fatalf("%+v verified: %v", n, err)
		}
	}
	if _, err := w.svc.CheckSenderCode(ctx, "bea@example.com", "pat@example.org", "abc"); fieldOf(err) != "code" {
		t.Fatalf("a short code: %v", err)
	}
	// typed loosely: lower case, no dash, O for 0 and I or L for 1, addresses in any case
	loose := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	loose = strings.NewReplacer("0", "o", "1", "l").Replace(loose)
	res, err := w.svc.CheckSenderCode(ctx, "BEA@example.com", " pat@example.org", loose)
	if err != nil || !res.Verified || res.SenderName != w.bea.FullName() || res.SenderEmail != "bea@example.com" || res.Note != "Invoice 4471" ||
		res.SenderOrgName != w.vendor.DisplayName {
		t.Fatalf("check: %v %+v", err, res)
	}
	// once only: checked again it says when it was
	res, err = w.svc.CheckSenderCode(ctx, "bea@example.com", "pat@example.org", code)
	if err != nil || res.Verified || res.UsedAt.IsZero() || res.Note != "" {
		t.Fatalf("second check: %v %+v", err, res)
	}
	l, err := w.svc.MySenderCodes(ctx, actor(w.bea))
	if err != nil || len(l) != 1 || l[0].State != model.SenderCodeUsed {
		t.Fatalf("bea's codes: %v %+v", err, l)
	}
	if _, err := w.svc.RevokeSenderCode(ctx, actor(w.bea), c.ID); fieldOf(err) != "state" {
		t.Fatalf("revoking a used code: %v", err)
	}
}

// flip changes the first character of code to another, keeping its form.
func flip(code string) string {
	b := []byte(code)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

// A code of any organization verifies (the answer names it); a revoked one, and one that ran out, do not verify; housekeeping removes codes that ran out; only the sender sees or revokes their codes.
func TestSenderCodesLifecycle(t *testing.T) {
	w := newSenderWorld(t)
	ctx := w.ctx
	w.settings(t, w.acme, func(s *model.OrgSettings) { s.SenderCodeDays = 1 })
	c, code, err := w.svc.MakeSenderCode(ctx, actor(w.ann), service.SenderCodeInput{Recipient: "lee@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(c.Expires); d > 25*time.Hour {
		t.Fatalf("acme's codes work 1 day, not %v", d)
	}
	if _, err := w.svc.RevokeSenderCode(ctx, actor(w.bea), c.ID); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("bea revoked ann's code: %v", err)
	}
	if l, _ := w.svc.MySenderCodes(ctx, actor(w.bea)); len(l) != 0 {
		t.Fatalf("bea sees others' codes: %+v", l)
	}
	if v, err := w.svc.RevokeSenderCode(ctx, actor(w.ann), c.ID); err != nil || v.State != model.SenderCodeRevoked {
		t.Fatalf("revoke: %v %+v", err, v)
	}
	if _, err := w.svc.CheckSenderCode(ctx, "ann@example.com", "lee@example.net", code); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("a revoked code verified: %v", err)
	}

	// another, naming acme; then one that ran out
	_, code2, err := w.svc.MakeSenderCode(ctx, actor(w.ann), service.SenderCodeInput{Recipient: "lee@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := w.svc.CheckSenderCode(ctx, "ann@example.com", "lee@example.net", code2); err != nil || !res.Verified || res.SenderOrgName != w.acme.DisplayName {
		t.Fatalf("acme's code: %v %+v", err, res)
	}
	c3, code3, err := w.svc.MakeSenderCode(ctx, actor(w.ann), service.SenderCodeInput{Recipient: "lee@example.net"})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := w.svc.SenderCodes.Get(ctx, c3.ID)
	rec.Expires = time.Now().Add(-time.Minute)
	if err := w.svc.SenderCodes.Update(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.CheckSenderCode(ctx, "ann@example.com", "lee@example.net", code3); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("a code that ran out verified: %v", err)
	}
	n, err := w.svc.ExpireSenderCodes(ctx)
	if err != nil || n != 1 {
		t.Fatalf("housekeeping removed %d: %v", n, err)
	}
	if l, _ := w.svc.MySenderCodes(ctx, actor(w.ann)); len(l) != 2 {
		t.Fatalf("ann's codes after housekeeping: %+v", l)
	}
}

// What a code is made for: an address, never the sender's own, with a short note.
func TestSenderCodeInput(t *testing.T) {
	w := newSenderWorld(t)
	for _, c := range []struct {
		in    service.SenderCodeInput
		field string
	}{
		{service.SenderCodeInput{Recipient: ""}, "recipient"},
		{service.SenderCodeInput{Recipient: "not an address"}, "recipient"},
		{service.SenderCodeInput{Recipient: "ANN@example.com"}, "recipient"},
		{service.SenderCodeInput{Recipient: "x@example.org", Note: strings.Repeat("n", 201)}, "note"},
	} {
		if _, _, err := w.svc.MakeSenderCode(w.ctx, actor(w.ann), c.in); fieldOf(err) != c.field {
			t.Errorf("%+v: %v", c.in, err)
		}
	}
}

// The organization's settings: who may (with groups of its own for the groups mode only), and how long codes work.
func TestSenderCodeSettings(t *testing.T) {
	w := newSenderWorld(t)
	for _, c := range []struct {
		change func(*model.OrgSettings)
		field  string
	}{
		{func(s *model.OrgSettings) { s.SenderCodes, s.SenderCodeGroups = "maybe", nil }, "sender_codes"},
		{func(s *model.OrgSettings) { s.SenderCodes, s.SenderCodeGroups = model.APITokensGroups, nil }, "sender_code_groups"},
		{func(s *model.OrgSettings) {
			s.SenderCodes, s.SenderCodeGroups = model.APITokensEveryone, []string{w.sales.ID}
		}, "sender_code_groups"},
		{func(s *model.OrgSettings) {
			s.SenderCodes, s.SenderCodeGroups = model.APITokensGroups, []string{w.sales.ID}
		}, "sender_code_groups"}, // another organization's group
		{func(s *model.OrgSettings) { s.SenderCodeDays = 31 }, "sender_code_days"},
		{func(s *model.OrgSettings) { s.SenderCodeDays = -1 }, "sender_code_days"},
	} {
		if err := w.settings(t, w.acme, c.change); fieldOf(err) != c.field {
			t.Errorf("want %s refused: %v", c.field, err)
		}
	}
	if err := w.settings(t, w.acme, func(s *model.OrgSettings) { s.SenderCodes, s.SenderCodeDays = model.APITokensOff, 30 }); err != nil {
		t.Fatal(err)
	}
	if ok, _ := w.svc.SenderCodesAllowed(w.ctx, w.ann); ok {
		t.Fatal("ann may make codes with sender codes off")
	}
}

// Address suggestions: the person's own recipients always; their organization's people only with SenderSuggest on
// (not other organizations' people); nothing for one character; refused where no codes are.
func TestSenderAddresses(t *testing.T) {
	w := newSenderWorld(t)
	ctx := w.ctx
	emails := func(l []service.SenderAddress) string {
		var s []string
		for _, a := range l {
			s = append(s, a.Email)
		}
		return strings.Join(s, ",")
	}
	w.user(w.acme.ID, "annabel", model.RoleUser)
	w.user(w.vendor.ID, "annvendor", model.RoleUser)
	if _, _, err := w.svc.MakeSenderCode(ctx, actor(w.ann), service.SenderCodeInput{Recipient: "Annie@Elsewhere.org"}); err != nil {
		t.Fatal(err)
	}
	l, err := w.svc.SenderAddresses(ctx, actor(w.ann), "ann", 8)
	if err != nil || emails(l) != "annie@elsewhere.org" {
		t.Fatalf("suggestions off: only her own recipient: %q %v", emails(l), err)
	}
	if l, _ := w.svc.SenderAddresses(ctx, actor(w.ann), "a", 8); len(l) != 0 {
		t.Fatalf("one character: %q", emails(l))
	}
	w.settings(t, w.acme, func(s *model.OrgSettings) { s.SenderSuggest = true })
	l, err = w.svc.SenderAddresses(ctx, actor(w.ann), "ANN", 8)
	got := emails(l)
	if err != nil || !strings.HasPrefix(got, "annie@elsewhere.org,") || !strings.Contains(got, "annabel@example.com") ||
		!strings.Contains(got, "ann@example.com") || strings.Contains(got, "annvendor") {
		t.Fatalf("suggestions on: %q %v", got, err)
	}
	if l, _ := w.svc.SenderAddresses(ctx, actor(w.ann), "ann", 2); len(l) != 2 {
		t.Fatalf("limit 2: %q", emails(l))
	}
	// dan makes no codes, but his organization has them on: the page, and its suggestions, are his too
	if _, err := w.svc.SenderAddresses(ctx, actor(w.dan), "be", 8); err != nil {
		t.Fatalf("dan, whose organization has codes, may look up: %v", err)
	}
	w.settings(t, w.acme, func(s *model.OrgSettings) { s.SenderCodes = model.APITokensOff })
	w.settings(t, w.vendor, func(s *model.OrgSettings) { s.SenderCodes, s.SenderCodeGroups = model.APITokensOff, nil })
	if _, err := w.svc.SenderAddresses(ctx, actor(w.ann), "ann", 8); !errors.Is(err, service.ErrForbidden) {
		t.Fatalf("no codes anywhere: %v", err)
	}
}
