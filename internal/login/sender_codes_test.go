package login_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/paularlott/quisora/internal/model"
)

// The sender's page and the public check: ann (whose organization lets everyone) sees Sender codes in her menu, makes
// a code once she has confirmed it is her, and the recipient checks it on the server's Verify a sender page (linked
// from the sign-in page), signed out: verified once, then "checked already"; both audited. Someone not allowed sees no menu item and is
// refused.
func TestSenderCodesPages(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "sendco", func(s *model.OrgSettings) { s.SenderCodes = model.APITokensEveryone })
	ann := e.user(t, org, "ann", model.RoleUser)
	b := e.signedIn(t, ann)
	if _, body := b.get("/account"); !strings.Contains(body, "/account/sender-codes") {
		t.Fatal("no Sender codes in ann's menu")
	}
	if res, body := b.get("/account/sender-codes"); res.StatusCode != 200 || !strings.Contains(body, "Verify a sender") {
		t.Fatalf("the page: %d %.300s", res.StatusCode, body)
	}
	makeCode := func() map[string]any {
		res, out := b.post("/api-internal/account/sender-codes", map[string]any{"recipient": "pat@example.org", "note": "Invoice 4471"})
		wantStatus(t, res, out, 201)
		return out
	}
	res, out := b.post("/api-internal/account/sender-codes", map[string]any{"recipient": "pat@example.org"})
	if res.StatusCode != 403 || str(out, "field") != "reauth" {
		t.Fatalf("made without confirming it is her: %d %v", res.StatusCode, out)
	}
	b.fresh()
	out = makeCode()
	code := str(out, "code")
	if len(code) != 7 || out["verify_url"] != nil {
		t.Fatalf("made: %v", out)
	}

	// the recipient, signed out
	r := e.browserAt(t, org)
	if _, body := r.get("/o/sendco/login"); !strings.Contains(body, `href="/verify"`) {
		t.Fatal("the sign-in page does not link to Verify a sender")
	}
	if res, body := r.getAbs("/verify"); res.StatusCode != 200 || !strings.Contains(body, "Verify a sender") {
		t.Fatalf("the public page: %d", res.StatusCode)
	}
	check := func(sender, code string) map[string]any {
		res, out := r.postRoot("/api-internal/verify-sender", map[string]any{"sender": sender, "recipient": "pat@example.org", "code": code}, true)
		wantStatus(t, res, out, 200)
		return out
	}
	if out := check("ann@example.com", code); out["verified"] != true || str(out, "sender_name") == "" || str(out, "note") != "Invoice 4471" {
		t.Fatalf("check: %v", out)
	}
	if out := check("ann@example.com", code); out["verified"] != false || str(out, "used_at") == "" {
		t.Fatalf("second check: %v", out)
	}
	if len(e.audits(t, "sender_code.create")) != 1 || len(e.audits(t, "sender_code.check")) != 1 || len(e.audits(t, "sender_code.recheck")) != 1 {
		t.Fatal("the code's making and checks are not audited")
	}
	// without the page's CSRF token, or with a body that is not what it takes: refused
	if res, _ := r.postRoot("/api-internal/verify-sender", map[string]any{"sender": "ann@example.com", "recipient": "pat@example.org", "code": code}, false); res.StatusCode != 403 {
		t.Fatalf("without CSRF: %d", res.StatusCode)
	}
	if res, _ := r.postRoot("/api-internal/verify-sender", map[string]any{"unknown_field": 1}, true); res.StatusCode != 400 {
		t.Fatalf("an unknown field: %d", res.StatusCode)
	}
	if out := check("someone@example.com", code); out["verified"] != false || str(out, "used_at") != "" || str(out, "sender_name") != "" {
		t.Fatalf("another sender: %v", out)
	}

	// someone whose organization does not let them
	other := e.org(t, "nosend", nil)
	bob := e.user(t, other, "bob", model.RoleUser)
	bb := e.signedIn(t, bob)
	if _, body := bb.get("/account"); strings.Contains(body, "/account/sender-codes") {
		t.Fatal("Sender codes, or Verify a sender, in the menu of someone whose organization (and the primary one) has no codes")
	}
	if _, body := e.browserAt(t, other).get("/login"); strings.Contains(body, `href="/verify"`) {
		t.Fatal("Verify a sender on the sign-in page of an organization with no codes")
	}
	// once the primary organization has codes on, its codes may be sent to anyone: every page shows the way to check
	if res, _ := bb.get("/account/sender-codes"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("Sender codes page with no codes anywhere: %d", res.StatusCode)
	}
	e.setSettings(t, e.Primary, func(s *model.OrgSettings) { s.SenderCodes = model.APITokensEveryone })
	if _, body := bb.get("/account"); !strings.Contains(body, "/account/sender-codes") {
		t.Fatal("no Verify a sender in the menu with the primary organization's codes on")
	}
	// signed in, /verify goes to the account's own page, which fills in their address; a check there is theirs
	if res, _ := bb.getAbs("/verify"); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/o/"+other.ID+"/account/sender-codes" {
		t.Fatalf("/verify signed in: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Sender codes for bob checks codes only: his organization does not let him make them
	if _, body := bb.get("/account/sender-codes"); !strings.Contains(body, `data-me="bob@`) || strings.Contains(body, "Make a code") {
		t.Fatal("bob's Sender codes page: no check form with his address, or a make form")
	}
	bb.fresh()
	if res, out := bb.post("/api-internal/account/verify-sender", map[string]any{"sender": "ann@example.com", "recipient": "team@example.org", "code": "AAA-AAA"}); res.StatusCode != 200 || out["verified"] != false {
		t.Fatalf("a check from the account page: %d %v", res.StatusCode, out)
	}
	bb.fresh()
	if res, out := bb.post("/api-internal/account/sender-codes", map[string]any{"recipient": "pat@example.org"}); res.StatusCode != 403 {
		t.Fatalf("bob made a code: %d %v", res.StatusCode, out)
	}
}

// Wrong checks are limited for a sender and recipient: past the limit even the right code is refused for a while.
func TestSenderCodeCheckLimit(t *testing.T) {
	e := newEnv(t, noIPLimit)
	org := e.org(t, "sendlim", func(s *model.OrgSettings) { s.SenderCodes = model.APITokensEveryone })
	ann := e.user(t, org, "ann", model.RoleUser)
	b := e.signedIn(t, ann)
	b.fresh()
	res, out := b.post("/api-internal/account/sender-codes", map[string]any{"recipient": "pat@example.org"})
	wantStatus(t, res, out, 201)
	code := str(out, "code")
	r := e.browserAt(t, org)
	for i := range 5 {
		res, out := r.postRoot("/api-internal/verify-sender", map[string]any{"sender": "ann@example.com", "recipient": "pat@example.org", "code": "AAA-AA" + string(rune('A'+i))}, true)
		if res.StatusCode != 200 || out["verified"] != false {
			t.Fatalf("wrong code %d: %d %v", i, res.StatusCode, out)
		}
	}
	res, out = r.postRoot("/api-internal/verify-sender", map[string]any{"sender": "ann@example.com", "recipient": "pat@example.org", "code": code}, true)
	if res.StatusCode != 429 {
		t.Fatalf("past the limit: %d %v", res.StatusCode, out)
	}
}
