package login

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/paularlott/quisora/internal/service"
	"github.com/paularlott/quisora/internal/web"
)

// Sender codes (docs/SENDER-CODES.md): Sender codes, the sender's page in the account menu (make a code for a
// recipient's address, see the live ones, revoke one), and Verify a sender, the server's public page (/verify) linked
// from every organization's sign-in page and the account menu, where the person who got a message enters the sender's address,
// their own and the code. The message names no address to go to: the recipient goes to the sign-in page they already
// know, and the one page checks every organization's codes.

func (m *Module) registerSenderCodes(h func(string, func(http.ResponseWriter, *http.Request, acct))) {
	h("GET /api-internal/account/sender-codes", m.mySenderCodes)
	h("POST /api-internal/account/sender-codes", m.makeSenderCode)
	h("POST /api-internal/account/sender-codes/{id}/revoke", m.revokeSenderCode)
	h("POST /api-internal/account/verify-sender", m.checkSenderSignedIn)
	h("GET /api-internal/account/sender-codes/addresses", m.senderAddresses)
}

// senderAddresses answers GET /api-internal/account/sender-codes/addresses?q=: addresses to suggest as the person
// types (service.SenderAddresses), at most SenderLookupsPerHour an hour.
func (m *Module) senderAddresses(w http.ResponseWriter, r *http.Request, a acct) {
	if ok, err := m.s.SenderLookupAllowed(r.Context(), a.u.ID); err != nil {
		unavailableResponse(w)
		return
	} else if !ok {
		writeErr(w, http.StatusTooManyRequests, "Too many look-ups: type the address in full.", "")
		return
	}
	l, err := m.s.Svc.SenderAddresses(r.Context(), a.actor, r.URL.Query().Get("q"), 8)
	if err != nil {
		m.senderError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, map[string]any{"items": l})
}

// senderCodesPage handles GET /o/{org}/account/sender-codes.
func (m *Module) senderCodesPage(w http.ResponseWriter, r *http.Request) {
	p := m.s.Page(w, r, "Sender codes", "sender-codes", senderCodesData{Days: m.s.Svc.SenderCodeDays(web.Org(r))})
	if !p.CanSenderCodes && !p.VerifySender { // nothing here for them (no codes in their organization nor the primary one)
		http.Redirect(w, r, web.OrgPath(p.User.OrgID, "/account"), http.StatusSeeOther)
		return
	}
	m.s.Render.Render(w, http.StatusOK, "account-sender-codes", p)
}

type senderCodesData struct {
	Days int // how long a code works
}

// verifySenderPage handles GET /verify: the public Verify a sender page, the server's own (no organization's): a code
// of any organization is checked there, and sign-in pages link to it. Someone signed in goes to their Sender codes page.
func (m *Module) verifySenderPage(w http.ResponseWriter, r *http.Request) {
	if u := web.User(r); u != nil {
		http.Redirect(w, r, web.OrgPath(u.OrgID, "/account/sender-codes"), http.StatusSeeOther)
		return
	}
	p := m.s.ServerPage(w, r, "Verify a sender", nil)
	p.CSRF = m.s.AnonCSRF(w, r) // checked before any sign-in (CheckAnonCSRF)
	m.s.Render.Render(w, http.StatusOK, "verify-sender", p)
}

// senderError answers err of a sender code call: a field error, a refusal, or a server error.
func (m *Module) senderError(w http.ResponseWriter, err error) {
	var fe *service.FieldError
	switch {
	case errors.As(err, &fe):
		writeErr(w, http.StatusUnprocessableEntity, fe.Msg, fe.Field)
	case errors.Is(err, service.ErrForbidden):
		writeErr(w, http.StatusForbidden, "You cannot make sender codes.", "")
	case errors.Is(err, service.ErrNotFound):
		writeErr(w, http.StatusNotFound, "There is no such code.", "")
	case errors.Is(err, service.ErrStale):
		writeErr(w, http.StatusConflict, "Something changed meanwhile: try again.", "")
	default:
		web.WriteError(w, err)
	}
}

// mySenderCodes answers GET /api-internal/account/sender-codes: the person's codes, newest first, and how long a
// code works.
func (m *Module) mySenderCodes(w http.ResponseWriter, r *http.Request, a acct) {
	l, err := m.s.Svc.MySenderCodes(r.Context(), a.actor)
	if err != nil {
		m.senderError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, map[string]any{"items": l})
}

// makeSenderCode answers POST /api-internal/account/sender-codes {recipient, note}: the code's record and the code,
// this once. It needs the person to have confirmed it is them just now (needReauth): a code vouches for them.
func (m *Module) makeSenderCode(w http.ResponseWriter, r *http.Request, a acct) {
	var in service.SenderCodeInput
	if !decode(w, r, &in) {
		return
	}
	if !m.needReauth(w, r, a) {
		return
	}
	if ok, err := m.s.SenderMakeAllowed(r.Context(), a.u.ID); err != nil {
		unavailableResponse(w)
		return
	} else if !ok {
		writeErr(w, http.StatusTooManyRequests, "You have made many codes in the last hour: wait a while.", "")
		return
	}
	c, code, err := m.s.Svc.MakeSenderCode(r.Context(), a.actor, in)
	if err != nil {
		m.senderError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusCreated, map[string]any{"sender_code": c, "code": code})
}

// revokeSenderCode answers POST /api-internal/account/sender-codes/{id}/revoke.
func (m *Module) revokeSenderCode(w http.ResponseWriter, r *http.Request, a acct) {
	c, err := m.s.Svc.RevokeSenderCode(r.Context(), a.actor, r.PathValue("id"))
	if err != nil {
		m.senderError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, c)
}

type senderCheckReq struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Code      string `json:"code"`
}

// checkSender answers POST /api-internal/verify-sender {sender, recipient, code}: whether the code verifies
// (service.CheckSenderCode), with who sent it; a code checked before says when it was. Anything else is "not
// verified", told the same way whatever the reason. Wrong checks are counted (SenderCheckTriesLeft).
func (m *Module) checkSender(w http.ResponseWriter, r *http.Request) {
	if !m.anonOK(w, r) {
		return
	}
	var in senderCheckReq
	if !decode(w, r, &in) {
		return
	}
	if !m.rateLimit(w, r, "verify-sender", known{}) {
		return
	}
	m.checkSenderCode(w, r, in, &service.Actor{IP: web.ClientIP(r), Name: auditLogin(strings.ToLower(strings.TrimSpace(in.Recipient)))})
}

// checkSenderSignedIn answers POST /api-internal/account/verify-sender {sender, recipient, code}: checkSender for
// someone signed in, recorded as theirs.
func (m *Module) checkSenderSignedIn(w http.ResponseWriter, r *http.Request, a acct) {
	var in senderCheckReq
	if !decode(w, r, &in) {
		return
	}
	m.checkSenderCode(w, r, in, a.actor)
}

// checkSenderCode checks in for actor: wrong checks counted and limited (SenderCheckTriesLeft), a verified one or a
// second check of a used one recorded.
func (m *Module) checkSenderCode(w http.ResponseWriter, r *http.Request, in senderCheckReq, actor *service.Actor) {
	ctx := r.Context()
	ip := web.RateKeyIP(r)
	if ok, err := m.s.SenderCheckTriesLeft(ctx, ip, in.Sender, in.Recipient); err != nil {
		unavailableResponse(w)
		return
	} else if !ok {
		writeErr(w, http.StatusTooManyRequests, "Too many codes that did not verify: wait an hour, then try again.", "code")
		return
	}
	res, err := m.s.Svc.CheckSenderCode(ctx, in.Sender, in.Recipient, in.Code)
	if errors.Is(err, service.ErrNotFound) {
		m.s.SenderCheckWrong(ctx, ip, in.Sender, in.Recipient)
		web.WriteJSON(w, http.StatusOK, service.SenderCheck{})
		return
	}
	if err != nil {
		m.senderError(w, err)
		return
	}
	action := "sender_code.check"
	if !res.Verified {
		action = "sender_code.recheck" // a code used before, checked again: worth a look
	}
	m.auditSenderCheck(r, res, action, actor)
	web.WriteJSON(w, http.StatusOK, res)
}

// auditSenderCheck records a check of sender code res in its sender's organization, by whoever checked it: someone
// signed in, or someone named by the recipient address they gave and their client address.
func (m *Module) auditSenderCheck(r *http.Request, res *service.SenderCheck, action string, a *service.Actor) {
	detail := map[string]string{"code": res.CodeID, "sender": res.SenderID}
	m.s.Svc.Audit(context.WithoutCancel(r.Context()), a, res.OrgID, action, res.SenderEmail, detail)
}
