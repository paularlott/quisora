package login

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/secure"
	"github.com/paularlott/quisora/internal/service"
	"github.com/paularlott/quisora/internal/web"
)

// A sign-in with a password that must change first (service.PasswordChangeDue: someone who manages the user asked
// for it, or the organization's passwords expire and this one has) stops before its session at the "new_password"
// step: the browser gets a ticket and the reason, and the session is made only once a new password is set
// (newPassword). The step comes after the second factor, so whoever holds the password alone never chooses the new
// one. A sign-in that used no password (a passkey on its own, a sign-in provider) never gets the step.

// finish ends a sign-in whose steps have all succeeded and answers it: the new_password step when the password must
// change first, otherwise the session (completeWith) and where to send the browser.
func (m *Module) finish(w http.ResponseWriter, r *http.Request, u *model.User, org *model.Org, opt web.SessionOptions, next string) {
	if why := service.PasswordChangeDue(org, u, opt.AMR, time.Now()); why != "" {
		t := ticket{Step: "new_password", Next: next, AMR: opt.AMR, Passkey: opt.Passkey, Provider: opt.Provider,
			UpstreamAMR: opt.UpstreamAMR, Upstream: opt.Upstream, Sources: opt.Sources}
		if err := m.bind(r.Context(), &t, u); err != nil {
			m.internalError(w, r, "ticket", err)
			return
		}
		id, err := m.putTicket(r, &t, enrolTTL, 0)
		if err != nil {
			m.internalError(w, r, "ticket", err)
			return
		}
		m.audit(r, "login.password_change_due", org, u, u.Username, map[string]string{"reason": why})
		web.WriteJSON(w, http.StatusOK, stepResp{Step: t.Step, Ticket: id, Reason: why})
		return
	}
	dest, err := m.completeWith(w, r, u, org, opt, next)
	if err != nil {
		m.internalError(w, r, "create session", err)
		return
	}
	web.WriteJSON(w, http.StatusOK, stepResp{Next: dest})
}

type newPasswordReq struct {
	Ticket   string `json:"ticket"`
	Password string `json:"password"`
}

// newPassword handles POST /o/{org}/api-internal/login/new-password: {ticket, password} -> {next}. The new password
// is held to the organization's rules (service.CheckPassword) and must not be the one just used. Setting it clears
// the request to change it (model.User.PasswordMustChange) and starts its age again; every session the account had
// ends (whoever else knew the old password may hold one), and then this sign-in's session is made.
func (m *Module) newPassword(w http.ResponseWriter, r *http.Request) {
	if !m.anonOK(w, r) {
		return
	}
	var in newPasswordReq
	if !decode(w, r, &in) {
		return
	}
	t, u, org, ok := m.step(w, r, in.Ticket, "new_password")
	if !ok {
		return
	}
	ctx := r.Context()
	if in.Password == "" {
		writeErr(w, http.StatusUnprocessableEntity, "Enter a new password.", "password")
		return
	}
	if err := m.s.Svc.CheckPassword(ctx, u, in.Password); err != nil {
		var fe *service.FieldError
		if errors.As(err, &fe) {
			writeErr(w, http.StatusUnprocessableEntity, "Your new password "+fe.Msg+".", "password")
			return
		}
		web.WriteError(w, err)
		return
	}
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	same, err := m.s.Svc.VerifyPassword(vctx, org.ID, u, in.Password)
	cancel()
	if errors.Is(err, secure.ErrBusy) {
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusServiceUnavailable, "The server is busy. Please try again in a moment.", "")
		return
	}
	if err != nil {
		m.internalError(w, r, "password verify", err)
		return
	}
	if same {
		writeErr(w, http.StatusUnprocessableEntity, "Choose a password you have not used just now.", "password")
		return
	}
	if err := m.useTicket(ctx, in.Ticket); err != nil {
		ticketFailed(w, err)
		return
	}
	// On the account as the ticket's step read and validated it: a change since (another completion of this sign-in,
	// an administrator) makes the write stale, and the browser starts again.
	_, err = m.s.Svc.UpdateUser(service.SelfService(ctx), service.ActorForUser(u, web.ClientIP(r)), u.ID,
		service.UserInput{Password: &in.Password, IfVersion: u.Version})
	if errors.Is(err, service.ErrStale) {
		writeErr(w, http.StatusConflict, msgChanged, "")
		return
	}
	if err != nil {
		web.WriteError(w, err)
		return
	}
	// UpdateUser leaves the account's own sessions alone (it is the user changing their password): end them here,
	// before this sign-in's is made. The password is changed whatever happens to them.
	if _, err := m.s.Svc.RevokeOtherSessions(ctx, u.ID, ""); err != nil {
		m.s.Log.Warn("password changed at sign-in; not every other session could be ended", "user", u.ID, "error", err)
	}
	fresh, err := m.s.Svc.UserByID(ctx, u.ID) // the new password and session epoch
	if err != nil {
		m.internalError(w, r, "read user", err)
		return
	}
	dest, err := m.completeWith(w, r, fresh, org, web.SessionOptions{AMR: t.AMR, Passkey: t.Passkey, Provider: t.Provider,
		UpstreamAMR: t.UpstreamAMR, Upstream: t.Upstream, Sources: t.Sources}, t.Next)
	if err != nil {
		m.internalError(w, r, "create session", err)
		return
	}
	web.WriteJSON(w, http.StatusOK, stepResp{Next: dest})
}
