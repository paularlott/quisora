package events

import (
	"net/http"
	"slices"
	"strings"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/service"
	"github.com/paularlott/quisora/internal/store"
	"github.com/paularlott/quisora/internal/web"
)

// A person's own stream (GET /o/{org}/api-internal/account/events): anyone signed in, not the staff only, is told of
// changes to the records about them that their account pages follow, and of nothing else:
//   - sender codes: the sender's Sender codes page shows a code checked as soon as it is;
//   - caller verifications: the customer's Verify a call page shows a verification as soon as an agent starts it, and
//     the agent's Verify a caller page the customer's answer as soon as it is given;
//   - access requests: the requester's Request access page shows the decision as soon as it is made, and the
//     Approvals page of each member of the request's approver group a request as soon as it is made, cancelled,
//     decided or ended.
// An event names only the kind: the page fetches what changed through the account API, as the admin console does
// through the management API.

// personal are the kinds sent on people's own streams, never on the console's.
var personal = map[model.Kind]bool{model.KindCallVerification: true, model.KindAccessRequest: true, model.KindSenderCode: true}

// personalTo are the people a record of a personal kind concerns, and the approver group whose members it concerns
// too (an access request's): a verification's customer and the agent who started it (from its index fields), an
// access request's requester (and its approver group, from the record). A deletion carries neither, and concerns
// nobody: nothing a page shows is deleted.
func personalTo(rec *store.Record) (users []string, group string) {
	if rec.Deleted {
		return nil, ""
	}
	if u, _ := rec.Fields["user_id"].(string); u != "" {
		users = append(users, u)
	}
	switch rec.Kind {
	case model.KindCallVerification:
		if day, _ := rec.Fields["agent_day"].(string); day != "" { // "<agent>/<day>"
			if i := strings.LastIndexByte(day, '/'); i > 0 {
				users = append(users, day[:i])
			}
		}
	case model.KindAccessRequest:
		var r model.AccessRequest
		if store.Decode(rec, &r) == nil {
			group = r.Approvers
		}
	}
	return users, group
}

// publishPersonal sends a change of a personal kind to the own streams of the people it concerns.
func (h *Hub) publishPersonal(rec *store.Record) {
	h.mu.Lock()
	idle := len(h.subs) == 0
	h.mu.Unlock()
	if idle { // nobody to tell: no decoding (this runs as replicated writes apply)
		return
	}
	users, group := personalTo(rec)
	if len(users) == 0 && group == "" {
		return
	}
	ev := Event{Kind: string(rec.Kind), Op: "put"}
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if s.own == "" || !(slices.Contains(users, s.own) || (group != "" && slices.Contains(s.approves, group))) {
			continue
		}
		select {
		case s.ch <- ev:
		default:
			s.lagged = true
		}
	}
}

// ownStream serves a signed-in person their own stream: their session (not a guest's from another organization) in
// the organization the path names. It ends when the session does, or the account is disabled.
func (m *Module) ownStream(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess, u, a := web.Session(r), web.User(r), web.Actor(r)
	if sess == nil || u == nil || a == nil {
		web.WriteJSON(w, http.StatusUnauthorized, web.ErrorBody{Error: "Sign in first."})
		return
	}
	if len(a.Sources) > 0 || !u.Active {
		web.WriteError(w, service.ErrForbidden)
		return
	}
	if org, err := m.s.Svc.OrgByRef(ctx, r.PathValue("org")); err != nil || org.ID != u.OrgID {
		web.WriteError(w, service.ErrNotFound)
		return
	}
	// the approver groups they are a member of as the stream opens: a page opened before they joined or left one
	// catches up when it looks again (the tab comes back, or its slow poll)
	approves, err := m.s.Svc.ApproverGroupsOf(ctx, u)
	if err != nil {
		web.WriteError(w, err)
		return
	}
	sub := &subscriber{ch: make(chan Event, bufferSize), own: u.ID, approves: approves, actor: a, who: viewer(a)}
	m.serve(w, r, sub, func() bool {
		s, cur := m.s.Sessions.Lookup(r.Context(), sess.ID)
		return s != nil && cur != nil && cur.ID == u.ID && cur.Active
	})
}
