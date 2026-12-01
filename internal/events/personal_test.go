package events

import (
	"testing"
	"time"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/store"
)

// A caller verification's changes go to the own streams of its customer and of the agent who started it, saying only
// what kind changed; never to anyone else's own stream, nor to the console's streams, a super admin's included.
func TestPersonalEventsGoToWhomTheyConcern(t *testing.T) {
	h := NewHub()
	customer := &subscriber{ch: make(chan Event, 8), own: "pat"}
	agent := &subscriber{ch: make(chan Event, 8), own: "sam"}
	other := &subscriber{ch: make(chan Event, 8), own: "kim"}
	admin := &subscriber{ch: make(chan Event, 8), orgID: "custa", actor: actorOf("custa", model.RoleAdmin)}
	super := &subscriber{ch: make(chan Event, 8), orgID: "primary", super: true}
	for _, s := range []*subscriber{customer, agent, other, admin, super} {
		h.add(s)
	}
	h.Publish(&store.Record{Kind: model.KindCallVerification, ID: "v1", Scope: "custa",
		Fields: map[string]any{"user_id": "pat", "agent_day": model.VerifyAgentDay("sam", time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC))}})
	h.Publish(&store.Record{Kind: model.KindCallVerification, ID: "v1", Deleted: true}) // removed: nobody's page shows it
	for name, c := range map[string]struct {
		s    *subscriber
		want string
	}{"customer": {customer, "callverification::put"}, "agent": {agent, "callverification::put"}, "someone else": {other, ""},
		"an administrator": {admin, ""}, "a super admin": {super, ""}} {
		if got := drain(c.s); got != c.want {
			t.Errorf("%s got %q, want %q", name, got, c.want)
		}
	}
	// and an own stream gets nothing of the console's kinds
	h.UserInfo = func(string) (string, model.Role) { return "custa", model.RoleUser }
	h.Publish(&store.Record{Kind: model.KindUser, ID: "pat", Scope: "custa"})
	if got := drain(customer); got != "" {
		t.Errorf("an own stream got a console event: %q", got)
	}
}

// An access request's changes go to the own streams of its requester and of the members of its approver group, saying
// only what kind changed; never to anyone else's own stream (a member of another approver group's included), nor to
// the console's streams.
func TestAccessRequestEventsGoToRequesterAndApprovers(t *testing.T) {
	h := NewHub()
	requester := &subscriber{ch: make(chan Event, 8), own: "pat"}
	approver := &subscriber{ch: make(chan Event, 8), own: "sam", approves: []string{"g-other", "g-approvers"}}
	elsewhere := &subscriber{ch: make(chan Event, 8), own: "kim", approves: []string{"g-other"}}
	admin := &subscriber{ch: make(chan Event, 8), orgID: "custa", actor: actorOf("custa", model.RoleAdmin)}
	for _, s := range []*subscriber{requester, approver, elsewhere, admin} {
		h.add(s)
	}
	for _, state := range []string{model.RequestPending, model.RequestCancelled} { // made, then cancelled: both lists change
		rec, err := store.Encode(&model.AccessRequest{Meta: model.Meta{ID: "r1"}, OrgID: "custa", TenantID: "t1", UserID: "pat",
			Approvers: "g-approvers", State: state, Lapses: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		h.Publish(rec)
	}
	h.Publish(&store.Record{Kind: model.KindAccessRequest, ID: "r1", Deleted: true})
	for name, c := range map[string]struct {
		s    *subscriber
		want string
	}{"requester": {requester, "accessrequest::put accessrequest::put"}, "approver": {approver, "accessrequest::put accessrequest::put"},
		"another group's approver": {elsewhere, ""}, "an administrator": {admin, ""}} {
		if got := drain(c.s); got != c.want {
			t.Errorf("%s got %q, want %q", name, got, c.want)
		}
	}
}
