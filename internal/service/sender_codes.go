package service

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/store"
)

// Sender codes (docs/SENDER-CODES.md): a person whose organization lets them makes a short code for one recipient's
// address, with a note of what it is for, and sends it with their message (or reads it out, or texts it). The
// recipient enters the sender's address, their own and the code on the server's public Verify a sender page (/verify),
// reached from the sign-in page they already know (never from an address in the message), which says who sent it, from which
// organization, when, and the note. A code works once, for that sender and recipient only, until it runs out; only a hash of it is kept.

// maxSenderCodesListed bounds the sender's own list: they make few, and each runs out within days.
const maxSenderCodesListed = 200

// SenderCodeView is a sender code as its sender's page shows it: how it stands now.
type SenderCodeView struct {
	*model.SenderCode
	State string `json:"state"`
}

// SenderCodeInput makes a sender code: the recipient's address, and a note of what it is for (shown to them when they
// check it).
type SenderCodeInput struct {
	Recipient string `json:"recipient"`
	Note      string `json:"note"`
}

// SenderCheck is what checking a sender code found: Verified with who sent it, when and the note; or, for a code
// checked before, when it was (a code works once: a second check is a reason for doubt).
type SenderCheck struct {
	Verified      bool      `json:"verified"`
	UsedAt        time.Time `json:"used_at,omitzero"`
	OrgID         string    `json:"-"`
	CodeID        string    `json:"-"`
	SenderID      string    `json:"-"`
	SenderName    string    `json:"sender_name,omitempty"`
	SenderEmail   string    `json:"sender_email,omitempty"`
	SenderOrgName string    `json:"sender_org_name,omitempty"`
	Note          string    `json:"note,omitempty"`
	Created       time.Time `json:"created,omitzero"`
}

// memberOfChosen reports whether u may do what a setting of who may (mode, with groups for model.APITokensGroups)
// lets: everyone, the members of the groups, or nobody. An error is a read that failed: no verdict.
func (s *Service) memberOfChosen(ctx context.Context, u *model.User, mode string, groups []string) (bool, error) {
	switch mode {
	case model.APITokensEveryone:
		return true, nil
	case model.APITokensGroups:
		ug, err := s.UserGroups(ctx, u)
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(ug, func(g *model.Group) bool { return slices.Contains(groups, g.ID) }), nil
	}
	return false, nil
}

// SenderCodesAllowed reports whether u may make sender codes, as their organization's setting says
// (OrgSettings.SenderCodes): a person of the organization, active, with an address to send from.
func (s *Service) SenderCodesAllowed(ctx context.Context, u *model.User) (bool, error) {
	if u == nil || !u.Active || u.Email == "" {
		return false, nil
	}
	o, err := s.Org(ctx, u.OrgID)
	if err != nil {
		return false, err
	}
	return s.memberOfChosen(ctx, u, o.Settings.SenderCodes, o.Settings.SenderCodeGroups)
}

// senderCodesOn reports whether organization o lets anyone make sender codes.
func senderCodesOn(o *model.Org) bool {
	return o != nil && (o.Settings.SenderCodes == model.APITokensEveryone || o.Settings.SenderCodes == model.APITokensGroups)
}

// SenderCodesSent reports whether the people of organization o (nil: a page of no organization) may be sent sender
// codes worth checking: o, or the primary organization, has sender codes on. Pages show Verify a sender then. A read
// that fails says no.
func (s *Service) SenderCodesSent(ctx context.Context, o *model.Org) bool {
	if senderCodesOn(o) {
		return true
	}
	id, err := s.PrimaryOrgID(ctx)
	if err != nil {
		return false
	}
	p, err := s.Org(ctx, id)
	return err == nil && senderCodesOn(p)
}

// SenderCodeDays is how long organization o's sender codes work, and are kept: its own setting, or the server's.
func (s *Service) SenderCodeDays(o *model.Org) int {
	if o != nil && o.Settings.SenderCodeDays > 0 {
		return o.Settings.SenderCodeDays
	}
	return s.Cfg.LiveLimits().SenderCodeDays
}

// senderCodeMaker is the person the actor is, when they may make sender codes, with their organization.
func (s *Service) senderCodeMaker(ctx context.Context, a *Actor) (*model.User, *model.Org, error) {
	u, err := s.customer(ctx, a)
	if err != nil {
		return nil, nil, err
	}
	ok, err := s.SenderCodesAllowed(ctx, u)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, ErrForbidden
	}
	o, err := s.Org(ctx, u.OrgID)
	if err != nil {
		return nil, nil, err
	}
	return u, o, nil
}

// MakeSenderCode is the actor making a sender code for in.Recipient: it returns the code's record and the code, shown
// this once (only a hash of it is kept).
func (s *Service) MakeSenderCode(ctx context.Context, a *Actor, in SenderCodeInput) (*SenderCodeView, string, error) {
	u, o, err := s.senderCodeMaker(ctx, a)
	if err != nil {
		return nil, "", err
	}
	rcp, err := normEmail(in.Recipient)
	if err != nil {
		var fe *FieldError
		if errors.As(err, &fe) {
			return nil, "", Invalid("recipient", fe.Msg)
		}
		return nil, "", err
	}
	rcp = strings.ToLower(rcp)
	if model.SameAddress(rcp, u.Email) {
		return nil, "", Invalid("recipient", "is your own address: a code is for someone you send a message to")
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > 200 {
		return nil, "", Invalid("note", "at most 200 characters")
	}
	now := time.Now().UTC()
	for range 5 { // a code this sender already gave this recipient: another
		code, err := senderCode()
		if err != nil {
			return nil, "", err
		}
		c := &model.SenderCode{Meta: model.Meta{ID: model.NewID()}, OrgID: o.ID, UserID: u.ID, SenderName: u.FullName(),
			SenderEmail: strings.ToLower(u.Email), SenderOrgName: o.DisplayName, Recipient: rcp, Note: note,
			CodeKey: model.SenderCodeKey(u.Email, rcp, code), Expires: now.AddDate(0, 0, s.SenderCodeDays(o))}
		err = s.SenderCodes.Create(ctx, c)
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		detail := map[string]string{"code": c.ID, "recipient": rcp}
		if note != "" {
			detail["note"] = note
		}
		s.auditOutcome(ctx, a, err, change{o.ID, "sender_code.create", u.Username, detail, u})
		if err != nil {
			return nil, "", mapStore(err)
		}
		return &SenderCodeView{c, c.State(now)}, model.FormatSenderCode(code), nil
	}
	return nil, "", ErrStale
}

// senderCode is a random code of model.SenderCodeLen characters of model.SenderCodeAlphabet (32 of them: a byte's
// low five bits pick one without bias).
func senderCode() (string, error) {
	b := make([]byte, model.SenderCodeLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = model.SenderCodeAlphabet[b[i]&31]
	}
	return string(b), nil
}

// MySenderCodes lists the actor's own sender codes, newest first: live, used and revoked ones until they run out.
func (s *Service) MySenderCodes(ctx context.Context, a *Actor) ([]*SenderCodeView, error) {
	u, err := s.customer(ctx, a)
	if err != nil {
		return nil, err
	}
	l, _, err := s.SenderCodes.List(ctx, store.ListQuery{Scope: u.OrgID, Sort: "created", Desc: true, Limit: maxSenderCodesListed,
		Filters: []store.Filter{{Field: "user_id", Value: u.ID}}})
	if err != nil {
		return nil, mapStore(err)
	}
	now := time.Now()
	out := make([]*SenderCodeView, 0, len(l))
	for _, c := range l {
		out = append(out, &SenderCodeView{c, c.State(now)})
	}
	return out, nil
}

// RevokeSenderCode is the actor withdrawing their own sender code id while it is live: it no longer verifies.
func (s *Service) RevokeSenderCode(ctx context.Context, a *Actor, id string) (*SenderCodeView, error) {
	u, err := s.customer(ctx, a)
	if err != nil {
		return nil, err
	}
	c, err := s.SenderCodes.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) || err == nil && c.UserID != u.ID {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapStore(err)
	}
	now := time.Now()
	if st := c.State(now); st != model.SenderCodeLive {
		return nil, Invalid("state", "this code is "+st+" already")
	}
	c.RevokedAt = now.UTC()
	detail := map[string]string{"code": c.ID, "recipient": c.Recipient}
	err = s.SenderCodes.Update(ctx, c)
	s.auditOutcome(ctx, a, err, change{c.OrgID, "sender_code.revoke", u.Username, detail, u})
	if err != nil {
		return nil, mapStore(err)
	}
	return &SenderCodeView{c, c.State(now)}, nil
}

// CheckSenderCode is someone checking a message on a Verify a sender page: the sender's address, their own and the
// code. A live code for those two addresses verifies, whatever organization made it (the answer names it), and is
// used up; one used before says when; anything else
// (a wrong code, another recipient's or sender's, one revoked or run out) is ErrNotFound, told no differently. The
// caller limits wrong tries and records what was verified.
func (s *Service) CheckSenderCode(ctx context.Context, sender, recipient, code string) (*SenderCheck, error) {
	sender, err := normEmail(sender)
	if err != nil {
		return nil, Invalid("sender", "enter the address the message came from")
	}
	recipient, err = normEmail(recipient)
	if err != nil {
		return nil, Invalid("recipient", "enter your own address, the one the message came to")
	}
	norm := model.NormalSenderCode(code)
	if norm == "" {
		return nil, Invalid("code", "enter the six letters and digits you were given")
	}
	c, err := s.SenderCodes.GetByUnique(ctx, model.SenderCodeUnique(sender, recipient, norm))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapStore(err)
	}
	now := time.Now()
	for range 3 {
		switch c.State(now) {
		case model.SenderCodeUsed:
			return &SenderCheck{UsedAt: c.UsedAt, OrgID: c.OrgID, CodeID: c.ID, SenderID: c.UserID, SenderEmail: c.SenderEmail}, nil
		case model.SenderCodeLive:
		default:
			return nil, ErrNotFound
		}
		c.UsedAt = now.UTC()
		err = s.SenderCodes.Update(ctx, c)
		if errors.Is(err, store.ErrStale) { // checked or revoked meanwhile: as it stands now
			if c, err = s.SenderCodes.Get(ctx, c.ID); err != nil {
				return nil, mapStore(err)
			}
			continue
		}
		if err != nil {
			return nil, mapStore(err)
		}
		return &SenderCheck{Verified: true, OrgID: c.OrgID, CodeID: c.ID, SenderID: c.UserID, SenderName: c.SenderName, SenderEmail: c.SenderEmail,
			SenderOrgName: c.SenderOrgName, Note: c.Note, Created: c.Created}, nil
	}
	return nil, ErrStale
}

// ExpireSenderCodes is the housekeeping of sender codes: one that ran out is removed (live, used or revoked alike;
// the audit log keeps the history). It returns how many it removed.
func (s *Service) ExpireSenderCodes(ctx context.Context) (int, error) {
	n := 0
	stuck := map[string]bool{}
	for {
		due, err := s.dueSenderCodes(ctx, 200)
		if err != nil {
			return n, err
		}
		progressed := false
		for _, c := range due {
			if stuck[c.ID] {
				continue
			}
			err := s.SenderCodes.DeleteIf(ctx, c.ID, c.Version)
			if err != nil && !errors.Is(err, store.ErrStale) && !errors.Is(err, store.ErrNotFound) {
				stuck[c.ID] = true
				s.Log.WithError(err).Warn("a sender code could not be removed; housekeeping tries again", "code", c.ID)
				continue
			}
			n++
			progressed = true
		}
		if len(due) < 200 || !progressed {
			return n, nil
		}
	}
}

// dueSenderCodes lists up to limit sender codes that ran out (model.Due): from the due index where the store keeps one.
func (s *Service) dueSenderCodes(ctx context.Context, limit int) ([]*model.SenderCode, error) {
	now := time.Now()
	if dl, ok := s.SenderCodes.S.(store.DueLister); ok {
		recs, err := dl.ListDue(ctx, model.KindSenderCode, now, limit)
		if err == nil {
			out := make([]*model.SenderCode, 0, len(recs))
			for _, rec := range recs {
				var c model.SenderCode
				if err := store.Decode(rec, &c); err == nil {
					out = append(out, &c)
				}
			}
			return out, nil
		}
		if !errors.Is(err, store.ErrNoDueIndex) {
			return nil, mapStore(err)
		}
	}
	l, _, err := s.SenderCodes.List(ctx, store.ListQuery{Sort: "due", Limit: limit, Filters: []store.Filter{{Field: "due", Op: store.OpLT, Value: now}}})
	return l, mapStore(err)
}

// SenderAddress is an address suggested on the Sender codes page: one the person made a code for before (Name empty),
// or one of their organization's people where it has suggestions on.
type SenderAddress struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// senderSuggestMin is the fewest characters looked for: one letter would list most of an organization.
const senderSuggestMin = 2

// SenderAddresses suggests addresses containing q (at least senderSuggestMin characters) for the actor's Sender codes
// page, at most limit: the recipients of their own codes first, then, where their organization has SenderSuggest on,
// its active people (not super administrators). Only for someone the page is for (their organization, or the primary
// one, has sender codes on).
func (s *Service) SenderAddresses(ctx context.Context, a *Actor, q string, limit int) ([]SenderAddress, error) {
	u, err := s.customer(ctx, a)
	if err != nil {
		return nil, err
	}
	o, err := s.Org(ctx, u.OrgID)
	if err != nil {
		return nil, err
	}
	if !s.SenderCodesSent(ctx, o) {
		return nil, ErrForbidden
	}
	if limit <= 0 || limit > 20 {
		limit = 8
	}
	q = strings.ToLower(strings.TrimSpace(q))
	out := []SenderAddress{}
	if len([]rune(q)) < senderSuggestMin {
		return out, nil
	}
	seen := map[string]bool{}
	add := func(email, name string) {
		e := strings.ToLower(email)
		if e == "" || seen[e] || len(out) >= limit {
			return
		}
		seen[e] = true
		out = append(out, SenderAddress{Email: email, Name: name})
	}
	l, _, err := s.SenderCodes.List(ctx, store.ListQuery{Scope: u.OrgID, Sort: "created", Desc: true, Limit: maxSenderCodesListed,
		Filters: []store.Filter{{Field: "user_id", Value: u.ID}}})
	if err != nil {
		return nil, mapStore(err)
	}
	for _, c := range l {
		if strings.Contains(c.Recipient, q) {
			add(c.Recipient, "")
		}
	}
	if o.Settings.SenderSuggest && len(out) < limit {
		people, _, err := s.Users.List(ctx, store.ListQuery{Scope: o.ID, Search: q, Sort: "name", Limit: limit + 4,
			Filters: []store.Filter{ActiveFilter(true)}})
		if err != nil {
			return nil, mapStore(err)
		}
		for _, p := range people {
			if p.Role != model.RoleSuperAdmin {
				add(p.Email, p.FullName())
			}
		}
	}
	return out, nil
}
