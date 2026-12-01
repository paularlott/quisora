package service

import (
	"context"

	"github.com/paularlott/quisora/internal/model"
)

// Finding an organization by its name on the server's home page (model.Org.FindByName, server.find_org_by_name): people
// type their organization's URL name and are taken to its sign-in page. The home page lists no organization: who does
// not know a name learns nothing of the organizations on the server, and who does still signs in.

// errFindOff is the answer to the switch being turned on while the server finds no organization by name.
var errFindOff = Invalid("find_by_name", "the home page finds no organization by name on this server (server.find_org_by_name)")

// SetFindByName switches finding organization orgID by its name on the home page on or off: its administrators and the
// super admins, never a service account but the organization's owner (as its branding). It may be switched off while
// the server finds no organization by name, never on. Audited as org.find_by_name; switching it to what it is writes
// nothing. enabled is required: nil is refused, after who may ask is checked.
func (s *Service) SetFindByName(ctx context.Context, a *Actor, orgID string, enabled *bool) (*model.Org, error) {
	if !s.canAdminOrg(a, orgID) || !a.personOrOwner(orgID) {
		return nil, ErrForbidden
	}
	if enabled == nil {
		return nil, Invalid("enabled", "required: true or false")
	}
	on := *enabled
	if on && !s.Cfg.Server.FindOrgByName {
		return nil, errFindOff
	}
	o, err := s.Orgs.Get(ctx, orgID)
	if err != nil {
		return nil, mapStore(err)
	}
	if o.FindByName == on {
		return o, nil
	}
	was := snapshot(o)
	o.FindByName = on
	err = s.audited(ctx, a, o.ID, "org.find_by_name", o.Name, addChanges(nil, was, o), func() error { return s.Orgs.Update(ctx, o) })
	s.InvalidateOrgs() // the home page finds it, or no longer does, at once here (also after a write that may have landed)
	if err != nil {
		return nil, mapStore(err)
	}
	return o, nil
}

// OrgFoundByName returns the organization named name (model.NameFromInput's form) that the home page may find, or
// ErrNotFound: for a name no organization has, for one whose organization does not allow it, and for every name while
// the server finds none. An organization's id finds nothing: only its name.
func (s *Service) OrgFoundByName(ctx context.Context, name string) (*model.Org, error) {
	if !s.Cfg.Server.FindOrgByName || !model.ValidOrgName(name) {
		return nil, ErrNotFound
	}
	o, err := s.OrgByRef(ctx, name)
	if err != nil {
		return nil, err
	}
	if !o.FindByName || o.Name != name {
		return nil, ErrNotFound
	}
	return o, nil
}
