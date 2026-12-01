package service_test

import (
	"errors"
	"testing"

	"github.com/paularlott/quisora/internal/service"
)

// findOn lets the server's home page find organizations by name (server.find_org_by_name).
func findOn(c *cast) { c.svc.Cfg.Server.FindOrgByName = true }

// An organization's admins (and super admins) let the home page find it by name; its managers, other organizations'
// admins and service accounts may not. The change is audited and counts at once.
func TestFindByNameWho(t *testing.T) {
	c := newCast(t)
	findOn(c)
	if _, err := c.svc.OrgFoundByName(c.ctx, c.a.Name); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("found before it allows it: %v", err)
	}
	o, err := c.svc.SetFindByName(c.ctx, actor(c.aAdmin), c.a.ID, ptr(true))
	if err != nil || !o.FindByName {
		t.Fatalf("org admin: %+v %v", o, err)
	}
	if got, err := c.svc.OrgFoundByName(c.ctx, c.a.Name); err != nil || got.ID != c.a.ID {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	ev := c.audited(c.a.ID, "org.find_by_name")
	if len(ev) != 1 || ev[0].Detail["changed.find_by_name"] != "false → true" {
		t.Fatalf("audit: %+v", ev)
	}
	// the same again writes nothing
	if _, err := c.svc.SetFindByName(c.ctx, actor(c.aAdmin), c.a.ID, ptr(true)); err != nil || len(c.audited(c.a.ID, "org.find_by_name")) != 1 {
		t.Fatalf("the same again: %v", err)
	}
	if _, err := c.svc.SetFindByName(c.ctx, actor(c.super), c.b.ID, ptr(true)); err != nil {
		t.Errorf("super admin: %v", err)
	}
	for name, a := range map[string]*service.Actor{"manager": actor(c.aManager), "another org's admin": actor(c.bAdmin),
		"user": actor(c.aUser)} {
		if _, err := c.svc.SetFindByName(c.ctx, a, c.a.ID, ptr(false)); !errors.Is(err, service.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, sa := newServiceAccount(t, c, c.a.ID, "users", "manage_admins", "clients")
	if _, err := c.svc.SetFindByName(c.ctx, sa, c.a.ID, ptr(false)); !errors.Is(err, service.ErrForbidden) {
		t.Errorf("service account: %v", err)
	}
	// off again: no longer found
	if _, err := c.svc.SetFindByName(c.ctx, actor(c.aAdmin), c.a.ID, ptr(false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.svc.OrgFoundByName(c.ctx, c.a.Name); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("found after switching off: %v", err)
	}
}

// Only the organization's name as it is now finds it: not its id, an old name, nor another spelling.
func TestOrgFoundByName(t *testing.T) {
	c := newCast(t)
	findOn(c)
	if _, err := c.svc.SetFindByName(c.ctx, actor(c.aAdmin), c.a.ID, ptr(true)); err != nil {
		t.Fatal(err)
	}
	old := c.a.Name
	for _, ref := range []string{c.a.ID, "", "ORG-A", "org-a.example.com", "nope", c.b.Name} {
		if _, err := c.svc.OrgFoundByName(c.ctx, ref); !errors.Is(err, service.ErrNotFound) {
			t.Errorf("%q: %v", ref, err)
		}
	}
	if _, err := c.svc.UpdateOrg(c.ctx, actor(c.super), c.a.ID, service.OrgInput{Name: ptr("renamed")}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.svc.OrgFoundByName(c.ctx, old); !errors.Is(err, service.ErrNotFound) {
		t.Errorf("the old name: %v", err)
	}
	if got, err := c.svc.OrgFoundByName(c.ctx, "renamed"); err != nil || got.ID != c.a.ID {
		t.Errorf("the new name: %+v %v", got, err)
	}
}

// While the server finds no organization by name, none is found and the switch cannot be turned on; it can be off.
func TestFindByNameServerOff(t *testing.T) {
	c := newCast(t)
	findOn(c)
	if _, err := c.svc.SetFindByName(c.ctx, actor(c.aAdmin), c.a.ID, ptr(true)); err != nil {
		t.Fatal(err)
	}
	c.svc.Cfg.Server.FindOrgByName = false
	if _, err := c.svc.OrgFoundByName(c.ctx, c.a.Name); !errors.Is(err, service.ErrNotFound) {
		t.Fatalf("found while off: %v", err)
	}
	if _, err := c.svc.SetFindByName(c.ctx, actor(c.bAdmin), c.b.ID, ptr(true)); fieldOf(err) != "find_by_name" {
		t.Fatalf("switched on while off: %v", err)
	}
	if o, err := c.svc.SetFindByName(c.ctx, actor(c.aAdmin), c.a.ID, ptr(false)); err != nil || o.FindByName {
		t.Fatalf("switched off while off: %+v %v", o, err)
	}
}

// Super admins also choose it when creating or changing an organization (OrgInput.FindByName), under the same server
// setting; an account creating organizations with orgs:create may not.
func TestFindByNameOrgInput(t *testing.T) {
	c := newCast(t)
	sa := actor(c.super)
	if _, err := c.svc.CreateOrg(c.ctx, sa, service.OrgInput{Name: ptr("off-server"), FindByName: ptr(true)}); fieldOf(err) != "find_by_name" {
		t.Fatalf("created on while the server finds none: %v", err)
	}
	findOn(c)
	o, err := c.svc.CreateOrg(c.ctx, sa, service.OrgInput{Name: ptr("findable"), FindByName: ptr(true)})
	if err != nil || !o.FindByName {
		t.Fatalf("create: %+v %v", o, err)
	}
	if got, err := c.svc.OrgFoundByName(c.ctx, "findable"); err != nil || got.ID != o.ID {
		t.Fatalf("found: %v", err)
	}
	if o, err = c.svc.UpdateOrg(c.ctx, sa, o.ID, service.OrgInput{FindByName: ptr(false)}); err != nil || o.FindByName {
		t.Fatalf("update off: %+v %v", o, err)
	}
	ev := c.audited(o.ID, "org.update")
	if len(ev) != 1 || ev[0].Detail["changed.find_by_name"] != "true → false" {
		t.Fatalf("audit: %+v", ev)
	}
	// left out: as it is
	if o, err = c.svc.UpdateOrg(c.ctx, sa, o.ID, service.OrgInput{DisplayName: ptr("Findable")}); err != nil || o.FindByName {
		t.Fatalf("left out: %+v %v", o, err)
	}
	if _, err := c.svc.UpdateOrg(c.ctx, actor(c.aAdmin), c.a.ID, service.OrgInput{FindByName: ptr(true)}); !errors.Is(err, service.ErrForbidden) {
		t.Fatalf("an org admin through UpdateOrg: %v", err)
	}
	c.svc.Cfg.Server.FindOrgByName = false
	if _, err := c.svc.UpdateOrg(c.ctx, sa, o.ID, service.OrgInput{FindByName: ptr(true)}); fieldOf(err) != "find_by_name" {
		t.Fatalf("updated on while the server finds none: %v", err)
	}
	if _, err := c.svc.UpdateOrg(c.ctx, sa, o.ID, service.OrgInput{FindByName: ptr(false)}); err != nil {
		t.Fatalf("off while the server finds none: %v", err)
	}
}
