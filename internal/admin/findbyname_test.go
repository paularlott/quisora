package admin_test

import (
	"strings"
	"testing"

	"github.com/paularlott/quisora/internal/config"
	"github.com/paularlott/quisora/internal/service"
)

var withFind = func(c *config.Config) { c.Server.FindOrgByName = true }

// An organization's admins switch finding it by name on and off (PUT /api/orgs/{org}/find-by-name); the
// organization's view carries it. Managers, other organizations' admins and service accounts may not.
func TestFindByNameAPI(t *testing.T) {
	w := newWorldWith(t, withFind)
	const path = "/api/orgs/acme/find-by-name"
	on := map[string]any{"enabled": true}
	want(t, w.as("manager").put(path, on), 403)
	want(t, w.as("other").put(path, on), 404)
	want(t, w.asServiceAccount(w.acme, service.ScopeUsers, service.ScopeClients).put(path, on), 403)
	wantField(t, w.as("admin").put(path, map[string]any{}), 422, "enabled")
	want(t, w.as("admin").put(path, map[string]any{"enabled": true, "extra": 1}), 400)

	r := w.as("admin").put(path, on)
	want(t, r, 200)
	if r.JSON["find_by_name"] != true {
		t.Fatalf("on: %s", r.Raw)
	}
	if g := w.as("manager").get("/api/orgs/acme"); g.JSON["find_by_name"] != true {
		t.Fatalf("the organization's view: %s", g.Raw)
	}
	r = w.as("super").put("/api/orgs/"+w.acme.ID+"/find-by-name", map[string]any{"enabled": false})
	want(t, r, 200)
	if r.JSON["find_by_name"] != false {
		t.Fatalf("off: %s", r.Raw)
	}
}

// Without server.find_org_by_name the switch cannot be turned on (the API says why), and the console offers it
// nowhere: not on the overview, nor in the organization dialog.
func TestFindByNameOff(t *testing.T) {
	w := newWorld(t)
	wantField(t, w.as("admin").put("/api/orgs/acme/find-by-name", map[string]any{"enabled": true}), 422, "find_by_name")
	want(t, w.as("admin").put("/api/orgs/acme/find-by-name", map[string]any{"enabled": false}), 200)
	wantField(t, w.as("super").patch("/api/orgs/acme", map[string]any{"find_by_name": true}), 422, "find_by_name")
	for _, who := range []string{"admin", "super"} {
		if page := string(w.as(who).get("/admin/orgs/acme").Raw); strings.Contains(page, "adminFindByName") || strings.Contains(page, "find_by_name") {
			t.Fatalf("%s's overview offers it while the server does not", who)
		}
	}
	if page := string(w.as("super").get("/admin/orgs").Raw); strings.Contains(page, "find_by_name") || strings.Contains(page, "data-find") {
		t.Fatal("the organization dialog offers it while the server does not")
	}
}

// Super admins also switch it in the organization dialog, which saves it with the organization (PATCH /api/orgs/{org}).
func TestFindByNameDialog(t *testing.T) {
	w := newWorldWith(t, withFind)
	page := string(w.as("super").get("/admin/orgs").Raw)
	if !strings.Contains(page, `data-find="1"`) || !strings.Contains(page, `id="f-find_by_name"`) {
		t.Fatalf("the organization dialog lacks the switch: %.400s", page)
	}
	r := w.as("super").patch("/api/orgs/acme", map[string]any{"find_by_name": true})
	want(t, r, 200)
	if r.JSON["find_by_name"] != true {
		t.Fatalf("patched: %s", r.Raw)
	}
	want(t, w.as("admin").patch("/api/orgs/acme", map[string]any{"find_by_name": false}), 403)
	r = w.as("super").post("/api/orgs", map[string]any{"name": "initech", "find_by_name": true})
	want(t, r, 201)
	if r.JSON["find_by_name"] != true {
		t.Fatalf("created: %s", r.Raw)
	}
}

// With it, the overview offers the switch to the organization's admins and the super admins, naming the name to type.
func TestFindByNameConsole(t *testing.T) {
	w := newWorldWith(t, withFind)
	for _, who := range []string{"admin", "super"} {
		page := string(w.as(who).get("/admin/orgs/acme").Raw)
		if !strings.Contains(page, `x-data="adminFindByName"`) || !strings.Contains(page, `data-api="/api/orgs/acme"`) ||
			!strings.Contains(page, `<code class="mono">acme</code>`) || !strings.Contains(page, `id="f-find_by_name"`) {
			t.Fatalf("%s's overview: %.400s", who, page)
		}
	}
}
