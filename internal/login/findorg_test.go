package login_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/paularlott/quisora/internal/config"
	"github.com/paularlott/quisora/internal/login"
	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/service"
	"github.com/paularlott/quisora/internal/web"
)

// withFind lets the server's home page find organizations by name (server.find_org_by_name).
var withFind = func(c *config.Config) { c.Server.FindOrgByName = true }

const orgsCookie = "__Host-quisora_orgs"

// findableOrg makes an organization called name, shown as display, that the home page finds by its name.
func (e *env) findableOrg(t testing.TB, name, display string) *model.Org {
	t.Helper()
	o := e.org(t, name, nil)
	if _, err := e.Svc.UpdateOrg(context.Background(), service.System, o.ID, service.OrgInput{DisplayName: &display}); err != nil {
		t.Fatal(err)
	}
	o, err := e.Svc.SetFindByName(context.Background(), service.System, o.ID, ptrTo(true))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// postRoot posts JSON to a path of the server outside any organization (the home page's), with the browser's
// anonymous CSRF token unless csrf is false.
func (b *browser) postRoot(path string, body any, csrf bool) (*http.Response, map[string]any) {
	b.t.Helper()
	j, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, b.e.URL+path, bytes.NewReader(j))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if csrf {
		req.Header.Set("X-CSRF-Token", b.csrf)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	out["_raw"] = string(raw)
	return res, out
}

func (b *browser) find(name string) (*http.Response, map[string]any) {
	b.t.Helper()
	return b.postRoot("/api-internal/find-org", map[string]string{"name": name}, true)
}

func (b *browser) forget(id string) (*http.Response, map[string]any) {
	b.t.Helper()
	return b.postRoot("/api-internal/find-org/forget", map[string]string{"id": id}, true)
}

// orgsCookieValue is the browser's list of the organizations it found by name ("" for none).
func (b *browser) orgsCookieValue() string {
	u, _ := url.Parse(b.e.URL + "/")
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == orgsCookie {
			return c.Value
		}
	}
	return ""
}

// setOrgsCookie puts value in the browser's list as if the server had set it.
func (b *browser) setOrgsCookie(value string) {
	u, _ := url.Parse(b.e.URL + "/")
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: orgsCookie, Value: value, Path: "/", Secure: true}})
}

// Without server.find_org_by_name the home page is as it was, the lookup does not exist, and no organization can
// allow it.
func TestFindOrgOffByDefault(t *testing.T) {
	e := newEnv(t)
	o := e.org(t, "acme", nil)
	if _, err := e.Svc.SetFindByName(context.Background(), service.System, o.ID, ptrTo(true)); err == nil {
		t.Fatal("allowed while the server finds no organization by name")
	}
	b := e.browser(t)
	res, body := b.getAbs("/")
	if res.StatusCode != 200 || !strings.Contains(body, "Sign in through your application") || strings.Contains(body, `id="f-name"`) {
		t.Fatalf("home page: %d %.300s", res.StatusCode, body)
	}
	if res, _ := b.find("acme"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("lookup while off: %d", res.StatusCode)
	}
	if res, _ := b.forget(o.ID); res.StatusCode != http.StatusNotFound {
		t.Fatalf("forget while off: %d", res.StatusCode)
	}
}

// A name, however it is typed or pasted, leads to its organization's sign-in page when the organization allows it; a
// name that finds none is answered the same way whatever the reason, and nothing about the organizations is shown.
func TestFindOrgLookup(t *testing.T) {
	e := newEnv(t, withFind)
	acme := e.findableOrg(t, "acme", "Acme Corporation")
	hidden := e.org(t, "hidden", nil) // does not allow it
	b := e.browser(t)

	res, body := b.getAbs("/")
	if res.StatusCode != 200 || !strings.Contains(body, `id="f-name"`) || strings.Contains(body, "Acme") ||
		strings.Contains(body, "Used in this browser") || strings.Contains(body, "Go to your account") {
		t.Fatalf("home page: %d %.600s", res.StatusCode, body)
	}
	for _, typed := range []string{"acme", " ACME ", "acme.example.com", "acme.", "https://acme.example.com/home"} {
		res, out := b.find(typed)
		if res.StatusCode != 200 || str(out, "next") != web.OrgPath(acme.ID, "/login") {
			t.Fatalf("%q: %d %v", typed, res.StatusCode, out)
		}
	}
	if res, body := b.get(web.OrgPath(acme.ID, "/login")); res.StatusCode != 200 || !strings.Contains(body, "Acme Corporation") {
		t.Fatalf("sign-in page: %d", res.StatusCode)
	}

	var first string
	for _, typed := range []string{"nope", "hidden", hidden.ID, acme.ID, "!!!", "admin", "x.acme.example.com"} {
		res, out := b.find(typed)
		if res.StatusCode != http.StatusNotFound || str(out, "field") != "name" || !strings.Contains(str(out, "error"), "No organization is found") {
			t.Fatalf("%q: %d %v", typed, res.StatusCode, out)
		}
		if first == "" {
			first = str(out, "_raw")
		} else if str(out, "_raw") != first {
			t.Fatalf("%q answered differently: %s vs %s", typed, str(out, "_raw"), first)
		}
	}
	if res, out := b.find("   "); res.StatusCode != http.StatusUnprocessableEntity || str(out, "field") != "name" {
		t.Fatalf("empty: %d %v", res.StatusCode, out)
	}
	if res, _ := b.postRoot("/api-internal/find-org", map[string]string{"name": "acme"}, false); res.StatusCode != http.StatusForbidden {
		t.Fatalf("without the CSRF token: %d", res.StatusCode)
	}
	// switched off: no longer found
	if _, err := e.Svc.SetFindByName(context.Background(), service.System, acme.ID, ptrTo(false)); err != nil {
		t.Fatal(err)
	}
	if res, _ := b.find("acme"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("switched off: %d", res.StatusCode)
	}
}

// The organizations a browser found are offered on the home page, most recent first, and can be forgotten; one
// renamed or switched off is no longer offered. Nothing is chosen for the visitor: the box is always there.
func TestFindOrgRecent(t *testing.T) {
	e := newEnv(t, withFind)
	acme := e.findableOrg(t, "acme", "Acme Corporation")
	globex := e.findableOrg(t, "globex", "Globex")
	b := e.browser(t)

	b.find("acme")
	b.find("globex")
	cookie := b.orgsCookieValue()
	if strings.Count(cookie, ".") != 1 || !strings.HasPrefix(cookie, globex.ID+":") {
		t.Fatalf("cookie: %q", cookie)
	}
	res, body := b.getAbs("/")
	gi, ai := strings.Index(body, "Globex"), strings.Index(body, "Acme Corporation")
	if res.StatusCode != 200 || gi < 0 || ai < 0 || gi > ai || !strings.Contains(body, `href="`+web.OrgPath(acme.ID, "/login")+`"`) ||
		!strings.Contains(body, `id="f-name"`) {
		t.Fatalf("offered: %d %.1200s", res.StatusCode, body)
	}
	b.find("acme")
	if c := b.orgsCookieValue(); strings.Count(c, ".") != 1 || !strings.HasPrefix(c, acme.ID+":") {
		t.Fatalf("cookie after finding acme again: %q", c)
	}

	if res, _ := b.forget(globex.ID); res.StatusCode != 200 {
		t.Fatalf("forget: %d", res.StatusCode)
	}
	if _, body := b.getAbs("/"); strings.Contains(body, "Globex") || !strings.Contains(body, "Acme Corporation") {
		t.Fatalf("after forgetting: %.1200s", body)
	}
	if res, _ := b.postRoot("/api-internal/find-org/forget", map[string]string{"id": acme.ID}, false); res.StatusCode != http.StatusForbidden {
		t.Fatalf("forget without the CSRF token: %d", res.StatusCode)
	}

	// renamed: browsers that found it by its old name no longer offer it
	if _, err := e.Svc.UpdateOrg(context.Background(), service.System, acme.ID, service.OrgInput{Name: ptrTo("acme-new")}); err != nil {
		t.Fatal(err)
	}
	e.Svc.InvalidateOrgs()
	if _, body := b.getAbs("/"); strings.Contains(body, "Acme Corporation") || strings.Contains(body, "Used in this browser") {
		t.Fatalf("offered after a rename: %.1200s", body)
	}
	// switched off: likewise
	b.find("globex")
	if _, err := e.Svc.SetFindByName(context.Background(), service.System, globex.ID, ptrTo(false)); err != nil {
		t.Fatal(err)
	}
	if _, body := b.getAbs("/"); strings.Contains(body, "Globex") {
		t.Fatalf("offered after switching off: %.1200s", body)
	}
	// forgetting the last one removes the cookie
	if _, err := e.Svc.SetFindByName(context.Background(), service.System, globex.ID, ptrTo(true)); err != nil {
		t.Fatal(err)
	}
	b.find("globex")
	b.forget(globex.ID)
	if c := b.orgsCookieValue(); c != "" {
		t.Fatalf("cookie after forgetting everything: %q", c)
	}
}

// The list keeps the last few organizations, and takes nothing from the cookie that the server did not write: an
// entry with another organization's mac, a made-up one, or an id alone is not offered.
func TestFindOrgRecentCookie(t *testing.T) {
	e := newEnv(t, withFind)
	var orgs []*model.Org
	for _, n := range []string{"orga", "orgb", "orgc", "orgd", "orge", "orgf", "orgg"} {
		orgs = append(orgs, e.findableOrg(t, n, "Display "+n))
	}
	b := e.browser(t)
	for _, o := range orgs {
		if res, _ := b.find(o.Name); res.StatusCode != 200 {
			t.Fatal(res.StatusCode)
		}
	}
	c := b.orgsCookieValue()
	if n := strings.Count(c, ".") + 1; n != 5 || !strings.HasPrefix(c, orgs[6].ID+":") || strings.Contains(c, orgs[0].ID) || strings.Contains(c, orgs[1].ID) {
		t.Fatalf("cookie keeps %d: %q", n, c)
	}
	first := strings.Split(c, ".")[0]
	_, mac, _ := strings.Cut(first, ":")
	other := e.findableOrg(t, "other", "Other Org")
	b2 := e.browser(t)
	b2.setOrgsCookie(other.ID + ":" + mac + "." + other.ID + ":AAAAAAAAAAAAAAAA." + other.ID + ".junk:junk." + first)
	if _, body := b2.getAbs("/"); strings.Contains(body, "Other Org") || !strings.Contains(body, "Display orgg") {
		t.Fatalf("forged entries offered: %.1500s", body)
	}
}

// Lookups are limited by address, found or not: past the limit even a right name is refused, so the limit tells
// nothing either. The first refusal of a minute is audited.
func TestFindOrgRateLimit(t *testing.T) {
	e := newEnv(t, withFind)
	e.findableOrg(t, "acme", "Acme")
	b := e.browser(t)
	for i := range login.FindTriesPerMinute {
		if res, _ := b.find("guess-" + string(rune('a'+i%26))); res.StatusCode != http.StatusNotFound {
			t.Fatalf("try %d: %d", i, res.StatusCode)
		}
	}
	for range 3 {
		if res, out := b.find("acme"); res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
			t.Fatalf("past the limit: %d %v", res.StatusCode, out)
		}
	}
	ev := e.audits(t, "login.limited")
	if len(ev) != 1 || ev[0].Detail["limit"] != "find_org" || ev[0].OrgID != "" {
		t.Fatalf("login.limited: %+v", ev)
	}
	// an empty box is answered before anything is counted: a slip of the keyboard spends none of the address's tries
	if res, _ := b.find(""); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("empty name past the limit: %d", res.StatusCode)
	}
}

// Signed in, the home page does not go to the account: the visitor may be looking for another organization's sign-in
// (a help desk working in several). It says where their account is.
func TestFindOrgSignedIn(t *testing.T) {
	e := newEnv(t, withFind)
	acme := e.findableOrg(t, "acme", "Acme")
	globex := e.findableOrg(t, "globex", "Globex")
	u := e.user(t, acme, "pat", model.RoleUser)
	b := e.signedIn(t, u)
	res, body := b.getAbs("/")
	if res.StatusCode != 200 || !strings.Contains(body, `id="f-name"`) || !strings.Contains(body, `href="/o/`+acme.ID+`/account"`) {
		t.Fatalf("signed in: %d %.800s", res.StatusCode, body)
	}
	m := metaRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no csrf meta")
	}
	b.csrf = m[1] // the page's anonymous token, as its script sends it
	if res, out := b.find("globex"); res.StatusCode != 200 || str(out, "next") != web.OrgPath(globex.ID, "/login") {
		t.Fatalf("lookup signed in: %d %v", res.StatusCode, out)
	}
	if res, body := b.get(web.OrgPath(globex.ID, "/login")); res.StatusCode != 200 || !strings.Contains(body, `id="f-email"`) {
		t.Fatalf("other organization's sign-in: %d", res.StatusCode)
	}
}

func ptrTo[T any](v T) *T { return &v }
