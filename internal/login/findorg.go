package login

import (
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/service"
	"github.com/paularlott/quisora/internal/web"
)

// The home page that finds organizations by name (server.find_org_by_name, model.Org.FindByName): someone types their
// organization's URL name and is taken to its sign-in page. The page lists no organization: a name that finds none is
// answered the same way whether no organization has it or its organization does not allow it, and the lookups one
// address may make are limited (FindTriesPerMinute), so the names cannot be listed by trying them. Organizations found
// before are remembered in this browser (recentOrgsCookie) and offered as buttons above the box: someone who works in
// several (a help desk) picks another or types a new name, and nothing is ever chosen for them.

// FindTriesPerMinute is how many names one address (an IPv6 /64) may look up a minute, found or not. A person types a
// few; a script trying names gets this many a minute.
const FindTriesPerMinute = 20

// recentOrgsCookie remembers the organizations this browser found by their name, most recent first: at most
// maxRecentOrgs entries "<org id>:<mac>" separated by ".". The mac binds the entry to the organization's name as it was
// (recentMACs), so an organization renamed, or no longer found by its name, is no longer offered: the browsers that
// found it type its new name. It is the
// browser's own list of where its people sign in, never sent to another site (__Host-, SameSite=Lax: it is read when
// an application sends someone here), and not readable by scripts.
const (
	recentOrgsCookie = "__Host-quisora_orgs"
	maxRecentOrgs    = 5
	recentOrgsMaxAge = 400 * 24 * time.Hour // the most a browser keeps a cookie (RFC 6265bis)
)

const msgNoSuchOrg = "No organization is found by this name. Check it with your administrator: it is often the first part of your application's address."

// recentOrg is an organization offered on the home page: found by its name in this browser before.
type recentOrg struct {
	ID      string
	Display string
	Href    string // its sign-in page
	Initial string // the first letter of its name, for its avatar
	entry   string // its entry in recentOrgsCookie, as the browser sent it
}

type homeData struct {
	Recent  []recentOrg
	Account string // the signed-in visitor's account page, or ""
}

// recentMACs bind a remembered organization to its name (recentOrgsCookie), with each of the master keys in force: an
// entry made before a master key rotation still counts.
func (m *Module) recentMACs(orgID, name string) []string {
	var out []string
	for _, b := range m.s.Svc.Sealer.MACs("find org recent", orgID, name) {
		out = append(out, base64.RawURLEncoding.EncodeToString(b[:12]))
	}
	return out
}

// recentEntries reads recentOrgsCookie: its entries as they are spelled, at most maxRecentOrgs, each an id and a mac.
// Nothing in it is trusted: recentOrgs checks every entry against the organization as it is now.
func recentEntries(r *http.Request) [][2]string {
	c, err := r.Cookie(recentOrgsCookie)
	if err != nil || len(c.Value) > 512 {
		return nil
	}
	var out [][2]string
	for _, e := range strings.Split(c.Value, ".") {
		id, mac, ok := strings.Cut(e, ":")
		if !ok || !model.IsID(id) || mac == "" || len(mac) > 32 {
			continue
		}
		out = append(out, [2]string{id, mac})
		if len(out) == maxRecentOrgs {
			break
		}
	}
	return out
}

// recentOrgs is what the home page offers from recentOrgsCookie: the organizations still found by the name the browser
// found them by. One renamed, no longer found by name, or gone is left out (and forgotten when the cookie is next
// written).
func (m *Module) recentOrgs(r *http.Request) []recentOrg {
	var out []recentOrg
	for _, e := range recentEntries(r) {
		o, err := m.s.Svc.Org(r.Context(), e[0])
		if err != nil || !o.FindByName {
			continue
		}
		valid := false
		for _, mac := range m.recentMACs(o.ID, o.Name) {
			valid = valid || hmac.Equal([]byte(mac), []byte(e[1]))
		}
		if valid {
			out = append(out, recentOrg{ID: o.ID, Display: o.DisplayName, Href: web.OrgPath(o.ID, "/login"),
				Initial: initial(o.DisplayName), entry: e[0] + ":" + e[1]})
		}
	}
	return out
}

// writeRecentOrgs stores the organizations to offer (most recent first), or forgets them all (none).
func (m *Module) writeRecentOrgs(w http.ResponseWriter, entries []string) {
	c := &http.Cookie{Name: recentOrgsCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Value: strings.Join(entries, "."), MaxAge: int(recentOrgsMaxAge / time.Second)}
	if len(entries) == 0 {
		c.Value, c.MaxAge = "", -1
	}
	http.SetCookie(w, c)
}

// rememberOrg puts organization o first in the browser's list, keeping the others that still count.
func (m *Module) rememberOrg(w http.ResponseWriter, r *http.Request, o *model.Org) {
	entries := []string{o.ID + ":" + m.recentMACs(o.ID, o.Name)[0]}
	for _, ro := range m.recentOrgs(r) {
		if ro.ID != o.ID && len(entries) < maxRecentOrgs {
			entries = append(entries, ro.entry)
		}
	}
	m.writeRecentOrgs(w, entries)
}

// landing handles GET /. Finding organizations by name (server.find_org_by_name), it is the page that takes a name, for
// everyone: a
// signed-in visitor may be looking for another organization's sign-in (a help desk working in several), so it says
// where their account is but does not go there. Without them, signed out, it says how to sign in: through the
// application, or the organization's own link (/o/<org>/login), never here, since nothing here says which organization
// the visitor belongs to; signed in, it is the account page.
func (m *Module) landing(w http.ResponseWriter, r *http.Request) {
	u := web.User(r)
	if !m.s.Cfg.Server.FindOrgByName {
		if u != nil {
			http.Redirect(w, r, web.OrgPath(u.OrgID, "/account"), http.StatusSeeOther)
			return
		}
		m.s.SignInElsewhere(w, r, http.StatusOK)
		return
	}
	d := homeData{Recent: m.recentOrgs(r)}
	if u != nil {
		d.Account = web.OrgPath(u.OrgID, "/account")
	}
	p := m.s.ServerPage(w, r, "Sign in", d)
	p.CSRF = m.s.AnonCSRF(w, r) // the name is looked up before any sign-in (CheckAnonCSRF)
	m.s.Render.Render(w, http.StatusOK, "home", p)
}

// findOrg handles POST /api-internal/find-org {"name": "..."}: the address of the sign-in page of the organization found
// by that name ({"next": "/o/<id>/login"}), and the organization remembered in the browser; or 404 for a name that
// finds none (msgNoSuchOrg), whatever the reason. Limited by address (FindTriesPerMinute).
func (m *Module) findOrg(w http.ResponseWriter, r *http.Request) {
	if !m.s.Cfg.Server.FindOrgByName {
		http.NotFound(w, r)
		return
	}
	if !m.anonOK(w, r) {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Name) == "" {
		writeErr(w, http.StatusUnprocessableEntity, "Enter your organization's name.", "name")
		return
	}
	if !m.findTry(w, r) {
		return
	}
	// What names no organization (model.NameFromInput: "") is looked up as a name, and finds none.
	o, err := m.s.Svc.OrgFoundByName(r.Context(), model.NameFromInput(in.Name))
	switch {
	case errors.Is(err, service.ErrNotFound):
		writeErr(w, http.StatusNotFound, msgNoSuchOrg, "name")
		return
	case err != nil:
		findUnavailable(w)
		return
	}
	m.rememberOrg(w, r, o)
	web.WriteJSON(w, http.StatusOK, map[string]string{"next": web.OrgPath(o.ID, "/login")})
}

// forgetOrg handles POST /api-internal/find-org/forget {"id": "<org id>"}: the organization is no longer offered
// in this browser. Forgetting one that is not offered changes nothing.
func (m *Module) forgetOrg(w http.ResponseWriter, r *http.Request) {
	if !m.s.Cfg.Server.FindOrgByName {
		http.NotFound(w, r)
		return
	}
	if !m.anonOK(w, r) {
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &in) {
		return
	}
	var entries []string
	for _, ro := range m.recentOrgs(r) {
		if ro.ID != in.ID {
			entries = append(entries, ro.entry)
		}
	}
	m.writeRecentOrgs(w, entries)
	web.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// findTry counts a lookup by name against the address's FindTriesPerMinute and answers 429 past it; the first
// refusal of a minute is audited (login.limited, a server event: no organization is involved). A counter that fails
// refuses, as the sign-in limits do.
func (m *Module) findTry(w http.ResponseWriter, r *http.Request) bool {
	n, err := m.s.Eph.Incr(r.Context(), nsRate, "find-org|"+web.RateKeyIP(r), 1, time.Minute)
	if err != nil {
		findUnavailable(w)
		return false
	}
	if n <= FindTriesPerMinute {
		return true
	}
	if n == FindTriesPerMinute+1 {
		a := &service.Actor{IP: web.ClientIP(r), Name: "anonymous"}
		m.s.Svc.Audit(r.Context(), a, "", "login.limited", web.ClientIP(r), map[string]string{
			"limit": "find_org", "per_minute": strconv.Itoa(FindTriesPerMinute)})
	}
	w.Header().Set("Retry-After", "60")
	writeErr(w, http.StatusTooManyRequests, "Too many attempts. Please wait a minute and try again.", "")
	return false
}

// findUnavailable answers a lookup the server cannot make now (a store or counter that fails).
func findUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	writeErr(w, http.StatusServiceUnavailable, "The server cannot look up organizations right now. Please try again in a moment.", "")
}

// initial is the first letter of name, upper case, for an avatar ("?" for a name without one).
func initial(name string) string {
	for _, c := range name {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			return strings.ToUpper(string(c))
		}
	}
	return "?"
}
