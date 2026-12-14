// Package service holds the business rules and role checks. Every handler (UI JSON API, SCIM, OAuth) goes through
// it for anything a permission applies to.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/paularlott/logger"
	"github.com/paularlott/quisora/internal/config"
	"github.com/paularlott/quisora/internal/metrics"
	"github.com/paularlott/quisora/internal/model"
	"github.com/paularlott/quisora/internal/secure"
	"github.com/paularlott/quisora/internal/store"
	"github.com/paularlott/quisora/internal/ttlcache"
)

var (
	ErrForbidden = errors.New("forbidden")
	ErrNotFound  = errors.New("not found")
	// ErrLimit: an organization's cap is reached (its self-registered applications nobody has used); try again later.
	ErrLimit      = errors.New("limit reached")
	ErrInvalid    = errors.New("invalid")
	ErrConflict   = errors.New("already exists")
	ErrStale      = errors.New("changed by someone else, reload and try again")
	ErrNotEmpty   = errors.New("organization still has users")
	ErrPrimaryOrg = errors.New("the primary organization cannot be deleted")
	// ErrOutcomeUnknown: the change was sent, and the node that decides it was lost before it answered: it may or may not
	// have been made (the next owner settles it, once or never). It is an ErrUnavailable too (try again shortly), but
	// what is not idempotent is read back first.
	ErrOutcomeUnknown = errors.New("the outcome of the change is not known")
	// ErrUnavailable: this server cannot make the change now (its store refused: store.ErrUnavailable). Nothing
	// changed (unless it is also an ErrOutcomeUnknown); try again shortly or through another server.
	ErrUnavailable = errors.New("this server cannot make changes now")
	// ErrBusy: this server is busy with work of the kind asked for (making pictures: ErrPictureBusy) and refused it at
	// once. Nothing changed; try again in a few seconds.
	ErrBusy = errors.New("this server is busy")
)

// Invalid returns an ErrInvalid with a field-specific message.
func Invalid(field, msg string) error { return &FieldError{Field: field, Msg: msg} }

// FieldError is a validation failure on one input field; errors.Is(err, ErrInvalid) is true.
type FieldError struct {
	Field string
	Msg   string
}

func (e *FieldError) Error() string        { return e.Field + ": " + e.Msg }
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }

// prefixField puts prefix before the field a FieldError names (the fields of a nested object, "service_account."),
// leaving any other error as it is.
func prefixField(prefix string, err error) error {
	var fe *FieldError
	if errors.As(err, &fe) {
		return Invalid(prefix+fe.Field, fe.Msg)
	}
	return err
}

// mapStore converts store errors to service errors.
func mapStore(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, store.ErrConflict):
		return ErrConflict
	case errors.Is(err, store.ErrStale):
		return ErrStale
	case errors.Is(err, store.ErrBadQuery):
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	case errors.Is(err, store.ErrUnconfirmed):
		return fmt.Errorf("%w: %w: %v", ErrOutcomeUnknown, ErrUnavailable, err)
	case errors.Is(err, store.ErrUnavailable):
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return err
}

// IsUnavailable reports whether err is the store's or the service's "try again": a read or write that could not be
// made now, not an answer about the thing asked for.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrUnavailable) || errors.Is(err, store.ErrUnavailable)
}

// Actor is who is making a request.
type Actor struct {
	UserID string
	OrgID  string
	Role   model.Role
	Name   string // for the audit log
	// Unscoped marks an actor with no scope limits: an interactive (browser session) user or the system. Every
	// other actor (an API token, an OAuth client) holds exactly Scopes: an actor built without either holds none.
	Unscoped bool
	Scopes   []string // the scopes of a token-authenticated actor (ignored when Unscoped)
	ClientID string   // set when acting as an OAuth client (client_credentials)
	// Owner is the organization a service account acts in as its owner, a super admin there for this request
	// (OwnerActor); "" for every other actor.
	Owner   string
	TokenID string // the personal API token the actor authenticated with: recorded with every audit event
	// App is the application (OAuth client id) a user acts through, such as an AI client of Quisora's MCP server:
	// recorded with every audit event, so what was done through it can be told apart and its access revoked.
	App string
	IP  string
	// Sources are the accounts the interactive session of a guest stands on (model.Session.Sources): what a personal
	// API token the actor makes stands on (model.APIToken.Sources).
	Sources []model.GuestSource
}

// CommandOrigin describes the command this process runs (quisora invite, restore, …) for the audit log: the
// operating-system user, the host and the process id (Service.Origin).
func CommandOrigin(command string) map[string]string {
	o := map[string]string{"command": command, "pid": strconv.Itoa(os.Getpid())}
	if u, err := user.Current(); err == nil {
		o["os_user"] = u.Username
	}
	if h, err := os.Hostname(); err == nil {
		o["host"] = h
	}
	return o
}

type commandKey struct{}

type commandInfo struct{ name, how string }

// WithCommand marks ctx as serving an operator's command that a running node carries out ("quisora invite" and "quisora
// sign-out" through the server, authenticated by the master key alone; "quisora force-start", by access to the node's
// data directory): the audit events the system records in it are attributed to that command (actor "command:<name>",
// the address a request came from, and the command and how it was authenticated in the detail), so an auditor can tell
// the operator's command from what the system does by itself.
func WithCommand(ctx context.Context, name, how string) context.Context {
	return context.WithValue(ctx, commandKey{}, commandInfo{name, how})
}

// System is an actor for internal operations (bootstrap, housekeeping).
var System = &Actor{Role: model.RoleSuperAdmin, Name: "system", Unscoped: true}

// HasScope reports whether the actor holds scope: an unscoped actor (interactive or the system) holds every scope,
// a token-authenticated one only those it was given.
func (a *Actor) HasScope(scope string) bool {
	return a.Unscoped || slices.Contains(a.Scopes, scope)
}

// Scoped reports whether the actor is limited to its Scopes (authenticated by a token).
func (a *Actor) Scoped() bool { return !a.Unscoped }

// personOrOwner reports whether a may make the changes to organization orgID that are a person's (its branding and
// email templates): any actor but a service account, and the service account that owns orgID (OwnerActor).
func (a *Actor) personOrOwner(orgID string) bool { return a.ClientID == "" || a.Owner == orgID }

// IsSuper reports whether the actor is a super admin (always a member of the primary org, but for the owner of an
// organization a service account created, OwnerActor, which is one in that organization only).
func (a *Actor) IsSuper() bool { return a != nil && a.Role == model.RoleSuperAdmin }

// Service is the business layer.
type Service struct {
	refusals        refusalLimiter // throttles refusal audit events (auditlimit.go)
	deviceStarts    refusalLimiter // throttles the audit events of public clients' device sign-ins started
	loginRefusals   loginLimiters  // throttles the sign-in pages' lockout refusal events that name no account, by address (auditlimit.go)
	accountRefusals loginLimiters  // and those of existing accounts
	loginFailures   loginLimiters  // throttles the sign-in pages' wrong-credential events of logins that name no account, by address
	accountFailures loginLimiters  // and those of existing accounts
	Cfg             *config.Config
	Store           store.Store
	Hasher          *secure.Hasher
	Sealer          *secure.Sealer
	// Log receives every audit event (group "audit") as well as the store, and any failure to store one.
	Log logger.Logger
	// AuditReader serves the audit pages (nil: this node's store) and AuditWriter takes audit events instead of the
	// store (nil: the store). Set by the app: every node of a gossip cluster (reader), VictoriaLogs (both).
	AuditReader AuditReader
	AuditWriter AuditWriter
	// Origin is set in a command's process (CommandOrigin): every audit event it records names who ran it and where,
	// and the system actor is shown as cli:<os user>@<host>.
	Origin map[string]string

	Orgs     *store.Table[model.Org, *model.Org]
	Users    *store.Table[model.User, *model.User]
	Groups   *store.Table[model.Group, *model.Group]
	Members  *store.Table[model.Member, *model.Member]
	Tenants  *store.Table[model.Tenant, *model.Tenant]
	Access   *store.Table[model.TenantAccess, *model.TenantAccess]
	Requests *store.Table[model.AccessRequest, *model.AccessRequest]
	// Verifications are caller verifications (call_verify.go).
	Verifications *store.Table[model.CallVerification, *model.CallVerification]
	// SenderCodes are sender codes (sender_codes.go).
	SenderCodes *store.Table[model.SenderCode, *model.SenderCode]
	Clients     *store.Table[model.Client, *model.Client]
	Providers   *store.Table[model.Provider, *model.Provider]
	Passkeys    *store.Table[model.Passkey, *model.Passkey]
	Identities  *store.Table[model.Identity, *model.Identity]
	Sessions    *store.Table[model.Session, *model.Session]
	Grants      *store.Table[model.Grant, *model.Grant]
	Consents    *store.Table[model.Consent, *model.Consent]
	APITokens   *store.Table[model.APIToken, *model.APIToken]
	Keys        *store.Table[model.SigningKey, *model.SigningKey]
	SSHCAKeys   *store.Table[model.SSHKey, *model.SSHKey]
	SSHCerts    *store.Table[model.SSHCert, *model.SSHCert]
	Audits      *store.Table[model.Audit, *model.Audit]
	Links       *store.Table[model.LinkToken, *model.LinkToken]
	SignIns     *store.Table[model.SignIn, *model.SignIn]
	OrgLogos    *store.Table[model.OrgLogo, *model.OrgLogo]
	EmailTpls   *store.Table[model.EmailTemplates, *model.EmailTemplates]
	Skins       *store.Table[model.Skin, *model.Skin]
	Locks       *store.Table[model.Lock, *model.Lock]
	Replays     *store.Table[model.Replay, *model.Replay]

	// SSHRevokedSignIns are the sign-ins taken back, whose certificates are revoked (RevokeSSHCertsFrom).
	SSHRevokedSignIns *store.Table[model.SSHRevokedSignIn, *model.SSHRevokedSignIn]
	// Pictures are users' profile pictures (pictures.go).
	Pictures *store.Table[model.UserPicture, *model.UserPicture]

	// PictureClient fetches the pictures given by URL (SCIM, sign-in providers): the guarded outbound client, set by
	// the app (nil: none is fetched).
	PictureClient *http.Client
	// Counters are the windowed counters of the short-lived state (ephemeral.Store) for the limits the service keeps
	// itself (PictureChangesPerHour); set by the app (nil: none is kept).
	Counters Counters

	ssh sshState // key changes and the revocation lists made on this node (ssh_keys.go, ssh_krl.go)

	members confirmedMembers // memberships a fresh read decided (membersAt)
	reseal  resealState      // where this node's master key re-seal stands (ResealSecrets)

	orgCache *ttlcache.Cache[*model.Org] // organizations by id and by name (Org, OrgByRef)
	orgMiss  *ttlcache.Cache[struct{}]   // references that named no organization (cachedOrg)
	// requestGroups are each organization's groups whose members may ask for access and the approver groups they
	// name; requestRoles whether each user asks and approves (AccessRequestRoles: the account menu). Both are kept an
	// hour and dropped whole when a group changes, here or on another node told of it (InvalidateRequestGroups): its
	// settings, or its members, whose changes are written on the group's record; a node never told of other nodes'
	// changes keeps them briefly (ShortRequestGroups). The pages and every call check the groups as they are.
	requestGroups *ttlcache.Cache[*requestGroups]
	requestRoles  *ttlcache.Cache[[3]bool]
	skinCache     *ttlcache.Cache[*model.Skin] // custom skins by name; nil: there is none (skin)
	primaryID     atomic.Pointer[string]       // the primary organization's id, once read (PrimaryOrgID)
	bg            background                   // Background work
	tokenTouching sync.Map                     // ids of API tokens whose last use is being recorded (touchAPIToken)

	// OnSessionsEnding is called just before sessions are ended (sessionIDs nil = every session and refresh grant
	// of the user), so relying parties can be sent back-channel logout tokens. Set by the app.
	OnSessionsEnding func(ctx context.Context, userID string, sessionIDs []string)
	// QueuesStale, when set, re-seals this node's queued items and returns how many of them still need a
	// previous master key (reported with the node's keys, ReportMasterKey: they keep the rotation unfinished), and how
	// many need one that is not configured (reported as a warning: they hold nothing back).
	QueuesStale func() (stale, lost int)

	// OnAppAccessEnding is called just before a user's grants to one client are removed (RevokeAppAccess), so that
	// client can be sent back-channel logout tokens and the grants stop working at once. Set by the app.
	OnAppAccessEnding func(ctx context.Context, userID, clientID string)
	// OnAccessRequest hears of access requests made, decided and ended early (the emails); nil: nobody.
	OnAccessRequest func(ctx context.Context, n AccessRequestNotice)
}

// Counters are windowed counters (ephemeral.Store's Incr): Incr adds delta to the count of key in namespace ns, which
// starts again after window, and returns the count.
type Counters interface {
	Incr(ctx context.Context, ns, key string, delta int64, window time.Duration) (int64, error)
}

// sessionsEnding runs the OnSessionsEnding hook if set.
func (s *Service) sessionsEnding(ctx context.Context, userID string, sessionIDs []string) {
	if s.OnSessionsEnding != nil {
		s.OnSessionsEnding(ctx, userID, sessionIDs)
	}
}

// SessionsEnding is called by the session manager before it deletes individual sessions.
func (s *Service) SessionsEnding(ctx context.Context, userID string, sessionIDs ...string) {
	s.sessionsEnding(ctx, userID, sessionIDs)
}

// New builds the service over s.
func New(cfg *config.Config, s store.Store, sealer *secure.Sealer) *Service {
	return &Service{
		Cfg: cfg, Store: s, Hasher: secure.NewHasher(cfg.Limits.PasswordWorkers), Sealer: sealer, Log: logger.NewNullLogger(),
		Orgs:          store.NewTable[model.Org](s),
		Users:         store.NewTable[model.User](s),
		Groups:        store.NewTable[model.Group](s),
		Members:       store.NewTable[model.Member](s),
		Tenants:       store.NewTable[model.Tenant](s),
		Access:        store.NewTable[model.TenantAccess](s),
		Requests:      store.NewTable[model.AccessRequest](s),
		Verifications: store.NewTable[model.CallVerification](s),
		SenderCodes:   store.NewTable[model.SenderCode](s),
		Clients:       store.NewTable[model.Client](s),
		Providers:     store.NewTable[model.Provider](s),
		Passkeys:      store.NewTable[model.Passkey](s),
		Identities:    store.NewTable[model.Identity](s),
		Sessions:      store.NewTable[model.Session](s),
		Grants:        store.NewTable[model.Grant](s),
		Consents:      store.NewTable[model.Consent](s),
		APITokens:     store.NewTable[model.APIToken](s),
		Keys:          store.NewTable[model.SigningKey](s),
		SSHCAKeys:     store.NewTable[model.SSHKey](s),
		SSHCerts:      store.NewTable[model.SSHCert](s),
		Audits:        store.NewTable[model.Audit](s),
		Links:         store.NewTable[model.LinkToken](s),
		SignIns:       store.NewTable[model.SignIn](s),
		OrgLogos:      store.NewTable[model.OrgLogo](s),
		EmailTpls:     store.NewTable[model.EmailTemplates](s),
		Skins:         store.NewTable[model.Skin](s),
		Locks:         store.NewTable[model.Lock](s),
		Replays:       store.NewTable[model.Replay](s),

		SSHRevokedSignIns: store.NewTable[model.SSHRevokedSignIn](s),
		Pictures:          store.NewTable[model.UserPicture](s),

		orgCache:  ttlcache.New[*model.Org](orgTTL, 20_000),
		orgMiss:   ttlcache.New[struct{}](orgTTL, 1_000),
		skinCache: ttlcache.New[*model.Skin](orgTTL, 1_000),

		requestGroups: ttlcache.New[*requestGroups](requestGroupsTTL, 20_000),
		requestRoles:  ttlcache.New[[3]bool](requestGroupsTTL, 100_000),
	}
}

// RequestInfo is the request an operation is made for, as the audit log records it. The web server puts one in
// every request's context (WithRequest); the session middleware and a sign-in fill in the session.
type RequestInfo struct {
	ID        string
	IP        string // the client address (web.ClientIP), for events whose actor carries none
	UserAgent string
	SessionID string
}

type requestKey struct{}

// WithRequest returns ctx carrying ri.
func WithRequest(ctx context.Context, ri *RequestInfo) context.Context {
	return context.WithValue(ctx, requestKey{}, ri)
}

// RequestFrom returns the request ctx was made for, or nil (a command, housekeeping).
func RequestFrom(ctx context.Context) *RequestInfo {
	ri, _ := ctx.Value(requestKey{}).(*RequestInfo)
	return ri
}

// AuditRefused records an API request (management API or SCIM) refused for the authenticated actor a: what it asked
// for and why it was refused. At most one per caller and reason per minute on each node (auditRefusal): a caller can
// repeat a refused request as fast as it likes.
func (s *Service) AuditRefused(ctx context.Context, a *Actor, method, path, reason string) {
	who := a.UserID + "|" + a.TokenID + "|" + a.ClientID + "|" + a.App
	s.auditRefusal(a.OrgID, "api|"+who+"|"+reason, func(detail map[string]string) {
		detail["reason"] = reason
		s.Audit(ctx, a, a.OrgID, "api.request.refused", method+" "+path, detail)
	})
}

// Audit records a security event. Failures are not fatal to the operation. An event whose target is a user is
// recorded with AuditUser.
func (s *Service) Audit(ctx context.Context, a *Actor, orgID, action, target string, detail map[string]string) {
	s.auditChange(ctx, a, change{orgID, action, target, detail, nil})
}

// AuditUser records a security event whose target is the user u, in u's organization: the event names u by username
// (as the log shows them) and by id, and is a super admin's event when u is one (model.Audit.SuperAdmin).
func (s *Service) AuditUser(ctx context.Context, a *Actor, u *model.User, action string, detail map[string]string) {
	s.auditChange(ctx, a, userChange(u, action, detail))
}

// AuditTargetUser returns the user with id userID as an event of organization orgID that targets them names them
// (AuditUser), for a caller that holds only the id: read from orgID's partition. One that is not there is named by
// its id; one that cannot be read is taken for a super admin, so that its event is never shown below them on a guess.
func (s *Service) AuditTargetUser(ctx context.Context, orgID, userID string) *model.User {
	u, err := s.Users.GetIn(ctx, orgID, userID)
	if err == nil {
		return u
	}
	role := model.RoleUser
	if !errors.Is(err, store.ErrNotFound) {
		role = model.RoleSuperAdmin
	}
	return &model.User{Meta: model.Meta{ID: userID}, OrgID: orgID, Username: userID, Role: role}
}

// auditChange records the event of c (Audit).
func (s *Service) auditChange(ctx context.Context, a *Actor, c change) {
	e, log, kv := s.auditEvent(ctx, a, c)
	if s.AuditWriter != nil { // VictoriaLogs: the database keeps none
		s.AuditWriter.WriteAudit(e)
		return
	}
	if err := s.Audits.Put(context.WithoutCancel(ctx), e); err != nil {
		log.WithError(err).Error("audit event not stored", kv...)
	}
}

// AuditStored records a security event as Audit does and reports whether it was stored: for an event whose record the
// caller keeps until it is in the audit log (an operator's forced start), which tries again later when it was not.
// With VictoriaLogs the event is handed to its writer, which never loses it silently (WriteAudit). The database's copy
// is this node's own (with gossip, every node keeps its own audit events).
func (s *Service) AuditStored(ctx context.Context, a *Actor, orgID, action, target string, detail map[string]string) error {
	e, log, kv := s.auditEvent(ctx, a, change{orgID, action, target, detail, nil})
	if s.AuditWriter != nil {
		s.AuditWriter.WriteAudit(e)
		return nil
	}
	if err := s.Audits.Put(context.WithoutCancel(ctx), e); err != nil {
		log.WithError(err).Error("audit event not stored", kv...)
		return err
	}
	return nil
}

// auditEvent makes the audit event of c, a security event (with its id and time), and writes it to the structured log;
// it returns the event and the log line's fields.
func (s *Service) auditEvent(ctx context.Context, a *Actor, c change) (*model.Audit, logger.Logger, []any) {
	if a == nil {
		a = System
	}
	orgID, action, target, detail := c.org, c.action, c.target, c.detail
	// The actor makes it a super admin's event when it is a super admin's account: an operator's restore carries the
	// role without one, and stays in view.
	super := a.UserID != "" && a.Role == model.RoleSuperAdmin
	targetID := ""
	if c.user != nil { // read now, not when the change was described: its write may have given the user its id
		targetID = c.user.ID
		if target == "" {
			target = c.user.Username
		}
		super = super || c.user.Role == model.RoleSuperAdmin
	}
	// Queryable audit fields are stored in VARCHAR(255) columns on MySQL/MariaDB.
	e := &model.Audit{OrgID: orgID, ActorID: a.UserID, Actor: clip(a.Name, 255), Action: clip(action, 255),
		Target: clip(target, 255), TargetID: targetID, IP: a.IP, Outcome: model.AuditOutcome(action),
		Detail: detail, Expires: time.Now().Add(time.Duration(s.Cfg.Audit.RetentionDays) * 24 * time.Hour),
		SuperAdmin: super}
	if o, _ := ctx.Value(outcomeKey{}).(string); o != "" { // a change whose outcome is not known (auditUnknown)
		e.Outcome = o
	}
	if a.ClientID != "" && e.Actor == "" {
		e.Actor = "client:" + a.ClientID
	}
	if a.TokenID != "" { // which of the owner's tokens did it (revoking that one is the answer to a misuse)
		d := make(map[string]string, len(detail)+1)
		maps.Copy(d, detail)
		d["token_id"] = a.TokenID
		e.Detail, detail = d, d
	}
	if a.Owner != "" { // a service account acting as a super admin of an organization it created (OwnerActor)
		d := make(map[string]string, len(detail)+1)
		maps.Copy(d, detail)
		d["acting_as"] = "owner"
		e.Detail, detail = d, d
	}
	if a.App != "" { // which application did it, for the user (revoking its access is the answer to a misuse)
		d := make(map[string]string, len(detail)+1)
		maps.Copy(d, detail)
		d["app"] = a.App
		e.Detail, detail = d, d
	}
	metrics.AuditEvents.Inc(e.Action, e.Outcome)
	if ri := RequestFrom(ctx); ri != nil {
		e.RequestID, e.UserAgent, e.SessionID = ri.ID, clip(ri.UserAgent, 512), ri.SessionID
		if e.IP == "" {
			e.IP = ri.IP
		}
	}
	if cmd, _ := ctx.Value(commandKey{}).(commandInfo); cmd.name != "" && a == System { // an operator's command, not the system's own work
		e.Actor = "command:" + cmd.name
		d := make(map[string]string, len(detail)+2)
		maps.Copy(d, detail)
		d["command"], d["authenticated"] = cmd.name, cmd.how
		e.Detail, detail = d, d
	}
	if len(s.Origin) > 0 { // a command: who ran it, where, as what
		if a == System {
			e.Actor = clip("cli:"+s.Origin["os_user"]+"@"+s.Origin["host"], 255)
		}
		d := make(map[string]string, len(detail)+len(s.Origin))
		maps.Copy(d, detail)
		maps.Copy(d, s.Origin)
		e.Detail, detail = d, d
	}
	if d := clipDetail(detail); d != nil {
		e.Detail, detail = d, d
	}
	// The structured log gets every event too: the trail survives a store failure, and a log pipeline sees it
	// without VictoriaLogs. A request that ends (the client went away) does not lose its audit record.
	kv := []any{"action", e.Action, "outcome", e.Outcome, "org", orgID, "actor", e.Actor, "actor_id", e.ActorID,
		"target", e.Target, "ip", e.IP}
	for k, v := range map[string]string{"target_id": e.TargetID, "request_id": e.RequestID, "user_agent": e.UserAgent,
		"session_id": e.SessionID} {
		if v != "" {
			kv = append(kv, k, v)
		}
	}
	for k, v := range detail {
		kv = append(kv, "detail."+k, v)
	}
	log := s.Log.WithGroup("audit")
	log.Info("audit", kv...)
	e.ID, e.Created = model.NewID(), time.Now().UTC() // (VictoriaLogs takes the event as it is)
	return e, log, kv
}

// clip shortens s to at most n bytes without splitting a UTF-8 sequence.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// An audit event's detail values are clipped at maxAuditDetailValue bytes each, and maxAuditDetail all together (keys
// included): many hold what the request sent (a login, an application's name or redirect URIs, a provider's error),
// some events anyone can cause, and each is kept for the audit retention (90 days by default), in the store, the
// structured log and VictoriaLogs. The caps are far above what any event of this server records (the inputs are
// bounded where they are taken; this is the bound for the ones that are not), so in practice only a value made to be
// long is clipped, and it is never clipped silently: a clipped value ends in "…", and the event's "clipped" detail
// (which no caller sets: the writer removes one a caller set, whether or not it clips anything) names each clipped key with its full length and the start of the
// SHA-256 of its full value, so an investigator sees that something was cut, and can match it against the value
// itself (the store's record, a proxy's log). A value that ends in "…" proves nothing by itself, since a request may
// send one: only the "clipped" detail says the writer cut it. Over the total cap, the longest values are the ones
// clipped, to one length for all of them (the longest that keeps the total within the cap): a short value is never
// cut to make room for a long one, so a request cannot pad one detail to push another (an address, a reason) out of
// the record. A key itself is never clipped (the code chooses keys, not the request).
const (
	maxAuditDetailValue = 4 << 10
	maxAuditDetail      = 16 << 10
	// auditClippedKey is the detail that names the clipped values (clipDetail).
	auditClippedKey = "clipped"
	// auditClippedRoom is what the total cap keeps for auditClippedKey's value.
	auditClippedRoom = 1 << 10
)

// clipDetail returns detail with its values clipped to the audit caps (maxAuditDetailValue, maxAuditDetail) and the
// clipped ones named in auditClippedKey, or nil when nothing needs clipping and detail has no auditClippedKey of its
// own (one a caller set, from whatever the request sent, is removed: only the writer says what it clipped). detail
// itself is not changed: callers share it.
func clipDetail(detail map[string]string) map[string]string {
	total, long := 0, false
	for k, v := range detail {
		total += len(k) + len(v)
		long = long || len(v) > maxAuditDetailValue
	}
	if total <= maxAuditDetail && !long {
		if _, set := detail[auditClippedKey]; set {
			out := maps.Clone(detail)
			delete(out, auditClippedKey)
			return out
		}
		return nil
	}
	keys := slices.DeleteFunc(slices.Collect(maps.Keys(detail)), func(k string) bool { return k == auditClippedKey })
	// The length every value is clipped to: maxAuditDetailValue, or less when the values at most that long would
	// still pass the total cap, the longest that fits (the values shorter than it whole, the others at it).
	room := maxAuditDetail - len(auditClippedKey) - auditClippedRoom
	lens := make([]int, 0, len(keys))
	for _, k := range keys {
		room -= len(k)
		lens = append(lens, min(len(detail[k]), maxAuditDetailValue))
	}
	slices.Sort(lens)
	level := maxAuditDetailValue
	for i, n := range lens {
		if rest := len(lens) - i; n*rest > room { // the rest cannot all have n: they share what is left
			level = max(room/rest, 0)
			break
		}
		room -= n
	}
	slices.Sort(keys)
	out := make(map[string]string, len(detail)+1)
	var clipped []string
	for _, k := range keys {
		v := detail[k]
		if len(v) > level {
			sum := sha256.Sum256([]byte(v))
			clipped = append(clipped, k+" ("+strconv.Itoa(len(v))+" bytes, sha256 "+hex.EncodeToString(sum[:8])+")")
			v = clip(v, max(level-len("…"), 0)) + "…"
		}
		out[k] = v
	}
	if len(clipped) > 0 {
		out[auditClippedKey] = clip(strings.Join(clipped, "; "), auditClippedRoom)
	}
	return out
}

type selfServiceKey struct{}

// SelfService marks ctx as the account page acting for its signed-in user after it verified the change (current
// password or a recent re-authentication). Only then may UpdateUser change the actor's own password or email.
func SelfService(ctx context.Context) context.Context {
	return context.WithValue(ctx, selfServiceKey{}, true)
}

func isSelfService(ctx context.Context) bool { v, _ := ctx.Value(selfServiceKey{}).(bool); return v }

// Bindings for sealed secrets (see secure.Sealer.SealFor).
func TOTPBinding(userID string) string        { return "user/" + userID + "/totp" }
func ProviderSecretBinding(id string) string  { return "provider/" + id + "/client_secret" }
func SigningKeyBinding(id string) string      { return "key/" + id + "/private" }
func SSHKeyBinding(id string) string          { return "sshkey/" + id + "/private" }
func IdentityRefreshBinding(id string) string { return "identity/" + id + "/refresh" }
func GrantKeyBinding(id string) string        { return "grant/" + id + "/refresh_key" }
