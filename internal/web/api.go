package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/hostzit/internal/auth"
	"github.com/max-zit/hostzit/internal/hosting"
	"github.com/max-zit/hostzit/internal/netacl"
	"github.com/max-zit/hostzit/internal/store"
)

// The REST API follows the conventions agreed with EmailZit (INTEGRATION.md
// P4): /api/v1, JSON with snake_case, RFC 3339 times, Bearer tokens with
// scopes, errors as {"error":{"code","message","field"}}, cursor pages,
// Idempotency-Key on creating POSTs, 202 + job for slow work.

type ctxAPIKey struct{}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

type apiErr struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

func apiError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiErr{"error": {Code: code, Message: msg}})
}

func apiFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, store.ErrConflict):
		apiError(w, http.StatusConflict, "conflict", "already exists")
	default:
		apiError(w, http.StatusBadRequest, "invalid", storeErr(err))
	}
}

func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	need := func(scope string, pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.apiAuth(scope, h)) }
	mux.HandleFunc("GET /api/v1/zit/info", s.apiInfoChecked)
	need("customers:read", "GET /api/v1/server/status", s.apiStatus)
	need("customers:read", "GET /api/v1/packages", s.apiPackages)
	need("customers:read", "GET /api/v1/customers", s.apiCustomers)
	need("customers:write", "POST /api/v1/customers", s.idempotent(s.apiCustomerCreate))
	need("customers:read", "GET /api/v1/customers/{id}", s.apiCustomer)
	need("customers:write", "PATCH /api/v1/customers/{id}", s.apiCustomerPatch)
	need("customers:write", "PUT /api/v1/customers/{id}/package", s.apiCustomerPackage)
	// suspend and unsuspend: customers:write, or the narrow customers:suspend
	// of a FullZit action token (nothing else accepts it)
	mux.Handle("POST /api/v1/customers/{id}/suspend", s.apiAuth("customers:write", s.apiCustomerStatus(store.StatusSuspended), store.ScopeSuspend))
	mux.Handle("POST /api/v1/customers/{id}/unsuspend", s.apiAuth("customers:write", s.apiCustomerStatus(store.StatusActive), store.ScopeSuspend))
	need("customers:write", "POST /api/v1/customers/{id}/terminate", s.apiCustomerStatus(store.StatusTerminated))
	need("usage:read", "GET /api/v1/customers/{id}/usage", s.apiUsage)
	need("sso:create", "POST /api/v1/customers/{id}/sso", s.apiSSO)
	need("customers:read", "GET /api/v1/jobs/{id}", s.apiJob)
	need("dns:mail", "GET /api/v1/domains/{domain}", s.apiDomain)
	need("dns:mail", "GET /api/v1/dns/zones/{zone}/owned/{owner}", s.apiOwned)
	need("dns:mail", "PUT /api/v1/dns/zones/{zone}/owned/{owner}", s.apiOwnedPut)
	need("dns:mail", "DELETE /api/v1/dns/zones/{zone}/owned/{owner}", s.apiOwnedPut)
	for _, f := range apiExtra {
		f(s, need)
	}
	// CONNECT v1 (FullZit): offer, code exchange and end
	mux.HandleFunc("GET /api/v1/connect", s.apiConnectOffer)
	mux.HandleFunc("POST /api/v1/connect/token", s.apiConnectToken)
	mux.HandleFunc("DELETE /api/v1/connect", s.apiConnectEnd)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "not_found", "unknown API path")
	})
	return mux
}

// apiAuth checks the token, its scope (or one of also), its address list
// and the user.
func (s *Server) apiAuth(scope string, next http.HandlerFunc, also ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			ip := clientIP(r)
			if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
				w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(until).Seconds())+1))
				apiError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts from this address")
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="HostZit"`)
			apiError(w, http.StatusUnauthorized, "unauthorized", "send an API token: Authorization: Bearer hzt_…")
			return
		}
		u, t, ok := s.apiTokenUser(w, r, tok)
		if !ok {
			return
		}
		// Every change needs an owner who may still write, whatever the
		// scope: dns:mail also writes (PUT/DELETE), and a token outlives
		// its owner's demotion to viewer.
		writes := r.Method != http.MethodGet && r.Method != http.MethodHead || strings.HasSuffix(scope, ":write") || scope == "sso:create"
		may := tokenMay(t, scope, writes)
		for _, sc := range also {
			may = may || t.HasScope(sc)
		}
		if !u.IsStaff() || !may || writes && !u.CanWrite() {
			apiError(w, http.StatusForbidden, "forbidden", "this token may not "+scope)
			return
		}
		ctx := context.WithValue(r.Context(), ctxUser, u)
		ctx = context.WithValue(ctx, ctxAPIKey{}, t)
		next(w, r.WithContext(ctx))
	})
}

// apiAdminOnly lets through only tokens whose owner is an administrator
// now (role admin, not operator or viewer): the same rule as the Import
// page of the panel. Used for the transfer receive and import (D28): a
// billing token of an operator with customers:write must not plant and
// import archives. The owner is read from the database at every call, so
// a demoted owner's token stops here at once.
func (s *Server) apiAdminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).IsAdmin() {
			apiError(w, http.StatusForbidden, "forbidden", "this call needs a token of an administrator with customers:write")
			return
		}
		next(w, r)
	}
}

// readScopes are the scopes whose reading calls the scope read covers: the
// billing API, not the DNS of the EmailZit link (dns:mail).
var readScopes = map[string]bool{"customers:read": true, "usage:read": true}

// tokenMay reports whether a token may make a call that needs scope: with
// that scope, or with read for a reading call of the billing API.
func tokenMay(t *store.APIToken, scope string, writes bool) bool {
	return t.HasScope(scope) || !writes && readScopes[scope] && t.HasScope(store.ScopeRead)
}

// apiTokenUser checks a sent token: the block of the address, the token,
// its expiry and its address list. A wrong or expired token counts as a
// failed sign-in of the address, except from a trusted API client, which
// gets a limit of its own instead (it must never lock out the address of a
// monitoring server). On failure it has answered.
func (s *Server) apiTokenUser(w http.ResponseWriter, r *http.Request, tok string) (*store.User, *store.APIToken, bool) {
	ctx := r.Context()
	ip := clientIP(r)
	if until := s.guard.blocked(ctx, ip); !until.IsZero() {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(until).Seconds())+1))
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts from this address")
		return nil, nil, false
	}
	trusted := s.trustedAPIClient(ctx, ip)
	if trusted {
		if wait := s.apiClientLimit.wait(ip); wait > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			apiError(w, http.StatusTooManyRequests, "rate_limited", "too many wrong API tokens from this address")
			return nil, nil, false
		}
	}
	u, t, err := s.store.UserByAPIToken(ctx, strings.TrimSpace(tok), ip)
	switch {
	case errors.Is(err, store.ErrBadToken):
		code, msg := "invalid_token", "invalid API token"
		if errors.Is(err, store.ErrTokenExpired) {
			code, msg = "expired_token", "the API token has expired"
		}
		_, isLink := s.linkOfTokenRef(ctx, t)
		switch {
		case errors.Is(err, store.ErrTokenOwner):
			// a real token of a FullZit connection whose approver is no
			// longer an administrator: not a guess, not counted
			s.log.Warn("FullZit connection token of a former administrator", "ip", ip)
		case isLink:
			// the token of an EmailZit link (its owner disabled, or it ran
			// out): EmailZit keeps sending it, which must never block its
			// address; the link's check shows the cause
			s.log.Warn("EmailZit link token refused", "ip", ip, "error", code)
		case errors.Is(err, store.ErrTokenOwnerDisabled):
			// a real token of a disabled administrator: not a guess
			s.log.Warn("API token of a disabled user", "ip", ip)
		case trusted:
			s.apiClientLimit.fail(ip)
			s.log.Warn("wrong API token from a trusted API client", "ip", ip, "error", code)
		default:
			s.guard.fail(ctx, ip, "", "", "API token")
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="HostZit", error="`+code+`"`)
		apiError(w, http.StatusUnauthorized, "unauthorized", msg)
		return nil, nil, false
	case errors.Is(err, store.ErrTokenAddress):
		// a valid token from the wrong address: not counted as a failed
		// sign-in, or a server whose second address is missing would
		// block itself
		s.log.Warn("API token used from an address it does not allow", "token", t.Name, "ip", ip)
		apiError(w, http.StatusForbidden, "forbidden_address", "the token may not be used from this address")
		return nil, nil, false
	case err != nil:
		s.log.Error("API sign-in", "err", err)
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return nil, nil, false
	}
	return u, t, true
}

func apiToken(r *http.Request) *store.APIToken {
	t, _ := r.Context().Value(ctxAPIKey{}).(*store.APIToken)
	return t
}

// ctxLocalPeer marks requests from the local API socket (the listener has
// checked the peer's uid with SO_PEERCRED); the value is the peer's name.
type ctxLocalPeer struct{}

// WithLocalPeer marks a connection of the local API socket.
func WithLocalPeer(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, ctxLocalPeer{}, name)
}

// LocalAPIHandler serves the local socket /run/hostzit-api/api.sock: for
// EmailZit on the same server the DNS part of the API (scope dns:mail)
// without a token, and the key HostZit signs its calls to that EmailZit
// with (localproof.go). Requests without a checked peer are refused.
func (s *Server) LocalAPIHandler() http.Handler {
	mux := http.NewServeMux()
	local := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := r.Context().Value(ctxLocalPeer{}).(string); !ok {
				apiError(w, http.StatusForbidden, "forbidden", "not a checked local peer")
				return
			}
			h(w, r)
		}))
	}
	local("GET /api/v1/zit/info", s.apiInfo)
	// the key of the proofs of calls to the EmailZit on this server
	local("GET /api/v1/zit/local-proof", s.apiLocalProof)
	local("GET /api/v1/domains/{domain}", s.apiDomain)
	local("GET /api/v1/dns/zones/{zone}/owned/{owner}", s.apiOwned)
	local("PUT /api/v1/dns/zones/{zone}/owned/{owner}", s.apiOwnedPut)
	local("DELETE /api/v1/dns/zones/{zone}/owned/{owner}", s.apiOwnedPut)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "not_found", "the local socket serves only the DNS API (dns:mail)")
	})
	return mux
}

func apiActor(r *http.Request) string {
	if p, ok := r.Context().Value(ctxLocalPeer{}).(string); ok {
		return p + " (local API socket)"
	}
	name := "-"
	if u := userFrom(r); u != nil {
		name = u.Username
	}
	if t := apiToken(r); t != nil {
		name += " (API token " + t.Name + ")"
	}
	return name
}

func (s *Server) apiAudit(r *http.Request, action, target, format string, args ...any) {
	s.auditAs(r, apiActor(r), action, target, format, args...)
}

// recorder keeps an answer for the idempotency store.
type recorder struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (rc *recorder) WriteHeader(code int) { rc.status = code; rc.ResponseWriter.WriteHeader(code) }
func (rc *recorder) Write(b []byte) (int, error) {
	rc.buf.Write(b)
	return rc.ResponseWriter.Write(b)
}

// idempotent answers a repeated request with the same Idempotency-Key
// (per token, 24 h) with the stored answer instead of doing it twice.
func (s *Server) idempotent(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		t := apiToken(r)
		if key == "" || t == nil {
			next(w, r)
			return
		}
		if len(key) > 200 {
			apiError(w, http.StatusBadRequest, "invalid", "Idempotency-Key is too long")
			return
		}
		// the key is reserved before the request runs (D21): the same key
		// sent twice in parallel runs once; the second gets 409 while the
		// first runs, and the first answer once it has finished
		state, st, body, err := s.store.ReserveIdempotent(r.Context(), t.ID, key)
		switch {
		case err != nil:
			s.log.Error("idempotency key", "err", err)
			apiError(w, http.StatusInternalServerError, "internal", "internal error")
			return
		case state == store.IdemDone:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(st)
			_, _ = w.Write(body) // #nosec G705 -- a stored JSON answer of this API, served as application/json
			return
		case state == store.IdemRunning:
			w.Header().Set("Retry-After", "2")
			apiError(w, http.StatusConflict, "idempotency_key_in_use", "a request with this Idempotency-Key is still running; send it again in a moment to get its answer")
			return
		}
		rc := &recorder{ResponseWriter: w, status: 200}
		finished := false
		defer func() {
			// a server error or a panic: the key is freed, a retry runs again
			if !finished {
				s.store.ReleaseIdempotent(context.WithoutCancel(r.Context()), t.ID, key)
			}
		}()
		next(rc, r)
		if rc.status < 500 {
			s.store.FinishIdempotent(context.WithoutCancel(r.Context()), t.ID, key, rc.status, rc.buf.Bytes())
			finished = true
		}
	}
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid JSON: " + err.Error())
	}
	return nil
}

// apiVersion is the version of the API under /api/v1: it grows by
// additions only (new calls, fields and scopes), listed in apiFeatures.
const apiVersion = "1.3"

// apiFeatures are the optional parts of the API this version has; other
// products use only what is listed here.
var apiFeatures = []string{"read_scope", "instance_id", "status_summary", "sites", "certificates", "trusted_api_clients", "token_step_up", "server", "events", "connect", "suspend_scope"}

func (s *Server) apiInfoFields(r *http.Request) map[string]any {
	return map[string]any{"product": "hostzit", "version": s.Version, "panel_url": s.hostingSettings(r.Context()).PanelURL,
		"api_version": apiVersion, "features": apiFeatures}
}

func (s *Server) apiInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.apiInfoFields(r))
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	counts, err := s.store.CustomerCounts(r.Context())
	if err != nil {
		apiFail(w, err)
		return
	}
	hs := s.hostingSettings(r.Context())
	out := map[string]any{"version": s.Version, "customers": counts, "mode": hs.Mode, "server": toAPIServer(hs)}
	if in, err := s.serverInfo(r.Context()); err == nil {
		out["services"], out["php_versions"], out["quota"], out["disks"], out["load"] = in.Services, in.PHPVersions, in.Quota, in.Disks, in.Load
		out["memory"] = map[string]int64{"total_mb": in.MemTotalMB, "available_mb": in.MemAvailMB}
	} else {
		out["helper_error"] = storeErr(err)
	}
	s.statusSummary(r.Context(), out)
	writeJSON(w, http.StatusOK, out)
}

type apiPackage struct {
	Slug      string         `json:"slug"`
	Name      string         `json:"name"`
	Limits    hosting.Limits `json:"limits"`
	MaxSites  int            `json:"max_sites"`
	MaxDBs    int            `json:"max_databases"`
	MaxZones  int            `json:"max_dns_zones"`
	Customers int            `json:"customers"`
}

func (s *Server) apiPackages(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Packages(r.Context())
	if err != nil {
		apiFail(w, err)
		return
	}
	out := []apiPackage{}
	for _, p := range list {
		out = append(out, apiPackage{Slug: p.Slug, Name: p.Name, Limits: p.Limits, MaxSites: p.MaxSites, MaxDBs: p.MaxDBs, MaxZones: p.MaxZones, Customers: p.Customers})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

type apiCustomerJSON struct {
	ID            string     `json:"id"`
	ExternalID    *string    `json:"external_id"`
	Username      string     `json:"username"`
	Number        int        `json:"number"`
	Package       string     `json:"package"`
	Status        string     `json:"status"`
	SuspendReason string     `json:"suspend_reason,omitempty"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	Sites         int        `json:"sites"`
	Ready         bool       `json:"ready"`
	Error         string     `json:"error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	TerminatedAt  *time.Time `json:"terminated_at,omitempty"`
	DeleteAfter   *time.Time `json:"delete_after,omitempty"`
	// Warnings: what went wrong after a change that was saved (a package
	// change whose websites could not all be set up again).
	Warnings []string `json:"warnings,omitempty"`
}

func toAPICustomer(c *store.Customer) apiCustomerJSON {
	return apiCustomerJSON{ID: c.UUID, ExternalID: c.ExternalID, Username: c.Username, Number: c.Number, Package: c.PackageSlug, Status: c.Status, SuspendReason: c.SuspendReason,
		Name: c.DisplayName, Email: c.Email, Sites: c.Sites, Ready: c.Applied, Error: c.ApplyError, CreatedAt: c.CreatedAt.UTC(), TerminatedAt: c.TerminatedAt, DeleteAfter: c.DeleteAfter}
}

func (s *Server) apiCustomers(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.FormValue("limit"))
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	after, _ := strconv.ParseInt(r.FormValue("cursor"), 10, 64)
	list, err := s.store.Customers(r.Context(), store.CustomerFilter{AfterID: after, Limit: limit + 1, Status: r.FormValue("status"), Query: searchText(r.FormValue("q"), 200)})
	if err != nil {
		apiFail(w, err)
		return
	}
	out := map[string]any{"items": []apiCustomerJSON{}}
	items := []apiCustomerJSON{}
	for i, c := range list {
		if i == limit {
			out["next_cursor"] = strconv.FormatInt(list[i-1].ID, 10)
			break
		}
		items = append(items, toAPICustomer(c))
	}
	out["items"] = items
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiLoad(w http.ResponseWriter, r *http.Request) *store.Customer {
	c, err := s.store.CustomerByRef(r.Context(), r.PathValue("id"))
	if err != nil {
		apiError(w, http.StatusNotFound, "customer_not_found", "no such customer")
		return nil
	}
	return c
}

func (s *Server) apiCustomer(w http.ResponseWriter, r *http.Request) {
	if c := s.apiLoad(w, r); c != nil {
		writeJSON(w, http.StatusOK, toAPICustomer(c))
	}
}

type apiCreate struct {
	ID         string `json:"id"` // customer UUID (optional)
	ExternalID string `json:"external_id"`
	Username   string `json:"username"`
	Package    string `json:"package"`
	Name       string `json:"name"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	Domain     string `json:"domain"`
	DNS        *bool  `json:"dns"`
	PHPVersion string `json:"php_version"`
}

func (s *Server) apiCustomerCreate(w http.ResponseWriter, r *http.Request) {
	var in apiCreate
	if err := readJSON(r, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	p, err := s.store.PackageBySlug(r.Context(), in.Package)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: "unknown package", Field: "package"}})
		return
	}
	if err := hosting.ValidNewAccount(in.Username); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: err.Error(), Field: "username"}})
		return
	}
	if in.Domain != "" {
		dom, err := hosting.NormalizeDomain(in.Domain)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: err.Error(), Field: "domain"}})
			return
		}
		if err := s.nameTaken(r.Context(), 0, dom); err != nil {
			writeJSON(w, http.StatusConflict, map[string]apiErr{"error": {Code: "domain_taken", Message: err.Error(), Field: "domain"}})
			return
		}
		// the same rules as a customer adding a website (D7): no name under
		// the server's own domain, and the ownership proof when it is on
		nc := &store.Customer{}
		if err := s.providerName(r.Context(), nc, dom); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: err.Error(), Field: "domain"}})
			return
		}
		if err := s.checkOwnership(r.Context(), nc, dom); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "domain_unverified", Message: err.Error(), Field: "domain"}})
			return
		}
	}
	if in.ID != "" {
		if _, err := s.store.CustomerByRef(r.Context(), in.ID); err == nil {
			apiError(w, http.StatusConflict, "conflict", "a customer with this id exists")
			return
		}
	}
	dns := in.DNS == nil || *in.DNS
	n := NewAccount{NewCustomer: store.NewCustomer{UUID: in.ID, ExternalID: in.ExternalID, Username: in.Username, PackageID: p.ID, DisplayName: in.Name, Email: in.Email,
		Password: in.Password, PHPVersion: in.PHPVersion}, Domain: in.Domain, DNS: dns}
	if n.UUID == "" {
		n.UUID = store.NewUUID()
	}
	// Quick checks now, so the portal gets a 400 instead of a failed job.
	if _, err := store.CleanEmail(in.Email); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: err.Error(), Field: "email"}})
		return
	}
	if _, err := s.store.CustomerByRef(r.Context(), in.Username); err == nil {
		writeJSON(w, http.StatusConflict, map[string]apiErr{"error": {Code: "conflict", Message: "the username is taken", Field: "username"}})
		return
	}
	// the job failed on this after the 202 (found on the first real server)
	if err := auth.CheckPasswordPolicy(in.Password); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: err.Error(), Field: "password"}})
		return
	}
	by := apiActor(r)
	j, err := s.runJob("customer.create", nil, in.Username, func(ctx context.Context) error {
		_, err := s.createAccount(ctx, by, n)
		if err == nil {
			_ = s.store.Audit(ctx, by, "api", "customer.create", "customer:"+in.Username, "package "+p.Slug+", domain "+in.Domain)
		}
		return err
	})
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": j.ID, "customer_id": n.UUID, "status": j.Status})
}

func (s *Server) apiCustomerPatch(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	var in struct {
		Name     *string `json:"name"`
		Email    *string `json:"email"`
		Password *string `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if in.Name != nil {
		c.DisplayName = *in.Name
	}
	if in.Email != nil {
		c.Email = *in.Email
	}
	if err := s.store.UpdateCustomer(r.Context(), c); err != nil {
		apiFail(w, err)
		return
	}
	if in.Password != nil {
		if err := s.store.SetPassword(r.Context(), c.UserID, *in.Password, false, ""); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: storeErr(err), Field: "password"}})
			return
		}
	}
	s.apiAudit(r, "customer.update", "customer:"+c.Username, "contact data changed (password: %v)", in.Password != nil)
	c, _ = s.store.CustomerByID(r.Context(), c.ID)
	writeJSON(w, http.StatusOK, toAPICustomer(c))
}

func (s *Server) apiCustomerPackage(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	var in struct {
		Package string `json:"package"`
	}
	if err := readJSON(r, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	p, err := s.store.PackageBySlug(r.Context(), in.Package)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]apiErr{"error": {Code: "invalid", Message: "unknown package", Field: "package"}})
		return
	}
	old := c.PackageSlug
	c.PackageID = p.ID
	if err := s.store.UpdateCustomer(r.Context(), c); err != nil {
		apiFail(w, err)
		return
	}
	c, _ = s.store.CustomerByID(r.Context(), c.ID)
	// the change is saved: it is audited and answered 200 also when some
	// websites could not be set up again (warnings); 502 only when the
	// account itself could not be applied
	fresh, _, siteErrs, err := s.applyPackageChange(r.Context(), apiActor(r), c.ID, c.PackageID)
	if fresh != nil {
		c = fresh
	}
	s.apiAudit(r, "customer.package", "customer:"+c.Username, "%s → %s", old, p.Slug)
	if err != nil {
		apiError(w, http.StatusBadGateway, "internal", storeErr(err))
		return
	}
	out := toAPICustomer(c)
	for _, e := range siteErrs {
		out.Warnings = append(out.Warnings, "website not set up again: "+storeErr(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiCustomerStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := s.apiLoad(w, r)
		if c == nil {
			return
		}
		var in struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength > 0 {
			if err := readJSON(r, &in); err != nil {
				apiError(w, http.StatusBadRequest, "invalid", err.Error())
				return
			}
		}
		if status == store.StatusSuspended && in.Reason == "" {
			in.Reason = "billing"
		}
		if c.Status == store.StatusTerminated && status != store.StatusTerminated {
			apiError(w, http.StatusConflict, "conflict", "the customer is terminated")
			return
		}
		// With four-eyes on, terminating waits for a second administrator
		// here too, like in the admin panel: purging can follow the
		// termination after the grace days, so one token must not do it.
		if status == store.StatusTerminated && s.fourEyes(r.Context()) {
			a, err := s.requestApproval(r, "customer.terminate", "customer:"+c.Username, "Terminate the customer "+c.Username,
				map[string]string{"customer": strconv.FormatInt(c.ID, 10), "reason": in.Reason})
			if err != nil {
				apiError(w, http.StatusConflict, "conflict", storeErr(err))
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"approval_id": a.ID, "status": "pending_approval"})
			return
		}
		// a deletion of the customer holds its status for hours: answered
		// now, not with a job that waits for it (setStatus refuses it too,
		// should a deletion start between here and the job)
		if _, busy := s.deleting.Load(c.ID); busy {
			apiError(w, http.StatusConflict, "conflict", errDeletionRunning.Error())
			return
		}
		by := apiActor(r)
		j, err := s.runJob("customer."+status, &c.ID, c.Username, func(ctx context.Context) error {
			err := s.setStatus(ctx, by, c, status, in.Reason)
			_ = s.store.Audit(ctx, by, "api", "customer.status", "customer:"+c.Username, c.Status+" → "+status+" ("+in.Reason+")")
			return err
		})
		if err != nil {
			apiFail(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job_id": j.ID, "status": j.Status})
	}
}

func (s *Server) apiUsage(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	p, _ := s.store.PackageByID(r.Context(), c.PackageID)
	u, err := s.store.LastUsage(r.Context(), c.ID)
	out := map[string]any{"customer_id": c.UUID}
	if err == nil {
		out["at"], out["disk_mb"], out["inodes"], out["databases_mb"], out["memory_mb"], out["cpu_seconds"], out["processes"] =
			u.At, u.DiskKB/1024, u.Inodes, u.DBB>>20, u.MemoryB>>20, u.CPUUsec/1_000_000, u.Tasks
	}
	if p != nil {
		out["limits"] = map[string]int{"disk_mb": p.Limits.DiskMB, "inodes": p.Limits.Inodes, "memory_mb": p.Limits.MemoryMB, "cpu_percent": p.Limits.CPUPercent,
			"sites": p.MaxSites, "databases": p.MaxDBs, "dns_zones": p.MaxZones}
	}
	sites, dbs, zones, _ := s.store.CountFor(r.Context(), c.ID)
	out["sites"], out["databases"], out["dns_zones"] = sites, dbs, zones
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiSSO(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoad(w, r)
	if c == nil {
		return
	}
	if c.Status != store.StatusActive {
		apiError(w, http.StatusConflict, "conflict", "the customer is "+c.Status)
		return
	}
	tok, exp, err := s.store.CreateSSOLink(r.Context(), c.UserID, "api:"+apiToken(r).Name)
	if err != nil {
		apiFail(w, err)
		return
	}
	s.apiAudit(r, "customer.sso", "customer:"+c.Username, "one-time sign-in link made")
	writeJSON(w, http.StatusCreated, map[string]any{"url": s.panelURL(r.Context(), r) + "/sso/" + tok, "expires_at": exp.UTC()})
}

func (s *Server) apiJob(w http.ResponseWriter, r *http.Request) {
	j, err := s.store.JobByID(r.Context(), r.PathValue("id"))
	if err != nil {
		apiFail(w, err)
		return
	}
	out := map[string]any{"id": j.ID, "kind": j.Kind, "status": j.Status, "created_at": j.CreatedAt.UTC()}
	if j.Error != "" {
		out["error"] = j.Error
	}
	// a source panel before 0.15 knows only "done" and "failed" for the
	// import of a move and polled "problems" until its 6 hours ran out;
	// "failed" keeps its account running (never suspended). Sources of
	// 0.15 and later announce that they know "problems".
	if j.Kind == "transfer.import" && j.Status == "problems" && !strings.Contains(r.Header.Get(jobStatesHeader), "problems") {
		out["status"] = "failed"
		out["error"] = "the account was imported with problems (" + j.Error + "); the account on the source keeps running"
	}
	if j.FinishedAt != nil {
		out["finished_at"] = j.FinishedAt.UTC()
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- for EmailZit (P5/P6)

func (s *Server) apiDomain(w http.ResponseWriter, r *http.Request) {
	d, err := hosting.NormalizeDomain(r.PathValue("domain"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	out := map[string]any{"domain": d, "dns_hosted": false}
	if z, err := s.store.ZoneFor(r.Context(), d); err == nil {
		if c, err := s.store.CustomerByID(r.Context(), z.CustomerID); err == nil {
			out["customer_id"], out["zone"], out["dns_hosted"] = c.UUID, z.Name, true
		}
	} else if x, err := s.store.SiteForName(r.Context(), d); err == nil {
		if c, err := s.store.CustomerByID(r.Context(), x.CustomerID); err == nil {
			out["customer_id"] = c.UUID
		}
	}
	// an EmailZit link learns only about the customers of its scope
	if id, ok := out["customer_id"].(string); !ok || !s.apiScopeAllows(r, id, false) {
		apiError(w, http.StatusNotFound, "not_found", "the domain is not on this server")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) ownedZone(w http.ResponseWriter, r *http.Request) (*store.Zone, string) {
	owner := r.PathValue("owner")
	if owner != "emailzit" {
		apiError(w, http.StatusForbidden, "forbidden", "unknown owner")
		return nil, ""
	}
	name, err := hosting.NormalizeDomain(r.PathValue("zone"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return nil, ""
	}
	z, err := s.store.ZoneByName(r.Context(), name)
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "the zone is not hosted here")
		return nil, ""
	}
	// an EmailZit link reads and writes only zones of its scope
	if c, err := s.store.CustomerByID(r.Context(), z.CustomerID); err != nil || !s.apiScopeAllows(r, c.UUID, r.Method != http.MethodGet) {
		apiError(w, http.StatusNotFound, "not_found", "the zone is not hosted here")
		return nil, ""
	}
	return z, owner
}

func (s *Server) apiOwned(w http.ResponseWriter, r *http.Request) {
	z, owner := s.ownedZone(w, r)
	if z == nil {
		return
	}
	recs, err := s.store.Records(r.Context(), z.ID)
	if err != nil {
		apiFail(w, err)
		return
	}
	out := []hosting.Record{}
	for _, x := range recs {
		if x.Owner == owner {
			out = append(out, x.Record)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": z.Name, "records": out})
}

func (s *Server) apiOwnedPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CustomerID string           `json:"customer_id"`
		Records    []hosting.Record `json:"records"`
	}
	var inErr error
	if r.Method == http.MethodPut {
		inErr = readJSON(r, &in)
		if inErr == nil && relayProof(in.Records) {
			s.apiRelayProof(w, r, in.CustomerID, in.Records[0])
			return
		}
	}
	z, owner := s.ownedZone(w, r)
	if z == nil {
		return
	}
	if r.Method == http.MethodPut {
		if inErr != nil {
			apiError(w, http.StatusBadRequest, "invalid", inErr.Error())
			return
		}
		c, err := s.store.CustomerByID(r.Context(), z.CustomerID)
		if err != nil || !strings.EqualFold(c.UUID, in.CustomerID) {
			apiError(w, http.StatusForbidden, "forbidden", "the zone belongs to another customer")
			return
		}
		if len(in.Records) > 200 {
			apiError(w, http.StatusBadRequest, "invalid", "too many records")
			return
		}
		for i := range in.Records {
			in.Records[i].Owner = owner
			c, err := hosting.CleanRecord(in.Records[i], z.Name)
			if err == nil {
				err = hosting.AllowedForEmailZit(c)
			}
			if err != nil {
				apiError(w, http.StatusBadRequest, "invalid", err.Error())
				return
			}
		}
	}
	conflicts, err := s.store.ReplaceOwnedRecords(r.Context(), z, owner, in.Records)
	if err != nil {
		apiFail(w, err)
		return
	}
	if err := s.applyZone(r.Context(), apiActor(r), z); err != nil {
		apiError(w, http.StatusBadGateway, "internal", storeErr(err))
		return
	}
	conflicts = s.dropCoveredSPF(r.Context(), z, conflicts)
	s.apiAudit(r, "dns.owned", "zone:"+z.Name, "%s published %d records (%d conflicts)", owner, len(in.Records), len(conflicts))
	if len(conflicts) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": apiErr{Code: "record_conflict", Message: "the customer has own records with these names"}, "conflicts": conflicts})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": z.Name, "records": len(in.Records)})
}

// dropCoveredSPF leaves EmailZit's SPF record out of the conflicts when the
// customer's own SPF already names everything it asks for. HostZit keeps the
// zone's SPF and adds EmailZit's relay to it itself (syncRelaySPF), so the
// record is not written, but nothing is missing either, and EmailZit should
// not show a conflict for a domain that works (joint test J1 on h1 ↔ e1).
func (s *Server) dropCoveredSPF(ctx context.Context, z *store.Zone, conflicts []hosting.Record) []hosting.Record {
	if len(conflicts) == 0 {
		return conflicts
	}
	rows, err := s.store.Records(ctx, z.ID)
	if err != nil {
		return conflicts
	}
	var own []string
	for _, r := range rows {
		if v := unquoteTXT(r.Content); r.Owner == "" && r.Name == "@" && r.Type == "TXT" && strings.HasPrefix(v, "v=spf1") {
			own = append(own, v)
		}
	}
	if len(own) != 1 {
		return conflicts // no SPF or several: a real conflict
	}
	var out []hosting.Record
	for _, c := range conflicts {
		if c.Name == "@" && c.Type == "TXT" && spfCovers(own[0], unquoteTXT(c.Content)) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// spfCovers reports whether the SPF record have names every mechanism of
// the SPF record want, apart from its "all".
func spfCovers(have, want string) bool {
	hf, wf := strings.Fields(strings.ToLower(have)), strings.Fields(strings.ToLower(want))
	if len(hf) == 0 || hf[0] != "v=spf1" || len(wf) == 0 || wf[0] != "v=spf1" {
		return false
	}
	got := map[string]bool{}
	for _, m := range hf[1:] {
		got[strings.TrimPrefix(m, "+")] = true
	}
	for _, m := range wf[1:] {
		m = strings.TrimPrefix(m, "+")
		if strings.TrimLeft(m, "~-?") == "all" {
			continue
		}
		if !got[m] {
			return false
		}
	}
	return true
}

// proofOwner owns the proof records EmailZit's relay asks for (EmailZit
// 0.11.1): _emailzit.<domain> of a website domain that has no mail on that
// EmailZit. They are kept apart from EmailZit's mail records, so a proof
// never replaces those, and one domain's proof never another's.
const proofOwner = "emailzit-proof"

// relayProof reports whether a write of EmailZit is the proof its relay
// asks for: exactly one _emailzit TXT record with a value EmailZit chose.
func relayProof(recs []hosting.Record) bool {
	if len(recs) != 1 {
		return false
	}
	x := recs[0]
	return strings.EqualFold(strings.TrimSpace(x.Name), "_emailzit") && strings.EqualFold(strings.TrimSpace(x.Type), "TXT") &&
		strings.HasPrefix(strings.Trim(strings.TrimSpace(x.Content), `"`), "emailzit-relay=")
}

// apiRelayProof publishes the proof record EmailZit's relay asks for before
// it takes the website mail of a domain without mail there: the public DNS
// then shows that this server holds the domain. The domain is a zone or any
// name in one (websites send from the subdomains of their domains too), and
// the record goes to _emailzit.<domain> in that zone. Allowed for the links
// that may write the customer's zones, and for the link that relays the
// website mail of the customers without EmailZit — for those customers, and
// for this one record only.
func (s *Server) apiRelayProof(w http.ResponseWriter, r *http.Request, customerID string, rec hosting.Record) {
	ctx := r.Context()
	if r.PathValue("owner") != "emailzit" {
		apiError(w, http.StatusForbidden, "forbidden", "unknown owner")
		return
	}
	name, err := hosting.NormalizeDomain(r.PathValue("zone"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	z, err := s.store.ZoneFor(ctx, name)
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", "the zone is not hosted here")
		return
	}
	c, err := s.store.CustomerByID(ctx, z.CustomerID)
	if err != nil || !s.proofAllowed(r, c.UUID) {
		apiError(w, http.StatusNotFound, "not_found", "the zone is not hosted here")
		return
	}
	if !strings.EqualFold(c.UUID, customerID) {
		apiError(w, http.StatusForbidden, "forbidden", "the zone belongs to another customer")
		return
	}
	rel := "_emailzit"
	if name != z.Name {
		rel += "." + strings.TrimSuffix(name, "."+z.Name)
	}
	clean, err := hosting.CleanRecord(hosting.Record{Name: rel, Type: "TXT", TTL: rec.TTL, Content: strings.TrimSpace(rec.Content)}, z.Name)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	// EmailZit asks again every few minutes while it waits for the public
	// DNS, and again when a proof is a week old. The same record changes
	// nothing then: no new serial, so the secondaries do not transfer the
	// zone again at the moment EmailZit looks the record up (J3 on h1 ↔ e1).
	if z.Applied && z.ApplyError == "" && s.proofPublished(ctx, z, clean) {
		writeJSON(w, http.StatusOK, map[string]any{"zone": z.Name, "records": 1})
		return
	}
	conflicts, err := s.store.ReplaceOwnedName(ctx, z, proofOwner, clean.Name, []hosting.Record{clean})
	if err != nil {
		apiFail(w, err)
		return
	}
	if err := s.applyZone(ctx, apiActor(r), z); err != nil {
		apiError(w, http.StatusBadGateway, "internal", storeErr(err))
		return
	}
	s.apiAudit(r, "dns.proof", "zone:"+z.Name, "EmailZit's relay proof %s published", hosting.FQDN(clean.Name, z.Name))
	if len(conflicts) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": apiErr{Code: "record_conflict", Message: "the customer has own records with these names"}, "conflicts": conflicts})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": z.Name, "records": 1})
}

// proofPublished reports whether the zone holds exactly this proof record
// under that name and no record of the customer's own competes with it.
func (s *Server) proofPublished(ctx context.Context, z *store.Zone, want hosting.Record) bool {
	rows, err := s.store.Records(ctx, z.ID)
	if err != nil {
		return false
	}
	n := 0
	for _, r := range rows {
		if r.Name != want.Name {
			continue
		}
		switch {
		case r.Owner == proofOwner:
			if r.Type != want.Type || r.Content != want.Content || r.TTL != want.TTL {
				return false
			}
			n++
		case r.Owner == "" && (r.Type == want.Type || r.Type == "CNAME"):
			return false
		}
	}
	return n == 1
}

// ---- tokens on the account page

func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	how, err := s.confirmTokenStepUp(r)
	if err != nil {
		s.showAccount(w, r, http.StatusUnauthorized, &accountData{}, err.Error())
		return
	}
	var scopes []string
	for _, sc := range store.Scopes {
		if r.FormValue("scope_"+sc) != "" {
			scopes = append(scopes, sc)
		}
	}
	allowed := netacl.Split(r.FormValue("allowed"))
	id, tok, err := s.store.CreateAPIToken(r.Context(), u.ID, r.FormValue("name"), formInt(r, "days"), scopes, allowed)
	if err != nil {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, storeErr(err))
		return
	}
	s.audit(r, "api.token.create", "user:"+u.Username, "API token #%d %q created (%s)%s, confirmed by %s", id, r.FormValue("name"), strings.Join(scopes, " "), tokenFrom(allowed), how)
	s.showAccount(w, r, http.StatusOK, &accountData{NewToken: tok}, "")
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	name, err := s.store.DeleteAPIToken(r.Context(), u.ID, id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.audit(r, "api.token.delete", "user:"+u.Username, "API token #%d %q revoked", id, name)
	_ = s.store.DropEmptyConnectLinks(r.Context())
	s.linkTokenRevoked(r.Context(), id)
	s.redirect(w, r, "/account#api", "API token revoked.")
}

var apiExtra []func(s *Server, need func(scope, pattern string, h http.HandlerFunc))

// tokenFrom describes a token's address list for the audit log.
func tokenFrom(allowed []string) string {
	if len(allowed) == 0 {
		return ""
	}
	return ", only from " + strings.Join(allowed, " ")
}

// apiInfoChecked answers /zit/info without a token, as before, but checks
// a token that is sent: the other product tests a new token with it
// (EmailZit at the pairing), so a wrong one must not pass. With a valid
// token the answer adds the id of this installation and what the token is.
func (s *Server) apiInfoChecked(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		s.apiInfo(w, r)
		return
	}
	_, t, ok := s.apiTokenUser(w, r, tok)
	if !ok {
		return
	}
	out := s.apiInfoFields(r)
	id, err := s.store.InstanceID(r.Context())
	if err != nil {
		s.log.Error("instance id", "err", err)
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	scopes := t.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	var exp *time.Time
	if t.ExpiresAt != nil {
		e := t.ExpiresAt.UTC()
		exp = &e
	}
	out["instance_id"] = id
	out["server"] = toAPIServer(s.hostingSettings(r.Context()))
	out["token"] = map[string]any{"name": t.Name, "scopes": scopes, "expires_at": exp}
	writeJSON(w, http.StatusOK, out)
}
