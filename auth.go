package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Optional Google OIDC sign-in for hosting the web console on a public URL.
// Without Google credentials the console is a local loopback tool with no sign-in.

const (
	googleIssuer       = "https://accounts.google.com"
	sessionCookie      = "__Host-vm-studio-session"
	loginCookie        = "__Host-vm-studio-login"
	sessionLifetime    = 7 * 24 * time.Hour
	loginLifetime      = 10 * time.Minute
	sqliteTime         = "2006-01-02T15:04:05Z"
	adminsSeedSource   = "ALLOWED_ADMINS"
	liveSessionRecheck = 15 * time.Second
)

// authConfig is the sign-in configuration read from the environment.
type authConfig struct {
	ClientID     string
	ClientSecret string
	PublicURL    *url.URL
	Admins       []string
	Issuer       string
}

// loadAuthConfig returns nil for local mode (no Google credentials).
func loadAuthConfig(getenv func(string) string) (*authConfig, error) {
	id, secret := strings.TrimSpace(getenv("GOOGLE_CLIENT_ID")), strings.TrimSpace(getenv("GOOGLE_CLIENT_SECRET"))
	if id == "" && secret == "" {
		return nil, nil
	}
	if id == "" || secret == "" {
		return nil, errors.New("set both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET for Google sign-in, or neither for local mode")
	}
	raw := strings.TrimSpace(getenv("VM_STUDIO_PUBLIC_URL"))
	if raw == "" {
		return nil, errors.New("Google sign-in needs VM_STUDIO_PUBLIC_URL, for example https://vm.example.org")
	}
	public, err := parsePublicURL(raw)
	if err != nil {
		return nil, err
	}
	list := getenv("ALLOWED_ADMINS")
	if strings.TrimSpace(list) == "" {
		list = getenv("allowed_admins")
	}
	admins, err := parseAdminList(list)
	if err != nil {
		return nil, err
	}
	return &authConfig{ClientID: id, ClientSecret: secret, PublicURL: public, Admins: admins, Issuer: googleIssuer}, nil
}

func parsePublicURL(raw string) (*url.URL, error) {
	invalid := errors.New("VM_STUDIO_PUBLIC_URL must be an origin such as https://vm.example.org, without a path")
	public, err := url.Parse(raw)
	if err != nil || public.Host == "" || public.User != nil || public.RawQuery != "" || public.Fragment != "" ||
		(public.Path != "" && public.Path != "/") {
		return nil, invalid
	}
	switch public.Scheme {
	case "https":
	case "http":
		// Plain HTTP only for trying sign-in on this computer.
		if !loopbackHost(public.Hostname()) {
			return nil, errors.New("VM_STUDIO_PUBLIC_URL must use https:// unless it points to localhost")
		}
	default:
		return nil, invalid
	}
	host := strings.ToLower(public.Host)
	// Browsers leave the default port out of Host and Origin.
	if port := public.Port(); (public.Scheme == "https" && port == "443") || (public.Scheme == "http" && port == "80") {
		host = strings.ToLower(public.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return &url.URL{Scheme: public.Scheme, Host: host}, nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseAdminList(value string) ([]string, error) {
	var admins []string
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		email, err := normalizeEmail(item)
		if err != nil {
			return nil, fmt.Errorf("ALLOWED_ADMINS: %w", err)
		}
		admins = append(admins, email)
	}
	return admins, nil
}

// normalizeEmail accepts a single plain address and lowercases it.
func normalizeEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	invalid := fmt.Errorf("%q is not a valid email address", value)
	if len(email) < 3 || len(email) > 254 {
		return "", invalid
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || parsed.Name != "" {
		return "", invalid
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || strings.Contains(domain, "@") || !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.ContainsAny(email, " \"\\<>()[]") {
		return "", invalid
	}
	return email, nil
}

// seedAdmins fills an empty admins table from ALLOWED_ADMINS. Once the table
// has rows the environment is ignored, so admins manage the list in the console.
func seedAdmins(ctx context.Context, db *sql.DB, admins []string) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM admins").Scan(&count); err != nil {
		return 0, err
	}
	if count > 0 {
		return count, nil
	}
	for _, email := range admins {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO admins (email, added_by) VALUES (?, ?)", email, adminsSeedSource); err != nil {
			return 0, err
		}
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM admins").Scan(&count); err != nil {
		return 0, err
	}
	if count > 0 {
		if err := bumpRevision(ctx, tx, "admins"); err != nil {
			return 0, err
		}
	}
	return count, tx.Commit()
}

type consoleAuth struct {
	db       *sql.DB
	public   *url.URL
	origin   string
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	loginKey []byte

	mu      sync.Mutex
	revoked chan struct{}
}

// newConsoleAuth seeds admins, refuses an empty admin list and discovers the
// OpenID provider.
func newConsoleAuth(ctx context.Context, config *authConfig, db *sql.DB) (*consoleAuth, error) {
	count, err := seedAdmins(ctx, db, config.Admins)
	if err != nil {
		return nil, fmt.Errorf("admins: %w", err)
	}
	if count == 0 {
		return nil, errors.New("Google sign-in needs at least one admin: set ALLOWED_ADMINS to a comma-separated list of emails")
	}
	discover, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(discover, config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("Google sign-in discovery: %w", err)
	}
	origin := config.PublicURL.String()
	// The login cookie is signed with a key derived from the client secret, so
	// a sign-in started before a restart still completes.
	mac := hmac.New(sha256.New, []byte(config.ClientSecret))
	mac.Write([]byte("vm-studio console login state v1"))
	auth := &consoleAuth{db: db, public: config.PublicURL, origin: origin, loginKey: mac.Sum(nil),
		oauth: &oauth2.Config{ClientID: config.ClientID, ClientSecret: config.ClientSecret, Endpoint: provider.Endpoint(),
			RedirectURL: origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID, "email"}},
		verifier: provider.Verifier(&oidc.Config{ClientID: config.ClientID}),
		revoked:  make(chan struct{})}
	_ = auth.deleteExpiredSessions(ctx)
	return auth, nil
}

func (a *consoleAuth) secure() bool { return a.public.Scheme == "https" }

// sweepSessions deletes expired sessions every hour.
func (a *consoleAuth) sweepSessions(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = a.deleteExpiredSessions(ctx)
			}
		}
	}()
}

func (a *consoleAuth) deleteExpiredSessions(ctx context.Context) error {
	_, err := a.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", time.Now().UTC().Format(sqliteTime))
	return err
}

// notifyRevoked wakes open live connections so they re-check their session.
func (a *consoleAuth) notifyRevoked() {
	a.mu.Lock()
	close(a.revoked)
	a.revoked = make(chan struct{})
	a.mu.Unlock()
}

func (a *consoleAuth) revocations() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.revoked
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomToken(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// sessionEmail returns the admin email for a valid session token, or "".
// The admins join means removing an admin ends their access at once.
func (a *consoleAuth) sessionEmail(ctx context.Context, token string) (string, error) {
	if token == "" || len(token) > 128 {
		return "", nil
	}
	var email string
	err := a.db.QueryRowContext(ctx, `SELECT admins.email FROM sessions JOIN admins ON admins.email = sessions.email
		WHERE sessions.token_hash = ? AND sessions.expires_at > ?`, hashToken(token), time.Now().UTC().Format(sqliteTime)).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return email, err
}

type sessionKey struct{}

func signedInEmail(r *http.Request) string {
	email, _ := r.Context().Value(sessionKey{}).(string)
	return email
}

// publicPath lists what a signed-out browser may load.
func publicPath(path string) bool {
	switch path {
	case "/signin", "/auth/login", "/auth/callback", "/auth/logout":
		return true
	}
	return slices.Contains(pwaAssets, path)
}

// require returns the request with the signed-in email, or answers 401 or a
// redirect to the sign-in page.
func (a *consoleAuth) require(w http.ResponseWriter, r *http.Request) (*http.Request, http.ResponseWriter, bool) {
	cookie, _ := r.Cookie(sessionCookie)
	token := ""
	if cookie != nil {
		token = cookie.Value
	}
	email, err := a.sessionEmail(r.Context(), token)
	if err != nil {
		webError(w, http.StatusInternalServerError, errors.New("could not check your session"))
		return nil, nil, false
	}
	if email == "" {
		if cookie != nil {
			a.clearCookie(w, sessionCookie)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			webError(w, http.StatusUnauthorized, errors.New("sign in to continue"))
		} else {
			http.Redirect(w, r, "/signin", http.StatusSeeOther)
		}
		return nil, nil, false
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, email))
	if r.URL.Path == "/api/live" {
		w = &liveSessionWriter{ResponseWriter: w, auth: a, token: token}
	}
	return r, w, true
}

// liveSessionWriter closes a live connection once its session ends.
type liveSessionWriter struct {
	http.ResponseWriter
	auth  *consoleAuth
	token string
}

func (w *liveSessionWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *liveSessionWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("connection does not support live updates")
	}
	conn, buffer, err := hijacker.Hijack()
	if err != nil {
		return nil, nil, err
	}
	watched := &watchedConn{Conn: conn, closed: make(chan struct{})}
	go w.auth.watchSession(watched, w.token)
	return watched, buffer, nil
}

type watchedConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *watchedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (a *consoleAuth) watchSession(conn *watchedConn, token string) {
	ticker := time.NewTicker(liveSessionRecheck)
	defer ticker.Stop()
	for {
		select {
		case <-conn.closed:
			return
		case <-a.revocations():
		case <-ticker.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		email, err := a.sessionEmail(ctx, token)
		cancel()
		if err == nil && email == "" {
			_ = conn.Close()
			return
		}
	}
}

func (a *consoleAuth) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(maxAge.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

func (a *consoleAuth) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// loginState travels in a signed, short-lived cookie between /auth/login and
// /auth/callback.
type loginState struct {
	State    string `json:"s"`
	Verifier string `json:"v"`
	Nonce    string `json:"n"`
	Expires  int64  `json:"e"`
}

func (a *consoleAuth) signLogin(state loginState) (string, error) {
	data, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(data)
	mac := hmac.New(sha256.New, a.loginKey)
	mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (a *consoleAuth) readLogin(r *http.Request) (loginState, bool) {
	var state loginState
	cookie, err := r.Cookie(loginCookie)
	if err != nil {
		return state, false
	}
	payload, signature, ok := strings.Cut(cookie.Value, ".")
	sum, decodeErr := base64.RawURLEncoding.DecodeString(signature)
	if !ok || decodeErr != nil {
		return state, false
	}
	mac := hmac.New(sha256.New, a.loginKey)
	mac.Write([]byte(payload))
	if !hmac.Equal(sum, mac.Sum(nil)) {
		return state, false
	}
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(data, &state) != nil || time.Now().Unix() > state.Expires ||
		state.State == "" || state.Verifier == "" || state.Nonce == "" {
		return loginState{}, false
	}
	return state, true
}

//go:embed web/signin.html
var signinTemplateSource string

var signinTemplate = template.Must(template.New("signin").Parse(signinTemplateSource))

type authPageData struct {
	Title, Message, Link, LinkText string
}

func authPage(w http.ResponseWriter, status int, data authPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = signinTemplate.Execute(w, data)
}

func signInFailed(w http.ResponseWriter, status int, message string) {
	authPage(w, status, authPageData{Title: "Sign-in failed", Message: message, Link: "/auth/login", LinkText: "Try again"})
}

func (a *consoleAuth) routes(mux *http.ServeMux, assets http.Handler) {
	mux.HandleFunc("GET /signin", func(w http.ResponseWriter, _ *http.Request) {
		authPage(w, http.StatusOK, authPageData{Title: "Sign in",
			Message: "Use a Google account on this console's admin list.", Link: "/auth/login", LinkText: "Sign in with Google"})
	})
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.logout)
}

func (a *consoleAuth) login(w http.ResponseWriter, r *http.Request) {
	state, err1 := randomToken(32)
	nonce, err2 := randomToken(32)
	if err := errors.Join(err1, err2); err != nil {
		signInFailed(w, http.StatusInternalServerError, "Could not start sign-in.")
		return
	}
	verifier := oauth2.GenerateVerifier()
	value, err := a.signLogin(loginState{State: state, Verifier: verifier, Nonce: nonce, Expires: time.Now().Add(loginLifetime).Unix()})
	if err != nil {
		signInFailed(w, http.StatusInternalServerError, "Could not start sign-in.")
		return
	}
	a.setCookie(w, loginCookie, value, loginLifetime)
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("prompt", "select_account")), http.StatusFound)
}

func (a *consoleAuth) callback(w http.ResponseWriter, r *http.Request) {
	login, ok := a.readLogin(r)
	a.clearCookie(w, loginCookie)
	query := r.URL.Query()
	if !ok || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(login.State)) != 1 {
		signInFailed(w, http.StatusBadRequest, "This sign-in expired or started in another browser. Start again.")
		return
	}
	if query.Get("error") != "" || query.Get("code") == "" {
		signInFailed(w, http.StatusBadRequest, "Google did not complete the sign-in.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	token, err := a.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(login.Verifier))
	if err != nil {
		log.Printf("sign-in: Google token exchange failed: %v", err)
		signInFailed(w, http.StatusBadGateway, "Google did not accept the sign-in. Try again.")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		log.Printf("sign-in: ID token rejected: %v", err)
		signInFailed(w, http.StatusBadRequest, "Google's sign-in response could not be verified. Try again.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(login.Nonce)) != 1 {
		signInFailed(w, http.StatusBadRequest, "Google's sign-in response did not match this browser. Try again.")
		return
	}
	var claims struct {
		Email    string `json:"email"`
		Verified any    `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil || claims.Email == "" {
		signInFailed(w, http.StatusBadRequest, "Google did not share an email address for this account.")
		return
	}
	email, err := normalizeEmail(claims.Email)
	if err != nil || (claims.Verified != true && claims.Verified != "true") {
		authPage(w, http.StatusForbidden, authPageData{Title: "Not allowed",
			Message: "This Google account does not have a verified email address.", Link: "/auth/login", LinkText: "Use another account"})
		return
	}
	var admin string
	err = a.db.QueryRowContext(ctx, "SELECT email FROM admins WHERE email = ?", email).Scan(&admin)
	if errors.Is(err, sql.ErrNoRows) {
		authPage(w, http.StatusForbidden, authPageData{Title: "Not allowed",
			Message: email + " is not on this console's admin list. Ask an admin to add it, or use another Google account.",
			Link:    "/auth/login", LinkText: "Use another account"})
		return
	}
	if err != nil {
		signInFailed(w, http.StatusInternalServerError, "Could not check the admin list.")
		return
	}
	session, err := randomToken(32)
	if err == nil {
		_, err = a.db.ExecContext(ctx, "INSERT INTO sessions (token_hash, email, expires_at) VALUES (?, ?, ?)",
			hashToken(session), admin, time.Now().Add(sessionLifetime).UTC().Format(sqliteTime))
	}
	if err != nil {
		signInFailed(w, http.StatusInternalServerError, "Could not start your session.")
		return
	}
	_ = a.deleteExpiredSessions(ctx)
	a.setCookie(w, sessionCookie, session, sessionLifetime)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *consoleAuth) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil && cookie.Value != "" && len(cookie.Value) <= 128 {
		if _, err := a.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE token_hash = ?", hashToken(cookie.Value)); err != nil {
			webError(w, http.StatusInternalServerError, errors.New("could not end your session"))
			return
		}
		a.notifyRevoked()
	}
	a.clearCookie(w, sessionCookie)
	webJSON(w, http.StatusOK, map[string]bool{"signed_out": true})
}

// Console endpoints for the session and the admin list.

func (c *vmConsole) sessionInfo(w http.ResponseWriter, r *http.Request) {
	if c.auth == nil {
		webJSON(w, http.StatusOK, map[string]string{"mode": "local"})
		return
	}
	webJSON(w, http.StatusOK, map[string]string{"mode": "google", "email": signedInEmail(r)})
}

type consoleAdmin struct {
	Email     string `json:"email"`
	AddedBy   string `json:"added_by"`
	CreatedAt string `json:"created_at"`
}

func listConsoleAdmins(ctx context.Context, db *sql.DB) ([]consoleAdmin, error) {
	rows, err := db.QueryContext(ctx, "SELECT email, added_by, created_at FROM admins ORDER BY email")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	admins := []consoleAdmin{}
	for rows.Next() {
		var admin consoleAdmin
		if err := rows.Scan(&admin.Email, &admin.AddedBy, &admin.CreatedAt); err != nil {
			return nil, err
		}
		admins = append(admins, admin)
	}
	return admins, rows.Err()
}

var (
	errAdminExists   = errors.New("that email is already an admin")
	errAdminMissing  = errors.New("that email is not an admin")
	errRemoveSelf    = errors.New("you cannot remove yourself")
	errRemoveLastOne = errors.New("keep at least one admin")
)

func addConsoleAdmin(ctx context.Context, db *sql.DB, email, by string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO admins (email, added_by) VALUES (?, ?)", email, by)
	if err != nil {
		return err
	}
	if added, err := result.RowsAffected(); err != nil {
		return err
	} else if added == 0 {
		return errAdminExists
	}
	if err := bumpRevision(ctx, tx, "admins"); err != nil {
		return err
	}
	return tx.Commit()
}

func removeConsoleAdmin(ctx context.Context, db *sql.DB, email, by string) error {
	if strings.EqualFold(email, by) {
		return errRemoveSelf
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists, count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(email = ?), 0) FROM admins", email).Scan(&count, &exists); err != nil {
		return err
	}
	if exists == 0 {
		return errAdminMissing
	}
	if count <= 1 {
		return errRemoveLastOne
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM admins WHERE email = ?", email); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE email = ? COLLATE NOCASE", email); err != nil {
		return err
	}
	if err := bumpRevision(ctx, tx, "admins"); err != nil {
		return err
	}
	return tx.Commit()
}

func (c *vmConsole) admins(w http.ResponseWriter, r *http.Request) {
	if c.auth == nil {
		webError(w, http.StatusNotFound, errors.New("admins are available only with Google sign-in"))
		return
	}
	if r.Method == http.MethodPost {
		var input struct {
			Email string `json:"email"`
		}
		if !decodeConsoleJSON(w, r, &input) {
			return
		}
		email, err := normalizeEmail(input.Email)
		if err != nil {
			webError(w, http.StatusBadRequest, errors.New("enter a valid email address"))
			return
		}
		err = addConsoleAdmin(r.Context(), c.auth.db, email, signedInEmail(r))
		if errors.Is(err, errAdminExists) {
			webError(w, http.StatusConflict, err)
			return
		}
		if err != nil {
			webError(w, http.StatusInternalServerError, errors.New("could not add the admin"))
			return
		}
	}
	admins, err := listConsoleAdmins(r.Context(), c.auth.db)
	if err != nil {
		webError(w, http.StatusInternalServerError, errors.New("could not read the admin list"))
		return
	}
	webJSON(w, http.StatusOK, map[string]any{"admins": admins, "self": signedInEmail(r)})
}

func (c *vmConsole) removeAdmin(w http.ResponseWriter, r *http.Request) {
	if c.auth == nil {
		webError(w, http.StatusNotFound, errors.New("admins are available only with Google sign-in"))
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	if !decodeConsoleJSON(w, r, &input) {
		return
	}
	email, err := normalizeEmail(input.Email)
	if err != nil {
		webError(w, http.StatusBadRequest, errors.New("enter a valid email address"))
		return
	}
	err = removeConsoleAdmin(r.Context(), c.auth.db, email, signedInEmail(r))
	switch {
	case errors.Is(err, errRemoveSelf), errors.Is(err, errRemoveLastOne):
		webError(w, http.StatusConflict, err)
		return
	case errors.Is(err, errAdminMissing):
		webError(w, http.StatusNotFound, err)
		return
	case err != nil:
		webError(w, http.StatusInternalServerError, errors.New("could not remove the admin"))
		return
	}
	c.auth.notifyRevoked()
	admins, err := listConsoleAdmins(r.Context(), c.auth.db)
	if err != nil {
		webError(w, http.StatusInternalServerError, errors.New("could not read the admin list"))
		return
	}
	webJSON(w, http.StatusOK, map[string]any{"admins": admins, "self": signedInEmail(r)})
}

// sameOrigin is the websocket origin check: the public URL with sign-in,
// otherwise the loopback address the browser used.
func (c *vmConsole) sameOrigin(r *http.Request) bool {
	if c.auth != nil {
		return r.Header.Get("Origin") == c.auth.origin
	}
	return r.Header.Get("Origin") == "http://"+r.Host
}

// listenAddress resolves serve's --listen and --port flags.
func listenAddress(listen string, port int, portSet, listenSet bool) (string, error) {
	if portSet && listenSet {
		return "", errors.New("use either --listen or --port")
	}
	if portSet {
		if port < 0 || port > 65535 {
			return "", errors.New("invalid port")
		}
		return net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), nil
	}
	_, value, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("--listen must be HOST:PORT: %w", err)
	}
	if number, err := net.LookupPort("tcp", value); err != nil || number < 0 || number > 65535 {
		return "", errors.New("invalid port")
	}
	return listen, nil
}

func listenIsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && host != "" && loopbackHost(host)
}

// healthz answers health checks without a session and reveals nothing else.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// serveLocked runs a deployment that has no sign-in settings yet: every page
// says the console is locked and no VM data or action is reachable.
func serveLocked(ctx context.Context, address string) error {
	assets, err := fs.Sub(webAssets, "web")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	mux.Handle("GET /signin.css", http.FileServer(http.FS(assets)))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		authPage(w, http.StatusServiceUnavailable, authPageData{Title: "Sign-in is not configured",
			Message: "This console stays locked until its operator sets GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and VM_STUDIO_PUBLIC_URL."})
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'")
		mux.ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	})
	defer stop()
	fmt.Printf("VM Studio · locked on %s until Google sign-in is configured\n", listener.Addr())
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
