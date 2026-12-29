package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const (
	testClientID     = "console-client.apps.example.org"
	testClientSecret = "fixture-client-secret"
	testPublicHost   = "vm.example.org"
	testOrigin       = "https://" + testPublicHost
)

// fakeGoogle is a minimal OpenID provider: discovery, JWKS and a token
// endpoint that checks PKCE and returns RS256 ID tokens.
type fakeGoogle struct {
	server *httptest.Server
	key    *rsa.PrivateKey

	mu        sync.Mutex
	grants    map[string]fakeGrant
	exchanges int
}

type fakeGrant struct {
	challenge, nonce, redirect string
	claims                     map[string]any
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeGoogle{key: key, grants: map[string]fakeGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		base := fake.server.URL
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize",
			"token_endpoint": base + "/token", "jwks_uri": base + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		encode := func(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig",
			"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, basic := r.BasicAuth()
		if !basic {
			id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		fake.mu.Lock()
		fake.exchanges++
		grant, found := fake.grants[r.PostForm.Get("code")]
		delete(fake.grants, r.PostForm.Get("code"))
		fake.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if id != testClientID || secret != testClientSecret || !found || r.PostForm.Get("grant_type") != "authorization_code" ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge || r.PostForm.Get("redirect_uri") != grant.redirect {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fixture-access", "token_type": "Bearer",
			"expires_in": 3600, "id_token": fake.sign(t, grant.claims)})
	})
	fake.server = httptest.NewServer(mux)
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *fakeGoogle) sign(t *testing.T, claims map[string]any) string {
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Error(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	payload := encode(map[string]string{"alg": "RS256", "kid": "test", "typ": "JWT"}) + "." + encode(claims)
	sum := sha256.Sum256([]byte(payload))
	signature, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Error(err)
	}
	return payload + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// authorize plays Google's consent screen and returns the callback path.
func (f *fakeGoogle) authorize(t *testing.T, location string, change func(map[string]any)) string {
	t.Helper()
	target, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, f.server.URL+"/authorize?") {
		t.Fatalf("sign-in did not redirect to the provider: %q", location)
	}
	query := target.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" || query.Get("nonce") == "" ||
		query.Get("state") == "" || query.Get("client_id") != testClientID || query.Get("scope") != "openid email" ||
		query.Get("redirect_uri") != testOrigin+"/auth/callback" || query.Get("response_type") != "code" {
		t.Fatalf("authorization request is missing PKCE, nonce, state or scopes: %v", query)
	}
	now := time.Now()
	claims := map[string]any{"iss": f.server.URL, "aud": testClientID, "sub": "1234", "iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(), "nonce": query.Get("nonce"), "email": "owner@example.org", "email_verified": true}
	if change != nil {
		change(claims)
	}
	code, _ := randomToken(16)
	f.mu.Lock()
	f.grants[code] = fakeGrant{challenge: query.Get("code_challenge"), nonce: query.Get("nonce"),
		redirect: query.Get("redirect_uri"), claims: claims}
	f.mu.Unlock()
	return "/auth/callback?" + url.Values{"code": {code}, "state": {query.Get("state")}}.Encode()
}

type authFixture struct {
	console *vmConsole
	handler http.Handler
	google  *fakeGoogle
	db      *sql.DB
}

func newAuthFixture(t *testing.T, admins ...string) *authFixture {
	t.Helper()
	google := newFakeGoogle(t)
	db, err := openStore(filepath.Join(t.TempDir(), "vm-studio.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	config := &authConfig{ClientID: testClientID, ClientSecret: testClientSecret,
		PublicURL: &url.URL{Scheme: "https", Host: testPublicHost}, Admins: admins, Issuer: google.server.URL}
	auth, err := newConsoleAuth(ctx, config, db)
	if err != nil {
		t.Fatal(err)
	}
	console := &vmConsole{ctx: ctx, activity: consoleActivity{Status: "idle"}, auth: auth}
	handler, err := console.handler("0.0.0.0:7742")
	if err != nil {
		t.Fatal(err)
	}
	return &authFixture{console: console, handler: handler, google: google, db: db}
}

func (f *authFixture) do(method, path string, cookies []*http.Cookie, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://"+testPublicHost+path, strings.NewReader(body))
	if method == http.MethodPost {
		request.Header.Set("Origin", testOrigin)
		request.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, request)
	return recorder
}

func responseCookie(response *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

// signIn runs the browser side of the flow and returns the callback response.
func (f *authFixture) signIn(t *testing.T, change func(map[string]any)) *httptest.ResponseRecorder {
	t.Helper()
	return f.signInWith(t, change, nil)
}

func (f *authFixture) signInWith(t *testing.T, change func(map[string]any), tamper func(string) string) *httptest.ResponseRecorder {
	t.Helper()
	start := f.do(http.MethodGet, "/auth/login", nil, "")
	login := responseCookie(start, loginCookie)
	if start.Code != http.StatusFound || login == nil || !login.HttpOnly || !login.Secure || login.SameSite != http.SameSiteLaxMode {
		t.Fatalf("login start = %d, cookie %+v", start.Code, login)
	}
	callback := f.google.authorize(t, start.Header().Get("Location"), change)
	if tamper != nil {
		callback = tamper(callback)
	}
	return f.do(http.MethodGet, callback, []*http.Cookie{login}, "")
}

func (f *authFixture) session(t *testing.T, email string) *http.Cookie {
	t.Helper()
	response := f.signIn(t, func(claims map[string]any) { claims["email"] = email })
	cookie := responseCookie(response, sessionCookie)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" || cookie == nil {
		t.Fatalf("sign-in for an admin = %d %s", response.Code, response.Body.String())
	}
	return cookie
}

func (f *authFixture) sessionCount(t *testing.T) int {
	t.Helper()
	var count int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestSignInAllowsListedAdmin(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org")
	response := f.signIn(t, func(claims map[string]any) { claims["email"] = "Owner@Example.org" })
	cookie := responseCookie(response, sessionCookie)
	if response.Code != http.StatusSeeOther || cookie == nil {
		t.Fatalf("callback = %d %s", response.Code, response.Body.String())
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" ||
		cookie.MaxAge != int(sessionLifetime.Seconds()) || len(cookie.Value) < 43 {
		t.Fatalf("session cookie attributes = %+v", cookie)
	}
	if cleared := responseCookie(response, loginCookie); cleared == nil || cleared.MaxAge >= 0 {
		t.Fatal("callback did not clear the login cookie")
	}
	var stored, expires string
	if err := f.db.QueryRow("SELECT token_hash, expires_at FROM sessions").Scan(&stored, &expires); err != nil {
		t.Fatal(err)
	}
	if stored != hashToken(cookie.Value) || stored == cookie.Value {
		t.Fatal("the sessions table must hold only the token hash")
	}
	if at, err := time.Parse(sqliteTime, expires); err != nil || at.Sub(time.Now()) < sessionLifetime-time.Minute {
		t.Fatalf("session expiry = %q", expires)
	}
	for _, path := range []string{"/", "/app.js", "/app.css"} {
		if got := f.do(http.MethodGet, path, []*http.Cookie{cookie}, ""); got.Code != http.StatusOK {
			t.Fatalf("GET %s with a session = %d", path, got.Code)
		}
	}
	info := f.do(http.MethodGet, "/api/session", []*http.Cookie{cookie}, "")
	if info.Code != http.StatusOK || !strings.Contains(info.Body.String(), `"email":"owner@example.org"`) ||
		!strings.Contains(info.Body.String(), `"mode":"google"`) {
		t.Fatalf("session info = %d %s", info.Code, info.Body.String())
	}
	headers := info.Header()
	if headers.Get("Strict-Transport-Security") == "" || headers.Get("Cache-Control") != "no-store" ||
		headers.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(headers.Get("Content-Security-Policy"), "connect-src 'self' wss://"+testPublicHost+";") {
		t.Fatalf("security headers = %v", headers)
	}

	logout := f.do(http.MethodPost, "/auth/logout", []*http.Cookie{cookie}, "{}")
	if logout.Code != http.StatusOK || f.sessionCount(t) != 0 {
		t.Fatalf("logout = %d, sessions left %d", logout.Code, f.sessionCount(t))
	}
	if got := f.do(http.MethodGet, "/api/session", []*http.Cookie{cookie}, ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("session after logout = %d", got.Code)
	}
}

func TestSignInRefusals(t *testing.T) {
	cases := []struct {
		name   string
		change func(map[string]any)
		tamper func(string) string
		status int
		text   string
	}{
		{name: "email not on the list", change: func(c map[string]any) { c["email"] = "stranger@example.org" },
			status: http.StatusForbidden, text: "stranger@example.org is not on this console&#39;s admin list"},
		{name: "unverified email", change: func(c map[string]any) { c["email_verified"] = false },
			status: http.StatusForbidden, text: "verified email"},
		{name: "missing email_verified", change: func(c map[string]any) { delete(c, "email_verified") },
			status: http.StatusForbidden, text: "verified email"},
		{name: "nonce mismatch", change: func(c map[string]any) { c["nonce"] = "another-nonce" },
			status: http.StatusBadRequest, text: "did not match this browser"},
		{name: "wrong audience", change: func(c map[string]any) { c["aud"] = "other-client.example.org" },
			status: http.StatusBadRequest, text: "could not be verified"},
		{name: "expired token", change: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
			status: http.StatusBadRequest, text: "could not be verified"},
		{name: "bad state", tamper: func(path string) string { return strings.Replace(path, "state=", "state=x", 1) },
			status: http.StatusBadRequest, text: "Start again"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthFixture(t, "owner@example.org")
			response := f.signInWith(t, tc.change, tc.tamper)
			if response.Code != tc.status || !strings.Contains(response.Body.String(), tc.text) {
				t.Fatalf("callback = %d %s", response.Code, response.Body.String())
			}
			if responseCookie(response, sessionCookie) != nil || f.sessionCount(t) != 0 {
				t.Fatal("a refused sign-in created a session")
			}
			if tc.tamper != nil && f.google.exchanges != 0 {
				t.Fatal("a bad state still exchanged the code")
			}
		})
	}
	t.Run("login cookie from another browser", func(t *testing.T) {
		f := newAuthFixture(t, "owner@example.org")
		start := f.do(http.MethodGet, "/auth/login", nil, "")
		callback := f.google.authorize(t, start.Header().Get("Location"), nil)
		forged := &http.Cookie{Name: loginCookie, Value: strings.Replace(responseCookie(start, loginCookie).Value, ".", "x.", 1)}
		for _, cookies := range [][]*http.Cookie{nil, {forged}} {
			if response := f.do(http.MethodGet, callback, cookies, ""); response.Code != http.StatusBadRequest || f.google.exchanges != 0 {
				t.Fatalf("callback without a valid login cookie = %d", response.Code)
			}
		}
	})
}

func TestEveryRouteNeedsASession(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org")
	pages := []string{"/", "/app.js", "/app.css", "/index.html", "/unknown"}
	api := []struct{ method, path string }{
		{"GET", "/api/live"}, {"GET", "/api/session"}, {"GET", "/api/admins"}, {"POST", "/api/admins"},
		{"POST", "/api/admins/remove"}, {"GET", "/api/vms"}, {"GET", "/api/activity"}, {"POST", "/api/action"},
		{"GET", "/api/hosts"}, {"GET", "/api/hosts/macstudio/guest-options"}, {"POST", "/api/hosts"},
		{"POST", "/api/hosts/macstudio/check"}, {"GET", "/api/relays"},
		{"GET", "/api/relay-host"}, {"POST", "/api/relay-host"}, {"POST", "/api/relay-host/check"},
		{"GET", "/api/dns-profiles"}, {"POST", "/api/dns-profiles"},
		{"POST", "/api/dns-zones"}, {"GET", "/api/domains"}, {"GET", "/api/domain-records"}, {"POST", "/api/ssh"},
		{"POST", "/api/ssh-handoff"}, {"GET", "/api/cloud-init"},
		{"POST", "/api/cloud-init"}, {"GET", "/api/ssh-keys"}, {"POST", "/api/ssh-keys"}, {"GET", "/api/unknown"},
	}
	for _, cookies := range [][]*http.Cookie{nil, {{Name: sessionCookie, Value: "forged-session-token"}}} {
		for _, path := range pages {
			response := f.do(http.MethodGet, path, cookies, "")
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/signin" {
				t.Fatalf("GET %s without a session = %d %q", path, response.Code, response.Header().Get("Location"))
			}
		}
		for _, route := range api {
			response := f.do(route.method, route.path, cookies, "{}")
			if response.Code != http.StatusUnauthorized || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("%s %s without a session = %d", route.method, route.path, response.Code)
			}
		}
	}
	for _, path := range []string{"/signin", "/signin.css"} {
		if response := f.do(http.MethodGet, path, nil, ""); response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, response.Code)
		}
	}
	if response := f.do(http.MethodGet, "/signin", nil, ""); !strings.Contains(response.Body.String(), `href="/auth/login"`) {
		t.Fatal("sign-in page has no sign-in link")
	}

	// A websocket upgrade without a session is refused before the handshake.
	server := httptest.NewServer(f.handler)
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/live"
	_, response, err := websocket.DefaultDialer.Dial(endpoint, http.Header{"Host": {testPublicHost}, "Origin": {testOrigin}})
	if err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatal("websocket without a session was not refused")
	}
	response.Body.Close()
}

func TestSignInModeRequestChecks(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org")
	cookie := f.session(t, "owner@example.org")
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7742/api/session", nil)
	request.AddCookie(cookie)
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("request for another Host = %d", recorder.Code)
	}
	for _, origin := range []string{"http://" + testPublicHost, "https://other.example.org", ""} {
		request := httptest.NewRequest(http.MethodPost, "http://"+testPublicHost+"/api/admins", strings.NewReader(`{"email":"new@example.org"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.AddCookie(cookie)
		recorder := httptest.NewRecorder()
		f.handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("POST from origin %q = %d", origin, recorder.Code)
		}
	}
	server := httptest.NewServer(f.handler)
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/live"
	header := http.Header{"Host": {testPublicHost}, "Origin": {"http://" + testPublicHost}, "Cookie": {cookie.String()}}
	if _, response, err := websocket.DefaultDialer.Dial(endpoint, header); err == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("websocket from a foreign origin was not refused")
	}
}

func TestRemovedAdminLosesAccess(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org", "helper@example.org")
	owner := f.session(t, "owner@example.org")
	helper := f.session(t, "helper@example.org")

	server := httptest.NewServer(f.handler)
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/live"
	socket, _, err := websocket.DefaultDialer.Dial(endpoint,
		http.Header{"Host": {testPublicHost}, "Origin": {testOrigin}, "Cookie": {helper.String()}})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var frame liveSnapshot
	_ = socket.SetReadDeadline(time.Now().Add(4 * time.Second))
	if err := socket.ReadJSON(&frame); err != nil {
		t.Fatal(err)
	}

	removed := f.do(http.MethodPost, "/api/admins/remove", []*http.Cookie{owner}, `{"email":"Helper@example.org"}`)
	if removed.Code != http.StatusOK || strings.Contains(removed.Body.String(), "helper@example.org") {
		t.Fatalf("remove admin = %d %s", removed.Code, removed.Body.String())
	}
	if got := f.do(http.MethodGet, "/api/vms", []*http.Cookie{helper}, ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("removed admin API call = %d", got.Code)
	}
	if got := f.do(http.MethodGet, "/", []*http.Cookie{helper}, ""); got.Code != http.StatusSeeOther {
		t.Fatalf("removed admin page load = %d", got.Code)
	}
	_ = socket.SetReadDeadline(time.Now().Add(4 * time.Second))
	for {
		if _, _, err := socket.ReadMessage(); err != nil {
			if netErr, ok := err.(interface{ Timeout() bool }); ok && netErr.Timeout() {
				t.Fatal("the removed admin's live connection stayed open")
			}
			break
		}
	}
	if got := f.do(http.MethodGet, "/api/session", []*http.Cookie{owner}, ""); got.Code != http.StatusOK {
		t.Fatalf("remaining admin = %d", got.Code)
	}
	var revision int
	if err := f.db.QueryRow("SELECT value FROM revisions WHERE area = 'admins'").Scan(&revision); err != nil || revision < 2 {
		t.Fatalf("admins revision = %d, %v", revision, err)
	}
	// A signed-in user who is no longer an admin cannot sign in again either.
	response := f.signIn(t, func(claims map[string]any) { claims["email"] = "helper@example.org" })
	if response.Code != http.StatusForbidden {
		t.Fatalf("removed admin sign-in = %d", response.Code)
	}
}

func TestExpiredSessionIsRefused(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org")
	cookie := f.session(t, "owner@example.org")
	if _, err := f.db.Exec("UPDATE sessions SET expires_at = ?", time.Now().Add(-time.Minute).UTC().Format(sqliteTime)); err != nil {
		t.Fatal(err)
	}
	if got := f.do(http.MethodGet, "/api/session", []*http.Cookie{cookie}, ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("expired session = %d", got.Code)
	}
	if err := f.console.auth.deleteExpiredSessions(context.Background()); err != nil || f.sessionCount(t) != 0 {
		t.Fatal("expired sessions were not deleted")
	}
}

func TestAdminsManagement(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org")
	owner := f.session(t, "owner@example.org")
	for _, body := range []string{`{"email":"not-an-email"}`, `{"email":"a b@example.org"}`, `{"email":"Name <x@example.org>"}`, `{"email":"x@localhost"}`} {
		if got := f.do(http.MethodPost, "/api/admins", []*http.Cookie{owner}, body); got.Code != http.StatusBadRequest {
			t.Fatalf("add %s = %d", body, got.Code)
		}
	}
	added := f.do(http.MethodPost, "/api/admins", []*http.Cookie{owner}, `{"email":"New@Example.org"}`)
	var list struct {
		Admins []consoleAdmin `json:"admins"`
		Self   string         `json:"self"`
	}
	if added.Code != http.StatusOK || json.Unmarshal(added.Body.Bytes(), &list) != nil || len(list.Admins) != 2 ||
		list.Admins[0].Email != "new@example.org" || list.Admins[0].AddedBy != "owner@example.org" || list.Self != "owner@example.org" ||
		list.Admins[1].AddedBy != adminsSeedSource || list.Admins[0].CreatedAt == "" {
		t.Fatalf("add admin = %d %s", added.Code, added.Body.String())
	}
	if got := f.do(http.MethodPost, "/api/admins", []*http.Cookie{owner}, `{"email":"new@example.org"}`); got.Code != http.StatusConflict {
		t.Fatalf("duplicate admin = %d", got.Code)
	}
	if got := f.do(http.MethodPost, "/api/admins/remove", []*http.Cookie{owner}, `{"email":"OWNER@example.org"}`); got.Code != http.StatusConflict ||
		!strings.Contains(got.Body.String(), "cannot remove yourself") {
		t.Fatalf("remove self = %d %s", got.Code, got.Body.String())
	}
	if got := f.do(http.MethodPost, "/api/admins/remove", []*http.Cookie{owner}, `{"email":"missing@example.org"}`); got.Code != http.StatusNotFound {
		t.Fatalf("remove missing admin = %d", got.Code)
	}
	if got := f.do(http.MethodPost, "/api/admins/remove", []*http.Cookie{owner}, `{"email":"new@example.org"}`); got.Code != http.StatusOK {
		t.Fatalf("remove admin = %d", got.Code)
	}
	// Only one admin remains: removing it is refused even for another caller.
	if err := removeConsoleAdmin(context.Background(), f.db, "owner@example.org", "ops@example.org"); err != errRemoveLastOne {
		t.Fatalf("remove last admin = %v", err)
	}
}

func TestSeedAdminsOnlyWhenEmpty(t *testing.T) {
	db, err := openStore(filepath.Join(t.TempDir(), "vm-studio.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if count, err := seedAdmins(ctx, db, nil); err != nil || count != 0 {
		t.Fatalf("empty seed = %d, %v", count, err)
	}
	if count, err := seedAdmins(ctx, db, []string{"first@example.org", "second@example.org"}); err != nil || count != 2 {
		t.Fatalf("first seed = %d, %v", count, err)
	}
	if count, err := seedAdmins(ctx, db, []string{"third@example.org"}); err != nil || count != 2 {
		t.Fatalf("second seed = %d, %v", count, err)
	}
	admins, err := listConsoleAdmins(ctx, db)
	if err != nil || len(admins) != 2 || admins[0].Email != "first@example.org" || admins[0].AddedBy != adminsSeedSource {
		t.Fatalf("admins = %+v, %v", admins, err)
	}

	empty, err := openStore(filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	config := &authConfig{ClientID: testClientID, ClientSecret: testClientSecret,
		PublicURL: &url.URL{Scheme: "https", Host: testPublicHost}, Issuer: "https://issuer.invalid"}
	if _, err := newConsoleAuth(ctx, config, empty); err == nil || !strings.Contains(err.Error(), "at least one admin") {
		t.Fatalf("sign-in with no admins = %v", err)
	}
}

func TestLoadAuthConfig(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	if config, err := loadAuthConfig(env(nil)); config != nil || err != nil {
		t.Fatalf("local mode = %+v, %v", config, err)
	}
	for _, values := range []map[string]string{
		{"GOOGLE_CLIENT_ID": testClientID},
		{"GOOGLE_CLIENT_SECRET": testClientSecret},
	} {
		_, err := loadAuthConfig(env(values))
		if err == nil || !strings.Contains(err.Error(), "set both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET") ||
			strings.Contains(err.Error(), testClientSecret) {
			t.Fatalf("one Google variable = %v", err)
		}
	}
	google := map[string]string{"GOOGLE_CLIENT_ID": testClientID, "GOOGLE_CLIENT_SECRET": testClientSecret}
	if _, err := loadAuthConfig(env(google)); err == nil || !strings.Contains(err.Error(), "VM_STUDIO_PUBLIC_URL") {
		t.Fatalf("missing public URL = %v", err)
	}
	for _, bad := range []string{"vm.example.org", "http://vm.example.org", "https://vm.example.org/console", "ftp://vm.example.org"} {
		google["VM_STUDIO_PUBLIC_URL"] = bad
		if _, err := loadAuthConfig(env(google)); err == nil {
			t.Fatalf("accepted public URL %q", bad)
		}
	}
	google["VM_STUDIO_PUBLIC_URL"] = "https://VM.example.org/"
	google["allowed_admins"] = "Owner@example.org, helper@example.org ops@example.org"
	config, err := loadAuthConfig(env(google))
	if err != nil || config.PublicURL.String() != testOrigin || strings.Join(config.Admins, ",") != "owner@example.org,helper@example.org,ops@example.org" {
		t.Fatalf("config = %+v, %v", config, err)
	}
	google["ALLOWED_ADMINS"] = "first@example.org"
	if config, err := loadAuthConfig(env(google)); err != nil || strings.Join(config.Admins, ",") != "first@example.org" {
		t.Fatalf("ALLOWED_ADMINS = %+v, %v", config, err)
	}
	google["ALLOWED_ADMINS"] = "first@example.org, nope"
	if _, err := loadAuthConfig(env(google)); err == nil {
		t.Fatal("accepted an invalid admin email")
	}
}

func TestServeRefusals(t *testing.T) {
	for _, name := range []string{"GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "VM_STUDIO_PUBLIC_URL", "ALLOWED_ADMINS", "allowed_admins"} {
		t.Setenv(name, "")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, listen := range []string{"0.0.0.0:0", ":0", "192.0.2.10:7742", "vm.example.org:7742"} {
		if err := serve(ctx, []string{"--listen", listen}); err == nil || !strings.Contains(err.Error(), "local mode only listens on loopback") {
			t.Fatalf("local mode --listen %s = %v", listen, err)
		}
	}
	if err := serve(ctx, []string{"--listen", "127.0.0.1:0", "--port", "0"}); err == nil {
		t.Fatal("accepted --listen with --port")
	}
	t.Setenv("GOOGLE_CLIENT_ID", testClientID)
	if err := serve(ctx, []string{"--listen", "0.0.0.0:0"}); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLIENT_SECRET") {
		t.Fatalf("one Google variable = %v", err)
	}
	t.Setenv("GOOGLE_CLIENT_ID", "")
	t.Setenv("GOOGLE_CLIENT_SECRET", testClientSecret)
	if err := serve(ctx, nil); err == nil || !strings.Contains(err.Error(), "GOOGLE_CLIENT_ID") || strings.Contains(err.Error(), testClientSecret) {
		t.Fatalf("one Google variable = %v", err)
	}
	if !listenIsLoopback("127.0.0.1:7742") || !listenIsLoopback("[::1]:7742") || !listenIsLoopback("localhost:7742") {
		t.Fatal("loopback addresses were refused")
	}
}

func TestLocalModeSession(t *testing.T) {
	console := &vmConsole{activity: consoleActivity{Status: "idle"}}
	handler, err := console.handler("127.0.0.1:7742")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7742"+path, nil))
		return recorder
	}
	if got := get("/api/session"); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"mode":"local"`) {
		t.Fatalf("local session = %d %s", got.Code, got.Body.String())
	}
	if got := get("/api/admins"); got.Code != http.StatusNotFound {
		t.Fatalf("local admins = %d", got.Code)
	}
	if got := get("/auth/login"); got.Code != http.StatusNotFound {
		t.Fatalf("local sign-in route = %d", got.Code)
	}
	if got := get("/"); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Local development: no sign-in.") ||
		got.Header().Get("Strict-Transport-Security") != "" ||
		!strings.Contains(got.Header().Get("Content-Security-Policy"), "connect-src 'self' ws://127.0.0.1:7742;") {
		t.Fatalf("local page = %d", got.Code)
	}
}

func TestLockedModeServesOnlyHealthAndLockedPage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	done := make(chan error, 1)
	go func() { done <- serveLocked(ctx, address) }()
	var health *http.Response
	for i := 0; i < 50; i++ {
		if health, err = http.Get("http://" + address + "/healthz"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || health.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %v %v", health, err)
	}
	health.Body.Close()
	for _, path := range []string{"/", "/api/vms", "/api/hosts", "/app.js"} {
		response, err := http.Get("http://" + address + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "Sign-in is not configured") {
			t.Fatalf("%s: %d %q", path, response.StatusCode, body)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestInstallableAppAssetsLoadSignedOut(t *testing.T) {
	f := newAuthFixture(t, "owner@example.org")
	types := map[string]string{"/manifest.webmanifest": "application/manifest+json", "/sw.js": "javascript",
		"/offline.html": "text/html", "/icon-192.png": "image/png", "/icon-512.png": "image/png",
		"/icon-maskable-512.png": "image/png", "/apple-touch-icon.png": "image/png", "/icon.svg": "image/svg+xml",
		"/favicon.svg": "image/svg+xml", "/favicon.ico": "image/"}
	for path, kind := range types {
		response := f.do(http.MethodGet, path, nil, "")
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), kind) {
			t.Fatalf("%s: %d %q", path, response.Code, response.Header().Get("Content-Type"))
		}
	}
	var manifest struct {
		Name, StartURL, Display string
		Icons                   []struct{ Src, Sizes, Purpose string }
	}
	response := f.do(http.MethodGet, "/manifest.webmanifest", nil, "")
	if err := json.Unmarshal(response.Body.Bytes(), &manifest); err != nil || manifest.Name != "VM Studio" || len(manifest.Icons) < 3 {
		t.Fatalf("manifest: %+v %v", manifest, err)
	}
	for _, icon := range manifest.Icons {
		if got := f.do(http.MethodGet, icon.Src, nil, ""); got.Code != http.StatusOK {
			t.Fatalf("manifest icon %s: %d", icon.Src, got.Code)
		}
	}
	for _, path := range []string{"/", "/app.js", "/api/vms"} {
		if got := f.do(http.MethodGet, path, nil, ""); got.Code == http.StatusOK {
			t.Fatalf("%s loaded without a session", path)
		}
	}
	if body := f.do(http.MethodGet, "/sw.js", nil, "").Body.String(); strings.Contains(body, "/api/") && !strings.Contains(body, "never caches VM data") {
		t.Fatal("the service worker must not cache API responses")
	}
}
