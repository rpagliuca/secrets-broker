package broker

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const yesLoginHost = "security.example.org"

// yesPlatform is a fake security service and platform behind one origin:
// the security service answers on yesLoginHost, the platform on goodHost.
type yesPlatform struct {
	mu       sync.Mutex
	logins   int
	upgrades int
	exp      int64
	mfa      string // the one-time code the sign-in requires, when set
	valid    map[string]bool
	seen     []http.Header // headers of the platform requests
}

func yesJWT(claims map[string]any) string {
	payload, _ := json.Marshal(claims)
	return "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2lnbmF0dXJlLTAxMjM0NTY3ODk"
}

func (p *yesPlatform) handler(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var body map[string]any
	if r.Method == http.MethodPost {
		json.NewDecoder(r.Body).Decode(&body)
	}
	if strings.HasPrefix(r.Host, yesLoginHost) {
		switch r.URL.Path {
		case "/login":
			if body["email"] != "rafael@example.com" || body["password"] != secretValue {
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"success":false,"message":"wrong password `+fmt.Sprint(body["password"])+`"}`)
				return
			}
			if p.mfa != "" && body["mfa_code"] != p.mfa {
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"success":false,"message":"mfa_required"}`)
				return
			}
			p.logins++
			fmt.Fprintf(w, `{"success":true,"data":{"token":%q,"available_credentials":{"credential_list":[
				{"user_uuid":"u-viewer","user_sid":"VIEWER","user_des":"Viewer","organization_uuid":"o-1","organization_sid":"ORG","organization_des":"Org","applicationsystem_uuid":"a-1","applicationsystem_sid":"APP","applicationsystem_des":"App"},
				{"user_uuid":"u-admin","user_sid":"ADMIN","user_des":"Administrator","organization_uuid":"o-1","organization_sid":"ORG","organization_des":"Org","applicationsystem_uuid":"a-1","applicationsystem_sid":"APP","applicationsystem_des":"App"}]}}}`,
				yesJWT(map[string]any{"step": "login", "n": p.logins}))
		case "/upgrade-token-with-credentials":
			creds, _ := body["credentials"].(map[string]any)
			if r.Header.Get("AUTH_TOKEN") == "" || body["token"] != r.Header.Get("AUTH_TOKEN") || creds["user_uuid"] != "u-admin" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			p.upgrades++
			tok := yesJWT(map[string]any{"expiration_date": p.exp, "n": p.upgrades, "credentials": creds})
			p.valid[tok] = true
			fmt.Fprintf(w, `{"success":true,"data":{"token":%q}}`, tok)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	p.seen = append(p.seen, r.Header.Clone())
	if !p.valid[r.Header.Get("AUTH_TOKEN")] {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"success":false}`)
		return
	}
	switch r.URL.Path {
	case "/echo-token":
		io.WriteString(w, "token: "+r.Header.Get("AUTH_TOKEN"))
	case "/revoke":
		delete(p.valid, r.Header.Get("AUTH_TOKEN"))
		io.WriteString(w, "revoked")
	default:
		io.WriteString(w, "objects")
	}
}

func yesCred() Credential {
	return Credential{
		Name: "svc", Hosts: []string{goodHost}, Groups: []string{"team-a"}, Scheme: "yes_security",
		Username: "rafael@example.com",
		YESSecurity: &YESSecurity{
			LoginURL:   "https://" + yesLoginHost + "/login",
			UpgradeURL: "https://" + yesLoginHost + "/upgrade-token-with-credentials",
			User:       "administrator", Organization: "ORG", ApplicationSystem: "app",
		},
	}
}

func newYESHarness(t *testing.T, p *yesPlatform, mutate ...func(*Credential)) *harness {
	cred := yesCred()
	for _, m := range mutate {
		m(&cred)
	}
	h := newHarness(t, cred, p.handler)
	tr := h.srv.Transport.(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		if a == yesLoginHost+":443" {
			a = goodHost + ":443"
		}
		return dial(ctx, network, a)
	}
	// The test certificate names only goodHost.
	tr.TLSClientConfig = &tls.Config{RootCAs: tr.TLSClientConfig.RootCAs, ServerName: goodHost}
	h.store.m["svc"] = Secret{Value: []byte(secretValue), Hosts: []string{goodHost, yesLoginHost}}
	return h
}

func (h *harness) yesGet(c *http.Client, path string, header http.Header) (int, string) {
	req, _ := http.NewRequest(http.MethodGet, "https://"+goodHost+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestYESSecuritySignsInAndSetsTheHeaders(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(2 * time.Hour).Unix()}
	h := newYESHarness(t, p)
	c := h.client("token-a")

	forged := http.Header{
		"AUTH_TOKEN":                           {"forged"},
		"Security_token_credentials_user_uuid": {"forged"},
		"OVERRIDE_ACS":                         {"forged"},
		"Authorization":                        {"Bearer forged"},
		"X-Other":                              {"kept"},
	}
	if code, body := h.yesGet(c, "/objects", forged); code != 200 || body != "objects" {
		t.Fatalf("got %d %q", code, body)
	}
	got := p.seen[0]
	for k, v := range got {
		if strings.Contains(strings.Join(v, ","), "forged") {
			t.Fatalf("forged header %s reached the platform: %v", k, v)
		}
		if strings.EqualFold(k, "OVERRIDE_ACS") {
			t.Fatalf("OVERRIDE_ACS reached the platform")
		}
	}
	if got.Get("X-Other") != "kept" || got.Get("Security_token_credentials_user_uuid") != "u-admin" ||
		got.Get("Security_token_credentials_organization_uuid") != "o-1" || got.Get("Security_token_credentials_applicationsystem_uuid") != "a-1" {
		t.Fatalf("headers at the platform: %v", got)
	}
	h.yesGet(c, "/objects", nil)
	if p.logins != 1 || p.upgrades != 1 {
		t.Fatalf("logins %d, upgrades %d: the token is reused", p.logins, p.upgrades)
	}
}

func TestYESSecurityNeverEchoesTheToken(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(2 * time.Hour).Unix()}
	h := newYESHarness(t, p)
	c := h.client("token-a")
	req, _ := http.NewRequest(http.MethodGet, "https://"+goodHost+"/echo-token", nil)
	resp, err := c.Do(req)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(body), "eyJ") {
			t.Fatalf("token reached the client: %q", body)
		}
	}
}

func TestYESSecuritySignsInAgainAfterARefusedToken(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(2 * time.Hour).Unix()}
	h := newYESHarness(t, p)
	c := h.client("token-a")
	h.yesGet(c, "/revoke", nil)
	// Signed in less than yesRetry ago: a 401 keeps the token.
	if code, _ := h.yesGet(c, "/objects", nil); code != http.StatusUnauthorized || p.logins != 1 {
		t.Fatalf("code %d, logins %d", code, p.logins)
	}
	h.srv.cacheMu.Lock()
	sess := h.srv.yesCache["svc"]
	sess.since = time.Now().Add(-2 * yesRetry)
	h.srv.yesCache["svc"] = sess
	h.srv.cacheMu.Unlock()
	h.yesGet(c, "/objects", nil) // 401 again, now old enough to drop
	if code, _ := h.yesGet(c, "/objects", nil); code != 200 || p.logins != 2 {
		t.Fatalf("code %d, logins %d: want a new sign-in", code, p.logins)
	}
}

func TestYESSecuritySignsInAgainBeforeExpiry(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(yesMargin + 2*time.Second).Unix()}
	h := newYESHarness(t, p)
	c := h.client("token-a")
	h.yesGet(c, "/objects", nil)
	h.srv.cacheMu.Lock()
	sess := h.srv.yesCache["svc"]
	sess.until = time.Now().Add(-time.Second)
	h.srv.yesCache["svc"] = sess
	h.srv.cacheMu.Unlock()
	h.yesGet(c, "/objects", nil)
	if p.logins != 2 {
		t.Fatalf("logins = %d, want 2", p.logins)
	}
}

func TestYESSecurityExplainsAMissingChoice(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(2 * time.Hour).Unix()}
	h := newYESHarness(t, p, func(c *Credential) { c.YESSecurity.User = "nobody" })
	code, body := h.yesGet(h.client("token-a"), "/objects", nil)
	if code != http.StatusBadGateway || !strings.Contains(body, "VIEWER (Viewer)") || strings.Contains(body, "eyJ") || strings.Contains(body, secretValue) {
		t.Fatalf("got %d %q", code, body)
	}
}

func TestYESSecurityHidesTheRefusalOfTheSignIn(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}}
	h := newYESHarness(t, p)
	h.store.m["svc"] = Secret{Value: []byte("wrong-password-0123456789"), Hosts: []string{goodHost, yesLoginHost}}
	code, body := h.yesGet(h.client("token-a"), "/objects", nil)
	if code != http.StatusBadGateway || strings.Contains(body, "wrong-password") {
		t.Fatalf("got %d %q", code, body)
	}
}

func TestYESSecurityNeedsTheSecretBoundToTheSecurityService(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}}
	h := newYESHarness(t, p)
	h.store.m["svc"] = Secret{Value: []byte(secretValue), Hosts: []string{goodHost}}
	if code, _ := h.yesGet(h.client("token-a"), "/objects", nil); code == 200 || p.logins != 0 {
		t.Fatalf("code %d, logins %d", code, p.logins)
	}
}

func TestYESSecurityConfig(t *testing.T) {
	ok := yesCred()
	if err := (&Config{Credentials: []Credential{ok}}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Credential){
		"security service as a host": func(c *Credential) { c.Hosts = append(c.Hosts, yesLoginHost) },
		"http login":                 func(c *Credential) { c.YESSecurity.LoginURL = "http://" + yesLoginHost + "/login" },
		"upgrade on another host":    func(c *Credential) { c.YESSecurity.UpgradeURL = "https://other.example.org/u" },
		"no username":                func(c *Credential) { c.Username = "" },
		"no choice":                  func(c *Credential) { c.YESSecurity.ApplicationSystem = "" },
		"block on another scheme":    func(c *Credential) { c.Scheme = "bearer"; c.Username = "" },
	} {
		c := yesCred()
		mutate(&c)
		if err := (&Config{Credentials: []Credential{c}}).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestYESSecurityWithMFASignsInOnlyWithTheTypedCode(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(2 * time.Hour).Unix(), mfa: "123456"}
	h := newYESHarness(t, p)
	withMFA := yesCred()
	withMFA.YESSecurity.MFA = true
	if err := h.srv.SetConfig(&Config{Credentials: []Credential{withMFA}, Approval: &Approval{Durations: []Duration{Duration(time.Hour)}}}); err != nil {
		t.Fatal(err)
	}
	c := h.client("token-a")

	if !h.srv.needsCode("svc") {
		t.Fatal("a yes_security credential with mfa must ask the approver for the code")
	}
	// Without a code typed at the approval, the broker never signs in on
	// its own.
	if code, body := h.yesGet(c, "/objects", nil); code != http.StatusBadGateway || !strings.Contains(body, "ask again") {
		t.Fatalf("without the code: %d %q", code, body)
	}
	if p.logins != 0 {
		t.Fatalf("signed in without the code: %d", p.logins)
	}

	cfg, _ := h.srv.state()
	cred := cfg.Credentials[0]
	if _, err := h.srv.unlockWithCode(Principal{ID: "agent-a", Groups: []string{"team-a"}}, "svc", "12345", time.Hour); err == nil {
		t.Fatal("a code that is not 6 digits must be refused")
	}
	if _, err := h.srv.unlockWithCode(Principal{ID: "agent-a", Groups: []string{"team-a"}}, "svc", "654321", time.Hour); err == nil {
		t.Fatal("a wrong code must leave the request waiting")
	}
	until, err := h.srv.unlockWithCode(Principal{ID: "agent-a", Groups: []string{"team-a"}}, "svc", "123456", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(p.exp, 0).Add(-yesMargin); !until.Equal(want) {
		t.Fatalf("the grant must end with the token: %v, want %v", until, want)
	}
	if code, body := h.yesGet(c, "/objects", nil); code != http.StatusOK || body != "objects" {
		t.Fatalf("with the token opened by the code: %d %q", code, body)
	}
	// A 401 does not drop it: the broker could not open another.
	h.yesGet(c, "/revoke", nil)
	if _, ok := h.srv.yesCached(yesKey(Principal{ID: "agent-a"}, &cred), &cred); !ok {
		t.Fatal("the token opened with the code was dropped")
	}
	// Another client does not ride on it.
	if _, ok := h.srv.yesCached(yesKey(Principal{ID: "agent-b"}, &cred), &cred); ok {
		t.Fatal("the token of one client served another")
	}
	if p.logins != 1 {
		t.Fatalf("logins = %d, want 1", p.logins)
	}
}

func TestYESSecurityMFANeedsApproval(t *testing.T) {
	cred := yesCred()
	cred.YESSecurity.MFA = true
	cfg := &Config{Credentials: []Credential{cred}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "needs approval") {
		t.Fatalf("without approval: %v", err)
	}
}

// A scope of a credential with mfa is granted with the code, rides on the
// token it opens, and allows only its rules; when the token is over, the
// grant of the scope ends with it.
func TestYESSecurityMFAScope(t *testing.T) {
	p := &yesPlatform{valid: map[string]bool{}, exp: time.Now().Add(2 * time.Hour).Unix(), mfa: "123456"}
	h := newYESHarness(t, p)
	withMFA := yesCred()
	withMFA.YESSecurity.MFA = true
	withMFA.Scopes = []Scope{{Name: "svc-filter", Rules: []ScopeRule{
		{Methods: []string{"POST"}, Paths: []string{"/objects/_filter"}},
	}}}
	if err := h.srv.SetConfig(&Config{Credentials: []Credential{withMFA}, Approval: &Approval{Durations: []Duration{Duration(time.Hour)}}}); err != nil {
		t.Fatal(err)
	}
	if !h.srv.needsCode("svc-filter") {
		t.Fatal("a scope of a credential with mfa must ask the approver for the code")
	}
	g, clk, _, _ := newTestGrants()
	// The grant ends with the token: the test clock must be before it.
	clk.t = time.Now()
	g.CodeHooks(h.srv.needsCode, h.srv.unlockWithCode)
	h.srv.Approver = g
	a := Principal{ID: "agent-a", Groups: []string{"team-a"}}
	id, err := g.Request(a, []string{"svc-filter"}, []string{goodHost}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Decide(id, time.Hour, "test"); err == nil {
		t.Fatal("granting the scope without the code must fail")
	}
	if err := g.DecideWith(id, time.Hour, "test", map[string]string{"svc-filter": "123456"}); err != nil {
		t.Fatal(err)
	}
	if p.logins != 1 {
		t.Fatalf("logins = %d, want 1", p.logins)
	}
	if code := raw(t, h, "POST", "/objects/_filter"); code != http.StatusOK {
		t.Fatalf("POST /objects/_filter = %d, want 200", code)
	}
	for _, tc := range []struct{ method, uri string }{
		{"POST", "/objects"},
		{"PATCH", "/objects/x"},
		{"GET", "/objects/_filter"},
		{"POST", "/objects/_filter/"},
		{"POST", "/objects/_filter/../x"},
		{"POST", "/objects//_filter"},
		{"POST", "/objects/_filter;x"},
	} {
		if code := raw(t, h, tc.method, tc.uri); code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", tc.method, tc.uri, code)
		}
	}

	// The token is over: the grant of the scope ends with it.
	cfg, _ := h.srv.state()
	cred := cfg.Credentials[0]
	h.srv.cacheMu.Lock()
	delete(h.srv.yesCache, yesKey(a, &cred))
	h.srv.cacheMu.Unlock()
	raw(t, h, "POST", "/objects/_filter")
	if g.Granted("agent-a", "svc-filter") {
		t.Fatal("the grant of the scope outlived the token opened with the code")
	}
}
