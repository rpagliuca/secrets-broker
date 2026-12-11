package web

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/descope/virtualwebauthn"
	"github.com/rpagliuca/secrets-broker/broker"
)

const (
	testOrigin = "https://sb.example.test"
	testEmail  = "owner@example.test"
)

// fake is a fake broker that records what the panel told it to do.
type fake struct {
	mu        sync.Mutex
	requests  []broker.Request
	grants    []broker.Grant
	events    []broker.Event
	approved  []string
	denied    []string
	revoked   []string
	blocked   []broker.Block
	unblocked []string
	released  []string
	noRelease bool // a broker without "release"
	unsealed  [][]byte
	sealed    bool
	sealCalls int
}

func (f *fake) Sealed() (bool, error) { return f.sealed, nil }
func (f *fake) Pending() ([]broker.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]broker.Request(nil), f.requests...), nil
}
func (f *fake) Grants() ([]broker.Grant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]broker.Grant(nil), f.grants...), nil
}
func (f *fake) Approve(id string, d time.Duration, codes map[string]string, only, keep []string, why string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec := id + " " + d.String()
	if len(only) > 0 {
		rec += " only=" + strings.Join(only, "+")
	}
	if len(keep) > 0 {
		rec += " keep=" + strings.Join(keep, "+")
	}
	for n, c := range codes {
		rec += " " + n + "=" + c
	}
	f.approved = append(f.approved, rec)
	return nil
}
func (f *fake) Deny(id string, keep []string, why string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(keep) > 0 {
		id += " keep=" + strings.Join(keep, "+")
	}
	f.denied = append(f.denied, id)
	return nil
}
func (f *fake) Revoke(who string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, who)
	return 2, nil
}
func (f *fake) Events(time.Time) ([]broker.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]broker.Event(nil), f.events...), nil
}
func (f *fake) Blocked() ([]broker.Block, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]broker.Block(nil), f.blocked...), nil
}
func (f *fake) Unblock(who string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unblocked = append(f.unblocked, who)
	return 1, nil
}
func (f *fake) ReleaseRefusal(who string, credentials []string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noRelease {
		return 0, ErrNoRelease
	}
	f.released = append(f.released, who+" "+strings.Join(credentials, "+"))
	return len(credentials), nil
}
func (f *fake) Unseal(key []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unsealed = append(f.unsealed, append([]byte(nil), key...))
	return "ok: unsealed", nil
}
func (f *fake) Seal() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sealCalls++
	return "ok: sealed", nil
}

// env is the whole panel, behind the login, with a fake broker.
type env struct {
	t        *testing.T
	fake     *fake
	login    *Login
	passkeys *Passkeys
	server   *Server
	routes   http.Handler
	cookie   *http.Cookie
	vaultKey []byte
}

func newEnv(t *testing.T, lang string) *env {
	t.Helper()
	tr, err := NewTranslator(lang)
	if err != nil {
		t.Fatal(err)
	}
	login, err := NewLogin(testOrigin, "", "client", "secret", strings.Repeat("k", 32), []string{testEmail}, tr)
	if err != nil {
		t.Fatal(err)
	}
	passkeys, err := OpenPasskeys(filepath.Join(t.TempDir(), "passkeys.json"), testOrigin, tr)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 1, 15, 0, 0, 0, time.UTC)
	f := &fake{
		requests: []broker.Request{{ID: "abc123", Principal: broker.Principal{ID: "S-1", Name: "fix the build"},
			Credentials: []string{"git-org", "ssh:git"}, Reasons: map[string]string{"git-org": "open the PR <b>of</b> the fix"},
			Created: now.Add(-2 * time.Minute), Suggested: 4 * time.Hour}},
		grants: []broker.Grant{
			{Principal: "S-2", Credential: "github", Until: now.Add(30 * time.Minute), Reason: "merge the site PR"},
			{Principal: "S-3", Credential: "aws:root", Until: now.Add(time.Hour)},
		},
	}
	pages, err := parsePages(tr)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		broker: f, passkeys: passkeys, names: noNames{}, origin: testOrigin, zone: time.UTC, tr: tr, pages: pages,
		risks: map[string]Risk{
			"github":     {Risk: "medium", Why: "writes to the repositories"},
			"ssh:github": {Risk: "medium", Why: "push to the repositories"},
			"git-org":    {Risk: "low", Why: "read", Access: "read"},
			"aws:root":   {Risk: "high", Why: "root key", MFA: "yk1 · Issuer (root)"},
		},
		durations:  []time.Duration{5 * time.Minute, time.Hour, 4 * time.Hour},
		now:        func() time.Time { return now },
		mfaDevices: map[string]string{"yk1": "123456"},
		mfaCommand: "ykman --device {serial} oath accounts code -s {account}",
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	s.vaultPublicKey = filepath.Join(t.TempDir(), "vault.pub")
	os.WriteFile(s.vaultPublicKey, []byte(id.Recipient().String()+"\n"), 0o644)
	e := &env{t: t, fake: f, login: login, passkeys: passkeys, server: s, routes: login.Protect(s.Routes()),
		vaultKey: []byte("# test\n" + id.String() + "\n")}
	rec := httptest.NewRecorder()
	login.setCookie(rec, cookieSession, testEmail, "/", time.Hour)
	e.cookie = rec.Result().Cookies()[0]
	return e
}

// do makes a logged-in call from the right origin.
func (e *env) do(method, path, body string, adjust ...func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(e.cookie)
	if method != http.MethodGet {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	for _, a := range adjust {
		a(r)
	}
	rec := httptest.NewRecorder()
	e.routes.ServeHTTP(rec, r)
	return rec
}

func form(v url.Values) (string, func(*http.Request)) {
	return v.Encode(), func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }
}

func TestNothingPassesWithoutLogin(t *testing.T) {
	e := newEnv(t, "")
	noCookie := func(r *http.Request) { r.Header.Del("Cookie") }
	rec := e.do("GET", "/", "", noCookie, func(r *http.Request) { r.Header.Set("Accept", "text/html") })
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != pathSignIn {
		t.Errorf("page without login: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	body, kind := form(url.Values{"who": {"all"}})
	if rec := e.do("POST", "/revoke", body, kind, noCookie); rec.Code != http.StatusUnauthorized {
		t.Errorf("revoke without login: %d", rec.Code)
	}
	if rec := e.do("POST", "/approve/begin", `{"request":"abc123","seconds":3600}`, noCookie); rec.Code != http.StatusUnauthorized {
		t.Errorf("approve without login: %d", rec.Code)
	}
	if len(e.fake.revoked) != 0 {
		t.Errorf("revoked without login: %v", e.fake.revoked)
	}
}

func TestActionFromAnotherOriginIsRefused(t *testing.T) {
	e := newEnv(t, "")
	body, kind := form(url.Values{"who": {"all"}})
	for _, origin := range []string{"https://other.example.test", ""} {
		rec := e.do("POST", "/revoke", body, kind, func(r *http.Request) {
			r.Header.Del("Origin")
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("origin %q: %d", origin, rec.Code)
		}
	}
	// A form posted with "Origin: null" counts when the browser says it is
	// from the same site.
	rec := e.do("POST", "/revoke", body, kind, func(r *http.Request) {
		r.Header.Set("Origin", "null")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	})
	if rec.Code != http.StatusSeeOther || len(e.fake.revoked) != 1 {
		t.Errorf("same-site form with Origin null: %d %v", rec.Code, e.fake.revoked)
	}
}

func TestRevokeDenyUnblockOnlyWhatExists(t *testing.T) {
	e := newEnv(t, "")
	for _, who := range []string{"S-2", "all", "S-9 all"} {
		body, kind := form(url.Values{"who": {who}})
		e.do("POST", "/revoke", body, kind)
	}
	if got := strings.Join(e.fake.revoked, ","); got != "S-2,all" {
		t.Errorf("revoked = %q", got)
	}
	for _, id := range []string{"abc123", "other"} {
		body, kind := form(url.Values{"id": {id}})
		e.do("POST", "/deny", body, kind)
	}
	if got := strings.Join(e.fake.denied, ","); got != "abc123" {
		t.Errorf("denied = %q", got)
	}
	body, kind := form(url.Values{"who": {"S-5"}})
	e.do("POST", "/unblock", body, kind)
	if len(e.fake.unblocked) != 0 {
		t.Errorf("unblocked a client without cooldown: %v", e.fake.unblocked)
	}
}

// device is a fake authenticator, like a phone's.
type device struct {
	rp   virtualwebauthn.RelyingParty
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

func newDevice(verifies bool) *device {
	return &device{
		rp: virtualwebauthn.RelyingParty{Name: "secrets-broker", ID: "sb.example.test", Origin: testOrigin},
		auth: virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
			UserHandle: []byte(testEmail), UserNotVerified: !verifies,
		}),
		cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

type begin struct {
	Token   string          `json:"token"`
	Options json.RawMessage `json:"options"`
}

func readBegin(t *testing.T, rec *httptest.ResponseRecorder) begin {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body)
	}
	var b begin
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || b.Token == "" {
		t.Fatalf("begin: %v in %s", err, rec.Body)
	}
	return b
}

func (e *env) register(d *device, code string) int {
	e.t.Helper()
	rec := e.do("POST", "/passkey/register/begin", fmt.Sprintf(`{"code":%q}`, code))
	if rec.Code != http.StatusOK {
		return rec.Code
	}
	b := readBegin(e.t, rec)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(b.Options))
	if err != nil {
		e.t.Fatal(err)
	}
	answer := virtualwebauthn.CreateAttestationResponse(d.rp, d.auth, d.cred, *opts)
	rec = e.do("POST", "/passkey/register/finish?name=Phone&token="+url.QueryEscape(b.Token), answer)
	if rec.Code == http.StatusOK {
		d.auth.AddCredential(d.cred)
	}
	return rec.Code
}

func (e *env) registered(d *device) {
	e.t.Helper()
	code, err := NewRegistrationCode(e.passkeys.path, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	if status := e.register(d, code); status != http.StatusOK {
		e.t.Fatalf("registration: %d", status)
	}
}

func (e *env) signApproval(d *device, body string) (string, string) {
	e.t.Helper()
	b := readBegin(e.t, e.do("POST", "/approve/begin", body))
	opts, err := virtualwebauthn.ParseAssertionOptions(string(b.Options))
	if err != nil {
		e.t.Fatal(err)
	}
	return b.Token, virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *opts)
}

func TestApprovingNeedsAPasskey(t *testing.T) {
	e := newEnv(t, "")
	d := newDevice(true)
	if rec := e.do("POST", "/approve/begin", `{"request":"abc123","seconds":3600}`); rec.Code != http.StatusConflict {
		t.Fatalf("approve without a passkey: %d %s", rec.Code, rec.Body)
	}
	if code := e.register(d, "wrong"); code != http.StatusForbidden {
		t.Fatalf("registration with a wrong code: %d", code)
	}
	code, _ := NewRegistrationCode(e.passkeys.path, time.Now())
	if status := e.register(d, code); status != http.StatusOK {
		t.Fatalf("registration: %d", status)
	}
	if status := e.register(newDevice(true), code); status != http.StatusForbidden {
		t.Fatalf("code used twice: %d", status)
	}
	again, err := OpenPasskeys(e.passkeys.path, testOrigin, e.server.tr)
	if err != nil || len(again.List()) != 1 || again.List()[0].Name != "Phone" {
		t.Fatalf("stored passkeys = %+v, %v", again.List(), err)
	}
	if rec := e.do("POST", "/approve/begin", `{"request":"abc123","seconds":86400}`); rec.Code != http.StatusBadRequest {
		t.Errorf("duration not in the list: %d", rec.Code)
	}
	if rec := e.do("POST", "/approve/begin", `{"request":"other","seconds":3600}`); rec.Code != http.StatusConflict {
		t.Errorf("request not waiting: %d", rec.Code)
	}
	token, sig := e.signApproval(d, `{"request":"abc123","seconds":3600}`)
	if rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := strings.Join(e.fake.approved, ","); got != "abc123 1h0m0s" {
		t.Fatalf("approved = %q", got)
	}
	if rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig); rec.Code != http.StatusForbidden {
		t.Errorf("signature replayed: %d", rec.Code)
	}
	other, _ := e.signApproval(d, `{"request":"abc123","seconds":300}`)
	if rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(other), sig); rec.Code != http.StatusForbidden {
		t.Errorf("signature of another challenge: %d", rec.Code)
	}
}

func TestPasskeyWithoutUserVerificationDoesNotCount(t *testing.T) {
	e := newEnv(t, "")
	code, _ := NewRegistrationCode(e.passkeys.path, time.Now())
	if status := e.register(newDevice(false), code); status != http.StatusForbidden {
		t.Fatalf("registration without user verification: %d", status)
	}
}

func TestRegistrationCodeExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passkeys.json")
	now := time.Now()
	code, err := NewRegistrationCode(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if !codeMatches(path, code, now.Add(9*time.Minute)) || codeMatches(path, code, now.Add(11*time.Minute)) {
		t.Error("the code must be valid for 10 minutes")
	}
}

// Passkeys files written by earlier versions still load.
func TestOldPasskeysFileLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passkeys.json")
	os.WriteFile(path, []byte(`{"passkeys":[{"nome":"iPhone","criada":"2026-11-01T10:00:00Z","credencial":{"id":"AQID"}}]}`), 0o600)
	tr, _ := NewTranslator("")
	p, err := OpenPasskeys(path, testOrigin, tr)
	if err != nil || len(p.List()) != 1 || p.List()[0].Name != "iPhone" || len(p.List()[0].Credential.ID) != 3 {
		t.Fatalf("%+v %v", p.List(), err)
	}
}

func TestStrangeArgumentsNeverReachTheSocket(t *testing.T) {
	c := &SocketBroker{Socket: filepath.Join(t.TempDir(), "none.sock")}
	for _, who := range []string{"S-1\nseal", "a b", ""} {
		if _, err := c.Revoke(who); err == nil || !strings.Contains(err.Error(), "invalid argument") {
			t.Errorf("revoke %q: %v", who, err)
		}
	}
	if err := c.Approve("abc", time.Hour, map[string]string{"aws:x": "12a456"}, nil, nil, ""); err == nil || !strings.Contains(err.Error(), "one-time code") {
		t.Errorf("bad code: %v", err)
	}
	if got := cleanWhy("line one\nline\ttwo\x00"); got != "line one line two" {
		t.Errorf("cleanWhy = %q", got)
	}
}

func TestCatalogsHaveTheSameKeys(t *testing.T) {
	read := func(l string) map[string]string {
		raw, err := catalogs.ReadFile("i18n/" + l + ".json")
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	en := read("en")
	verbs := regexp.MustCompile(`%[sd]`)
	for _, l := range Languages[1:] {
		other := read(l)
		for k, v := range en {
			o, ok := other[k]
			if !ok {
				t.Errorf("%s: missing %s", l, k)
				continue
			}
			if a, b := verbs.FindAllString(v, -1), verbs.FindAllString(o, -1); strings.Join(a, "") != strings.Join(b, "") {
				t.Errorf("%s: %s has %v, English %v", l, k, b, a)
			}
		}
		for k := range other {
			if _, ok := en[k]; !ok {
				t.Errorf("%s: %s is not in English", l, k)
			}
		}
	}
	// Every key the pages and the code use is in the catalog.
	srcs, _ := filepath.Glob("*.go")
	pages, _ := filepath.Glob("pages/*.html")
	use := regexp.MustCompile(`(?:tr\.T\(|\{\{t )"([a-z0-9_.]*[a-z0-9_])"`)
	for _, f := range append(srcs, pages...) {
		raw, _ := os.ReadFile(f)
		for _, m := range use.FindAllStringSubmatch(string(raw), -1) {
			if _, ok := en[m[1]]; !ok {
				t.Errorf("%s uses %s, not in the catalog", f, m[1])
			}
		}
	}
}

// Every page renders in every language, without a formatting slip.
func TestPagesRenderInEveryLanguage(t *testing.T) {
	for _, lang := range Languages {
		e := newEnv(t, lang)
		e.fake.sealed = true
		e.fake.blocked = []broker.Block{{Principal: "S-4", Credential: "github", Until: e.server.now().Add(5 * time.Minute)}}
		for _, path := range []string{"/", "/live", "/request/abc123", "/request/gone", "/usage", "/usage?view=secrets&period=7d", "/vault", "/passkey"} {
			rec := e.do("GET", path, "")
			body := rec.Body.String()
			if rec.Code != http.StatusOK || strings.Contains(body, "%!") || strings.Contains(body, "<no value>") {
				t.Errorf("%s %s: %d %s", lang, path, rec.Code, body)
			}
		}
		home := e.do("GET", "/", "").Body.String()
		if !strings.Contains(home, `<html lang="`+lang+`">`) || !strings.Contains(home, "<title>(1) secrets-broker</title>") {
			t.Errorf("%s: home head: %.400s", lang, home)
		}
		// The client's text is escaped.
		if req := e.do("GET", "/request/abc123", "").Body.String(); strings.Contains(req, "<b>of</b>") {
			t.Errorf("%s: the reason was not escaped", lang)
		}
	}
}

func TestLiveShowsTheSealedVault(t *testing.T) {
	e := newEnv(t, "")
	e.fake.sealed = true
	if body := e.do("GET", "/live", "").Body.String(); !strings.Contains(body, "notice-sealed") {
		t.Fatalf("%s", body)
	}
}

func TestMFAPathAndCommand(t *testing.T) {
	e := newEnv(t, "")
	b := e.server.badge("aws:root")
	if b.MFAKey != "yk1" || b.MFAAccount != "Issuer (root)" || b.MFACommand != `ykman --device 123456 oath accounts code -s "Issuer:root"` {
		t.Fatalf("%+v", b)
	}
	if b := e.server.badge("github"); b.MFACommand != "" {
		t.Fatalf("%+v", b)
	}
}

func TestCloseTheVault(t *testing.T) {
	e := newEnv(t, "")
	if rec := e.do("POST", "/vault/close", ""); rec.Code != http.StatusSeeOther || e.fake.sealCalls != 1 {
		t.Fatalf("%d %d", rec.Code, e.fake.sealCalls)
	}
}

func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// signBegin signs, on the fake device, the challenge of a "begin" answer.
func (e *env) signBegin(d *device, body []byte) (string, json.RawMessage, map[string]json.RawMessage) {
	e.t.Helper()
	var rest map[string]json.RawMessage
	if err := json.Unmarshal(body, &rest); err != nil {
		e.t.Fatalf("%v in %s", err, body)
	}
	var token string
	json.Unmarshal(rest["token"], &token)
	opts, err := virtualwebauthn.ParseAssertionOptions(string(rest["options"]))
	if err != nil {
		e.t.Fatal(err)
	}
	return token, json.RawMessage(virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *opts)), rest
}

func TestOpenTheVaultWithAPasskey(t *testing.T) {
	e := newEnv(t, "")
	d := newDevice(true)
	e.registered(d)
	if _, err := StoreVaultKey(e.passkeys.path, e.server.vaultPublicKey, bytes.NewReader(e.vaultKey), time.Now()); err == nil {
		t.Fatal("stored the key without an enabled passkey")
	}
	// 1. Enable: the "browser" derives the key from the PRF secret and sends
	// only the public key, with a signature.
	prf := bytes.Repeat([]byte{7}, 32)
	pk, _ := passkeyKey(prf)
	rec := e.do("POST", "/vault/prf/begin", "{}")
	token, sig, _ := e.signBegin(d, rec.Body.Bytes())
	pub := base64.StdEncoding.EncodeToString(pk.PublicKey().Bytes())
	if rec := e.do("POST", "/vault/prf/finish?token="+url.QueryEscape(token), jsonBody(t, map[string]any{"signature": sig, "public": pub})); rec.Code != http.StatusOK {
		t.Fatalf("prf/finish: %d %s", rec.Code, rec.Body)
	}
	// 2. Store: only this vault's key, never in clear.
	other, _ := age.GenerateX25519Identity()
	if _, err := StoreVaultKey(e.passkeys.path, e.server.vaultPublicKey, strings.NewReader(other.String()), time.Now()); err == nil {
		t.Fatal("stored another vault's key")
	}
	if n, err := StoreVaultKey(e.passkeys.path, e.server.vaultPublicKey, bytes.NewReader(e.vaultKey), time.Now()); err != nil || n != 1 {
		t.Fatalf("stored for %d: %v", n, err)
	}
	if raw, _ := os.ReadFile(storedKeysFile(e.passkeys.path)); bytes.Contains(raw, []byte("AGE-SECRET-KEY")) {
		t.Fatal("the stored file has the key in clear")
	}
	// 3. Open.
	rec = e.do("POST", "/vault/open/begin", "{}")
	token, sig, rest := e.signBegin(d, rec.Body.Bytes())
	var envelopes map[string]wrapped
	var replyTo string
	json.Unmarshal(rest["envelopes"], &envelopes)
	json.Unmarshal(rest["reply_to"], &replyTo)
	var signed struct {
		RawID string `json:"rawId"`
	}
	json.Unmarshal(sig, &signed)
	plain, err := unwrap(pk, envelopes[signed.RawID])
	if err != nil || !bytes.Equal(plain, e.vaultKey) {
		t.Fatalf("the envelope does not give the vault key: %v", err)
	}
	raw, _ := base64.StdEncoding.DecodeString(replyTo)
	to, _ := ecdh.X25519().NewPublicKey(raw)
	answer, _ := wrap(to, plain)
	if rec := e.do("POST", "/vault/open/finish?token="+url.QueryEscape(token), jsonBody(t, map[string]any{"signature": sig, "key": answer})); rec.Code != http.StatusOK {
		t.Fatalf("open/finish: %d %s", rec.Code, rec.Body)
	}
	if len(e.fake.unsealed) != 1 || !bytes.Equal(e.fake.unsealed[0], e.vaultKey) {
		t.Fatalf("the broker got %d keys", len(e.fake.unsealed))
	}
}

// Files written by earlier versions of the vault page still work.
func TestOldVaultFilesLoad(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "prf.json"), []byte(`[{"credencial":"AQID","publica":"cHVi","criada":"2026-11-01T10:00:00Z"}]`), 0o600)
	os.WriteFile(filepath.Join(dir, "cofre.json"), []byte(`[{"efemera":"ZQ==","nonce":"bg==","cifrado":"Yw==","publica":"cHVi"}]`), 0o600)
	pks, err := readList[vaultPasskey](filepath.Join(dir, "prf.json"))
	if err != nil || len(pks) != 1 || pks[0].Credential != "AQID" || pks[0].Public != "cHVi" || pks[0].Created.IsZero() {
		t.Fatalf("%+v %v", pks, err)
	}
	keys, err := readList[storedKey](filepath.Join(dir, "cofre.json"))
	if err != nil || len(keys) != 1 || keys[0].Ephemeral != "ZQ==" || keys[0].Ciphertext != "Yw==" || keys[0].Public != "cHVi" {
		t.Fatalf("%+v %v", keys, err)
	}
}

// The browser's JavaScript (static/vault.js) and the server do the same
// math: what one encrypts, the other opens. Runs the file in node, which
// has the browser's WebCrypto.
func TestVaultInTheBrowserAndOnTheServerAgree(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if found, _ := filepath.Glob(os.Getenv("HOME") + "/.nvm/versions/node/*/bin/node"); len(found) > 0 {
			node = found[len(found)-1]
		} else {
			t.Skip("no node to run the vault JavaScript")
		}
	}
	prf := make([]byte, 32)
	rand.Read(prf)
	pk, _ := passkeyKey(prf)
	secret := []byte("AGE-SECRET-KEY-1NOTREAL\n")
	stored, _ := wrap(pk.PublicKey(), secret)
	replyKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	in := jsonBody(t, map[string]any{"prf": base64.StdEncoding.EncodeToString(prf), "envelope": stored,
		"reply_to": base64.StdEncoding.EncodeToString(replyKey.PublicKey().Bytes())})
	script := `
const fs = require("fs");
require("vm").runInThisContext(fs.readFileSync("static/vault.js", "utf8"));
(async () => {
  const e = JSON.parse(fs.readFileSync(0, "utf8"));
  const key = await Vault.passkeyKey(Vault.fromB64(e.prf));
  const plain = await Vault.unwrap(key, e.envelope);
  const back = await Vault.wrap(e.reply_to, plain);
  console.log(JSON.stringify({ pub: Vault.b64(key.pub), plain: Vault.b64(plain), back }));
})().catch((err) => { console.error(err); process.exit(1); });`
	cmd := exec.Command(node, "-e", script)
	cmd.Stdin = strings.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.String())
	}
	var r struct {
		Pub, Plain string
		Back       wrapped
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	if r.Pub != base64.StdEncoding.EncodeToString(pk.PublicKey().Bytes()) {
		t.Error("the browser derived another public key")
	}
	if p, _ := base64.StdEncoding.DecodeString(r.Plain); !bytes.Equal(p, secret) {
		t.Error("the browser did not open what the server encrypted")
	}
	if p, err := unwrap(replyKey, r.Back); err != nil || !bytes.Equal(p, secret) {
		t.Errorf("the server did not open what the browser encrypted: %v", err)
	}
}

func TestRequestGroupsByServiceAndTarget(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.server.cards = []Card{{Kind: "github", Pattern: "{org}/github/{owner}/{repo}/{access}"}}
	e.fake.requests[0].Credentials = []string{
		"me/github/someone/site/write",
		"me/github/someone/app/write",
		"loose-name",
		"me/github/someone/app/workflows",
	}
	page := e.do("GET", "/request/abc123", "").Body.String()
	// One service, under its mark, and one line for each thing: the two
	// permissions over the same repository share a line, sorted.
	for _, want := range []string{
		`<span class="piece write" title="GitHub"><svg`,
		`<strong>GitHub</strong> <span class="provider-org">me</span>`,
		`<span class="perm-name">someone / app</span><span class="perm-what">workflows · write</span>`,
		`<span class="perm-name">someone / site</span><span class="perm-what">write</span>`,
		`<span class="perm-name">loose-name</span>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("without %q:\n%s", want, page)
		}
	}
	if strings.Count(page, `class="provider-head"`) != 1 || strings.Count(page, `<div class="perm">`) != 3 {
		t.Fatalf("one service and three lines were expected:\n%s", page)
	}
	// What no card reads comes last, and every permission keeps its full
	// name, inside its line.
	if strings.Index(page, "loose-name") < strings.Index(page, "someone / site") {
		t.Fatal("the permission without a card does not come last")
	}
	for _, n := range e.fake.requests[0].Credentials {
		if !strings.Contains(page, `class="secret-name" title="`+n+`"`) {
			t.Fatalf("%s without its full name", n)
		}
	}
}

// With a broker without "release", the panel ends the cooldown itself.
func TestRefusingWithoutCooldown(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.fake.noRelease = true
	// The box checked, or a page without it: the cooldown stays.
	for _, v := range []url.Values{{"id": {"abc123"}, "quarantine": {"0", "1"}}, {"id": {"abc123"}}} {
		body, kind := form(v)
		e.do("POST", "/deny", body, kind)
	}
	if len(e.fake.unblocked) != 0 {
		t.Fatalf("ended a cooldown the approver kept: %v", e.fake.unblocked)
	}
	body, kind := form(url.Values{"id": {"abc123"}, "quarantine": {"0"}})
	rec := e.do("POST", "/deny", body, kind)
	if got := strings.Join(e.fake.unblocked, ","); got != "S-1" {
		t.Fatalf("unblocked = %q", got)
	}
	if loc, _ := url.QueryUnescape(rec.Header().Get("Location")); !strings.Contains(loc, "Sem quarentena") {
		t.Errorf("the notice does not say there is no cooldown: %q", loc)
	}

	// Part of a request left out, with the box unchecked: no cooldown for it.
	d := newDevice(true)
	e.registered(d)
	e.fake.unblocked = nil
	token, sig := e.signApproval(d, `{"request":"abc123","seconds":3600,"only":["git-org"],"no_cooldown":true}`)
	if rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := strings.Join(e.fake.unblocked, ","); got != "S-1" {
		t.Fatalf("partial approval without cooldown: unblocked = %q", got)
	}
	// The whole request granted: nothing refused, nothing to unblock.
	e.fake.unblocked = nil
	token, sig = e.signApproval(d, `{"request":"abc123","seconds":3600,"no_cooldown":true}`)
	e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig)
	if len(e.fake.unblocked) != 0 {
		t.Fatalf("whole approval unblocked %v", e.fake.unblocked)
	}
}

func TestRequestChoicesWithPasskey(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.registered(newDevice(true))
	e.fake.requests[0].Credentials = []string{"a/b/x", "a/b/y", "a/c"}
	page := e.do("GET", "/request/abc123", "").Body.String()
	// Each line has its checkbox and each permission its three choices;
	// the section (all three can change something) has the button.
	if strings.Count(page, `class="pick"`) != 3 || strings.Count(page, `class="choice" name="choice:`) != 9 {
		t.Fatalf("a line or a permission without its choices:\n%s", page)
	}
	if strings.Count(page, `class="approve approve-section" data-access="write"`) != 1 {
		t.Fatalf("the section has no button of its own:\n%s", page)
	}
	if !strings.Contains(page, `id="quarantine" name="quarantine" value="1" form="deny" checked`) {
		t.Fatal("the cooldown box is missing or unchecked")
	}
	// Without a passkey nothing is granted here: no choices and no button.
	e = newEnv(t, "pt-BR")
	page = e.do("GET", "/request/abc123", "").Body.String()
	if strings.Contains(page, `class="pick"`) || strings.Contains(page, "approve-section") || !strings.Contains(page, `id="deny-button"`) {
		t.Fatalf("without a passkey only denying is left:\n%s", page)
	}
}

// A refusal without cooldown stays in force for a while: the client reads it,
// with the approver's text, the next time it asks.
func TestRefusalWithoutCooldownWaitsForTheClient(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.fake.noRelease = true
	var waited time.Duration
	var pending func()
	e.server.refusalGrace = 30 * time.Second
	e.server.later = func(d time.Duration, f func()) { waited, pending = d, f }
	body, kind := form(url.Values{"id": {"abc123"}, "quarantine": {"0"}, "why": {"peça só o escopo do repositório"}})
	e.do("POST", "/deny", body, kind)
	if len(e.fake.unblocked) != 0 || pending == nil || waited != 30*time.Second {
		t.Fatalf("ended the cooldown at once: unblocked %v, waited %s", e.fake.unblocked, waited)
	}
	pending()
	if got := strings.Join(e.fake.unblocked, ","); got != "S-1" {
		t.Fatalf("unblocked = %q", got)
	}
}

// The broker keeps a refusal without cooldown to tell it once: the panel
// releases the credentials refused, and only those.
func TestRefusalWithoutCooldownIsReleased(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.server.later = func(time.Duration, func()) { t.Fatal("the old way with a broker that releases") }
	body, kind := form(url.Values{"id": {"abc123"}, "quarantine": {"0"}, "why": {"peça só o escopo"}})
	rec := e.do("POST", "/deny", body, kind)
	if got := strings.Join(e.fake.released, ","); got != "S-1 git-org+ssh:git" || len(e.fake.unblocked) != 0 {
		t.Fatalf("released %q, unblocked %v", got, e.fake.unblocked)
	}
	if loc, _ := url.QueryUnescape(rec.Header().Get("Location")); !strings.Contains(loc, "lê a recusa e o seu motivo e depois") {
		t.Errorf("notice: %q", loc)
	}
	d := newDevice(true)
	e.registered(d)
	e.fake.released = nil
	token, sig := e.signApproval(d, `{"request":"abc123","seconds":3600,"only":["git-org"],"no_cooldown":true}`)
	if rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := strings.Join(e.fake.released, ","); got != "S-1 ssh:git" {
		t.Fatalf("partial: released %q", got)
	}
}

// Each card says whether the credential reads or writes, apart from the
// risk: one marked read comes under the read permissions, and one without
// the field under the write permissions, the careful side.
func TestRequestShowsReadOrWrite(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.fake.requests[0].Credentials = []string{"git-org", "github"}
	page := e.do("GET", "/request/abc123", "").Body.String()
	for _, want := range []string{
		`<section class="access-section read">`,
		`<h3>Permissões de leitura</h3><span class="count">1</span>`,
		`<section class="access-section write">`,
		`<h3>Permissões de escrita</h3><span class="count">1</span>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("no %s:\n%s", want, page)
		}
	}
}

func TestRisksAccessIsReadOrWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "risks.json")
	os.WriteFile(path, []byte(`{"a": {"risk": "low", "why": "x", "access": "leitura"}}`), 0o644)
	if _, err := LoadRisks(path); err == nil || !strings.Contains(err.Error(), "use read or write") {
		t.Fatalf("an unknown access was accepted: %v", err)
	}
}

// addRequest puts a second request of the same client (S-1) waiting.
func (e *env) addRequest(id string, credentials []string, suggested time.Duration) {
	e.fake.requests = append(e.fake.requests, broker.Request{ID: id, Principal: broker.Principal{ID: "S-1", Name: "fix the build"},
		Credentials: credentials, Created: e.server.now().Add(-time.Minute), Suggested: suggested})
}

// The requests of one client still waiting are reviewed together: one card
// on the home page, one page with every credential, and the shortest
// duration asked for suggested.
func TestRequestsOfAClientTogether(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.registered(newDevice(true))
	e.addRequest("def456", []string{"github"}, time.Hour)
	e.fake.requests = append(e.fake.requests, broker.Request{ID: "zzz999", Principal: broker.Principal{ID: "S-9", Name: "other"},
		Credentials: []string{"aws:root"}, Created: e.server.now()})
	home := e.do("GET", "/", "").Body.String()
	if strings.Count(home, `summary-card`) != 2 || !strings.Contains(home, `href="/request/abc123"`) || strings.Contains(home, `href="/request/def456"`) {
		t.Fatalf("want one card per client:\n%s", home)
	}
	if !strings.Contains(home, "2 pedidos juntos") {
		t.Fatal("the card does not say it joins two requests")
	}
	for _, id := range []string{"abc123", "def456"} {
		page := e.do("GET", "/request/"+id, "").Body.String()
		for _, want := range []string{`title="git-org"`, `title="ssh:git"`, `title="github"`,
			`<input type="hidden" name="id" value="abc123"><input type="hidden" name="id" value="def456">`} {
			if !strings.Contains(page, want) {
				t.Fatalf("/request/%s without %s:\n%s", id, want, page)
			}
		}
		if strings.Contains(page, "aws:root") {
			t.Fatal("another client's request on the page")
		}
		if !regexp.MustCompile(`class="duration chosen" data-seconds="3600"`).MatchString(page) {
			t.Fatalf("the shortest duration asked (1 h) is not the one suggested:\n%s", page)
		}
	}
}

// One approval answers every request on the page: per request, what is
// granted, what stays waiting and what is refused; a request with nothing
// granted is refused but for what it keeps, and one all kept is untouched.
func TestApprovingRequestsTogetherWithKeep(t *testing.T) {
	e := newEnv(t, "pt-BR")
	d := newDevice(true)
	e.registered(d)
	e.addRequest("def456", []string{"github", "aws:root"}, 0)
	e.addRequest("ghi789", []string{"git-x"}, 0)
	token, sig := e.signApproval(d, `{"requests":["abc123","def456","ghi789"],"seconds":3600,"only":["git-org"],"keep":["github","git-x"]}`)
	rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := strings.Join(e.fake.approved, ","); got != "abc123 1h0m0s only=git-org" {
		t.Fatalf("approved = %q", got)
	}
	if got := strings.Join(e.fake.denied, ","); got != "def456 keep=github" {
		t.Fatalf("denied = %q", got)
	}
	if !strings.Contains(rec.Body.String(), "· 2 em aberto") {
		t.Fatalf("the notice does not say what stays waiting: %s", rec.Body)
	}
	// Nothing granted: refused as a whole is not an approval.
	if rec := e.do("POST", "/approve/begin", `{"requests":["abc123"],"seconds":3600,"only":[],"keep":["git-org","ssh:git"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("approval granting nothing: %d", rec.Code)
	}
	// A request of another client cannot join.
	e.fake.requests = append(e.fake.requests, broker.Request{ID: "zzz999", Principal: broker.Principal{ID: "S-9"}, Credentials: []string{"x"}})
	if rec := e.do("POST", "/approve/begin", `{"requests":["abc123","zzz999"],"seconds":3600}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("two clients in one approval: %d", rec.Code)
	}
}

// Denying refuses every request on the page but for what is kept open.
func TestDenyingKeepsWhatStaysOpen(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.addRequest("def456", []string{"github"}, 0)
	body, kind := form(url.Values{"id": {"abc123", "def456"}, "keep": {"ssh:git", "github"}})
	rec := e.do("POST", "/deny", body, kind)
	if got := strings.Join(e.fake.denied, ","); got != "abc123 keep=ssh:git" {
		t.Fatalf("denied = %q", got)
	}
	if loc, _ := url.QueryUnescape(rec.Header().Get("Location")); !strings.Contains(loc, "· 2 em aberto") {
		t.Errorf("the notice does not say what stays waiting: %q", loc)
	}
}

// What only reads comes first on the request page, apart from what can
// change something, and each is granted by a button of its own.
func TestRequestPageSplitsReadFromWrite(t *testing.T) {
	e := newEnv(t, "pt-BR")
	e.registered(newDevice(true))
	e.server.risks["org/git/app/read"] = Risk{Risk: "low", Why: "reads one repository", Access: "read"}
	e.fake.requests[0].Credentials = []string{"ssh:git", "git-org", "org/git/app/read"}
	page := e.do("GET", "/request/abc123", "").Body.String()
	read, write := strings.Index(page, `<section class="access-section read">`), strings.Index(page, `<section class="access-section write">`)
	if read < 0 || write < read {
		t.Fatalf("sections out of order (read %d, write %d):\n%s", read, write, page)
	}
	for name, inRead := range map[string]bool{"git-org": true, "org/git/app/read": true, "ssh:git": false} {
		if at := strings.Index(page, `title="`+name+`"`); at < 0 || (at < write) != inRead {
			t.Fatalf("%s in the wrong section", name)
		}
	}
	// Each section counts its permissions and has a button of its own;
	// one row of durations serves the button that is tapped.
	if strings.Count(page, "approve-section") != 2 || !strings.Contains(page, `<h3>Permissões de leitura</h3><span class="count">2</span>`) ||
		!strings.Contains(page, `class="approve approve-section" data-access="read"`) {
		t.Fatalf("section heads and buttons:\n%s", page)
	}
	if !strings.Contains(page, "Prazo · o agente sugeriu 4 h") || strings.Count(page, `<div class="durations" data-for="all">`) != 1 ||
		strings.Count(page, `class="duration chosen"`) != 1 {
		t.Fatalf("one row of durations, with the suggestion chosen:\n%s", page)
	}
	home := e.do("GET", "/", "").Body.String()
	if !strings.Contains(home, "2 de leitura") || !strings.Contains(home, "1 de escrita") {
		t.Fatalf("the card does not count read and write:\n%s", home)
	}
	// One access only: one section, one button.
	e.fake.requests[0].Credentials = []string{"git-org", "org/git/app/read"}
	page = e.do("GET", "/request/abc123", "").Body.String()
	if strings.Count(page, "approve-section") != 1 || strings.Contains(page, "access-section write") {
		t.Fatalf("a request that only reads:\n%s", page)
	}
}

// With a duration of its own for what can change something, a request is
// answered in two steps: what only reads, the rest kept waiting, then the rest.
func TestApprovingReadAndWriteForDifferentTimes(t *testing.T) {
	e := newEnv(t, "pt-BR")
	d := newDevice(true)
	e.registered(d)
	e.addRequest("def456", []string{"github"}, 0)
	token, sig := e.signApproval(d, `{"requests":["abc123","def456"],"seconds":14400,"seconds_write":300}`)
	rec := e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := strings.Join(e.fake.approved, ","); got != "abc123 4h0m0s only=git-org keep=ssh:git,abc123 5m0s only=ssh:git,def456 5m0s" {
		t.Fatalf("approved = %q", got)
	}
	if !strings.Contains(rec.Body.String(), "Liberado · leitura por 4 h, escrita por 5 min") {
		t.Fatalf("notice: %s", rec.Body)
	}
	// The same time for both is one answer, as before; a time out of the list is refused.
	e.fake.approved = nil
	token, sig = e.signApproval(d, `{"request":"abc123","seconds":3600,"seconds_write":3600}`)
	e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig)
	if got := strings.Join(e.fake.approved, ","); got != "abc123 1h0m0s" {
		t.Fatalf("approved = %q", got)
	}
	if rec := e.do("POST", "/approve/begin", `{"request":"abc123","seconds":3600,"seconds_write":7}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("write duration out of the list: %d", rec.Code)
	}
	// What is kept or left out stays so in both steps.
	e.fake.approved = nil
	e.fake.requests[0].Credentials = []string{"git-org", "ssh:git", "github", "aws:root"}
	token, sig = e.signApproval(d, `{"request":"abc123","seconds":3600,"seconds_write":300,"only":["git-org","ssh:git"],"keep":["github"]}`)
	e.do("POST", "/approve/finish?token="+url.QueryEscape(token), sig)
	if got := strings.Join(e.fake.approved, ","); got != "abc123 1h0m0s only=git-org keep=github+ssh:git,abc123 5m0s only=ssh:git keep=github" {
		t.Fatalf("approved = %q", got)
	}
}

func TestCardsReadTheNameOfAService(t *testing.T) {
	cards := []Card{
		{Kind: "github", Pattern: "{org}/github/api-token/{scope}"},
		{Kind: "github", Pattern: "{org}/github/{owner}/{repo}/{access}"},
		{Kind: "aws", Pattern: "{org}/aws/{account}/{role}"},
	}
	if err := validateCards(cards); err != nil {
		t.Fatal(err)
	}
	c := cardFor(cards, "me/github/someone/app/write")
	if c == nil || c.Kind != "github" || c.Brand != "GitHub" || c.Logo == "" || c.Org != "me" || strings.Join(c.Title, "/") != "someone/app" || c.What != "write" {
		t.Fatalf("%+v", c)
	}
	// The first pattern that matches; without a title, what it gives is the title.
	if c := cardFor(cards, "me/github/api-token/all-repos"); c == nil || strings.Join(c.Title, "/") != "all-repos" || c.What != "" {
		t.Fatalf("%+v", c)
	}
	if c := cardFor(cards, "work/aws/prod/role-read"); c == nil || c.Kind != "aws" || c.Title[0] != "prod" || c.What != "role-read" {
		t.Fatalf("%+v", c)
	}
	if cardFor(cards, "me/gitlab/x/y/z") != nil || cardFor(cards, "me/aws/prod") != nil {
		t.Fatal("a name that matches no pattern got a card")
	}
	for _, bad := range []Card{{Kind: "gitlab", Pattern: "{org}/x"}, {Kind: "aws", Pattern: "a/b"}, {Kind: "aws", Pattern: "a/x{b}/c"}} {
		if validateCards([]Card{bad}) == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	// On the pages: the line of the request and the list of what is open.
	e := newEnv(t, "pt-BR")
	e.server.cards = cards
	e.fake.requests[0].Credentials = []string{"me/github/someone/app/write"}
	page := e.do("GET", "/request/abc123", "").Body.String()
	for _, want := range []string{`<span class="piece write" title="GitHub"><svg`, `<strong>GitHub</strong> <span class="provider-org">me</span>`,
		`<span class="perm-name">someone / app</span><span class="perm-what">write</span>`, `class="secret-name" title="me/github/someone/app/write"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("without %q:\n%s", want, page)
		}
	}
	e.fake.grants = []broker.Grant{{Principal: "S-2", Credential: "work/aws/prod/role-read", Until: e.server.now().Add(time.Hour)}}
	if home := e.do("GET", "/", "").Body.String(); !strings.Contains(home, `<span class="piece write" title="work · AWS · 1 de escrita"><svg`) ||
		!strings.Contains(home, `<span class="perm-name">prod</span><span class="perm-what">role-read</span>`) {
		t.Fatalf("the open grant has no piece of its service:\n%s", home)
	}
}

// The configuration gives an owner a name and a colour, and a service the
// panel has no mark for a label: its piece shows the first two letters.
func TestOrgsAndLabelsDressACard(t *testing.T) {
	cards := []Card{
		{Kind: "github", Pattern: "{org}/github/{owner}/{repo}/{access}"},
		{Kind: "ledger", Label: "Ledger", Pattern: "{org}/ledger/{target}/{scope}"},
		{Kind: "ssh", Pattern: "{org}/ssh/{target}/{scope}"},
	}
	orgs := []Org{{Names: []string{"work", "plant"}, Label: "Work", Color: "#1d4ed8"}}
	if err := validateCards(cards); err != nil {
		t.Fatal(err)
	}
	if err := validateOrgs(orgs); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]Org{
		{{Names: []string{"a"}, Label: "A", Color: "blue"}},
		{{Names: []string{"a"}, Label: "A", Color: "#12345;x"}},
		{{Names: nil, Label: "A", Color: "#123456"}},
		{{Names: []string{"a"}, Color: "#123456"}},
		{{Names: []string{"a"}, Label: "A", Color: "#123456"}, {Names: []string{"a"}, Label: "B", Color: "#123456"}},
	} {
		if validateOrgs(bad) == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	if c := cardFor(cards, "me/ledger/books/read"); c == nil || c.Brand != "Ledger" || c.Logo != "" || c.Initials != "Le" {
		t.Fatalf("%+v", c)
	}
	if c := cardFor(cards, "me/ssh/box/shell"); c == nil || c.Brand != "SSH" || c.Logo == "" || c.Initials != "" {
		t.Fatalf("%+v", c)
	}

	e := newEnv(t, "pt-BR")
	e.server.cards, e.server.orgs = cards, orgs
	e.server.risks["me/github/someone/docs/read"] = Risk{Risk: "low", Access: "read"}
	e.fake.requests[0].Credentials = []string{"plant/ledger/books/write", "work/github/someone/app/write", "me/github/someone/docs/read"}
	page := e.do("GET", "/request/abc123", "").Body.String()
	for _, want := range []string{
		`<span class="piece write org-0" title="GitHub"><svg`, `<strong>GitHub</strong> <span class="provider-org">Work</span>`,
		`<span class="piece write org-0" title="Ledger"><span class="initials">Le</span></span>`,
		`<span class="piece read" title="GitHub"><svg`, `<strong>GitHub</strong> <span class="provider-org">me</span>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("without %q:\n%s", want, page)
		}
	}
	// The services of one owner come together: Work's two, in the order of
	// their names.
	if gh, ledger := strings.Index(page, `org-0" title="GitHub"`), strings.Index(page, `org-0" title="Ledger"`); gh < 0 || ledger < gh {
		t.Fatalf("the services of one owner are apart (%d, %d):\n%s", gh, ledger, page)
	}
	// A name with nothing but its scope says its service in the list.
	e.server.cards = append(cards, Card{Kind: "npm", Pattern: "{org}/npm/token/{scope}"})
	e.fake.grants = []broker.Grant{{Principal: "S-2", Credential: "work/npm/token/all", Until: e.server.now().Add(time.Hour)}}
	if usage := e.do("GET", "/usage", "").Body.String(); !strings.Contains(usage, `<span class="perm-line write" title="work/npm/token/all"><span class="piece small write org-0">`) ||
		!strings.Contains(usage, `<span class="perm-id"><span class="what">npm</span> <span class="name">all</span></span>`) {
		t.Fatalf("the scope alone does not say its service:\n%s", usage)
	}
	e.fake.grants = nil
	// The colours are a stylesheet of the panel, one class for each owner:
	// the policy of the pages forbids inline styles, so no page has one.
	if css := e.do("GET", "/static/orgs.css", ""); css.Header().Get("Content-Type") != "text/css; charset=utf-8" || css.Body.String() != ".org-0 { --org: #1d4ed8; --org-text: #ffffff; }\n" {
		t.Fatalf("orgs.css: %q %q", css.Header().Get("Content-Type"), css.Body.String())
	}
	if strings.Contains(page, " style=") || !strings.Contains(page, `<link rel="stylesheet" href="/static/orgs.css">`) {
		t.Fatalf("an inline style, or no stylesheet of the owners:\n%s", page)
	}
	// The colour is on the card, not on the mark: the box of a service
	// takes the class of its owner, and the card of the request has an edge
	// with one part for each owner.
	if !strings.Contains(page, `<div class="provider org-0">`) || !strings.Contains(page, `<div class="provider">`) {
		t.Fatalf("the box of a service without the class of its owner:\n%s", page)
	}
	if home := e.do("GET", "/", "").Body.String(); !strings.Contains(home, `<a class="card pending summary-card edged" href="/request/abc123"><span class="org-edge"><i class="org-0"></i></span>`) {
		t.Fatalf("the card of the request has no edge:\n%s", home)
	}
	// The same service of two owners is two pieces on the home page.
	home := e.do("GET", "/", "").Body.String()
	for _, want := range []string{
		`<span class="piece read" title="me · GitHub · 1 de leitura"><svg`,
		`<span class="piece write org-0" title="Work · GitHub · 1 de escrita"><svg`,
		`<span class="piece write org-0" title="Work · Ledger · 1 de escrita"><span class="initials">Le</span></span>`,
	} {
		if !strings.Contains(home, want) {
			t.Fatalf("without %q:\n%s", want, home)
		}
	}
}

// What is open shows as one short card for each client, summed up: how
// much, the flag of what can change something, the risks, when it ends, the
// last use, what was never used and what was used last; it opens into the
// list of the grants. Requests and open grants do not look alike.
func TestHomeSumsUpWhatEachClientHoldsOpen(t *testing.T) {
	e := newEnv(t, "pt-BR")
	now := e.server.now()
	used, usedBefore := now.Add(-2*time.Minute), now.Add(-20*time.Minute)
	e.server.risks["org/git/app/read"] = Risk{Risk: "low", Why: "reads one repository", Access: "read"}
	e.fake.grants = []broker.Grant{
		{Principal: "S-2", Name: "site", Credential: "github", Until: now.Add(30 * time.Minute), LastUse: &usedBefore},
		{Principal: "S-2", Name: "site", Credential: "org/git/app/read", Until: now.Add(2 * time.Hour), LastUse: &used},
		{Principal: "S-2", Name: "site", Credential: "aws:root", Until: now.Add(2 * time.Hour)},
		{Principal: "S-3", Name: "reader", Credential: "git-org", Until: now.Add(time.Hour)},
	}
	home := e.do("GET", "/", "").Body.String()
	if strings.Count(home, `<details class="card granted`) != 2 || !strings.Contains(home, "agentes: 2 · permissões: 4") {
		t.Fatalf("want one card for each client:\n%s", home)
	}
	// The client with high risk and write comes first.
	site, reader := strings.Index(home, `<details class="card granted" data-key="S-2/*">`), strings.Index(home, `<details class="card granted" data-key="S-3/*">`)
	if site < 0 || reader < site {
		t.Fatalf("cards out of order (%d, %d):\n%s", site, reader, home)
	}
	summary := home[site : site+strings.Index(home[site:], "</summary>")]
	for _, want := range []string{`<span class="piece read" title="1 de leitura">`, `<span class="piece write" title="2 de escrita">`,
		`<span class="count-group read"><span class="piece read" title="1 de leitura">`, `<span class="n">1 de leitura</span></span><span class="count-group write"><span class="piece write" title="2 de escrita">`, `<span class="n">2 de escrita</span>`, `<span class="muted g-until">até 15:30 (falta 30 min)</span>`,
		"<span>uso há 2 min</span>", "<span>1 sem uso</span>",
		`usadas por último: <span class="secret" title="org/git/app/read">app/read</span> há 2 min · <span class="secret" title="github">github</span> há 20 min`} {
		if !strings.Contains(summary, want) {
			t.Fatalf("the card of S-2 without %q:\n%s", want, summary)
		}
	}
	if strings.Contains(summary, "aws:root") {
		t.Fatal("a grant never used among those used last")
	}
	// The card opens into every grant, as the request page shows a request
	// (what only reads first, apart), and into the way to revoke them.
	card := home[site:reader]
	read, write := strings.Index(card, `<section class="access-section read">`), strings.Index(card, `<section class="access-section write">`)
	if read < 0 || write < read || strings.Count(card, `<details data-key="S-2/`) != 3 || strings.Count(card, `<div class="perm-detail">`) != 3 || !strings.Contains(card, `name="who" value="S-2"`) {
		t.Fatalf("the card of S-2 does not open into its grants:\n%s", card)
	}
	for _, want := range []string{`<details data-key="S-2/read///org/git/app/read">`, `<p class="secret-name">aws:root</p>`, `<p class="grant-line">até 17:00 (falta 2 h) · último uso: há 2 min</p>`} {
		if !strings.Contains(card, want) {
			t.Fatalf("the card of S-2 without %q:\n%s", want, card)
		}
	}
	rest := home[reader:]
	rest = rest[:strings.Index(rest, "</summary>")]
	if !strings.Contains(rest, `<span class="piece read" title="1 de leitura">`) || strings.Contains(rest, "piece write") || !strings.Contains(rest, `<span class="n">1 de leitura</span>`) || strings.Contains(rest, "de escrita</span>") ||
		!strings.Contains(rest, "<span>sem uso ainda</span>") || strings.Contains(rest, "g-row3") {
		t.Fatalf("the card of S-3:\n%s", rest)
	}
	// A request is told apart: its own zone, above, and its way in. No
	// page shows a tag in capitals or a risk chip.
	if strings.Contains(home, `class="risk`) || strings.Contains(home, `class="access `) || strings.Contains(home, "kind-tag") {
		t.Fatalf("a tag of the old look is left:\n%s", home)
	}
	if !strings.Contains(home, `<section class="zone zone-waiting">`) || !strings.Contains(home, `<p class="go">Ler e decidir ›</p>`) ||
		strings.Index(home, "zone-waiting") > strings.Index(home, "zone-open") {
		t.Fatalf("requests and open grants are not told apart:\n%s", home)
	}
	e.fake.requests, e.fake.grants = nil, nil
	if home := e.do("GET", "/", "").Body.String(); !strings.Contains(home, `<section class="zone zone-waiting none">`) || strings.Contains(home, "card granted") {
		t.Fatalf("empty home:\n%s", home)
	}
}

// The favicon follows the theme with an inline <style>; only its response
// allows that, and the pages keep the strict policy.
func TestFaviconAloneAllowsInlineStyle(t *testing.T) {
	e := newEnv(t, "")
	icon := e.do(http.MethodGet, faviconPath, "")
	if icon.Code != http.StatusOK || !strings.Contains(icon.Header().Get("Content-Security-Policy"), "style-src 'unsafe-inline'") {
		t.Fatalf("favicon: %d, policy %q", icon.Code, icon.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(icon.Body.String(), "prefers-color-scheme:dark") {
		t.Fatal("favicon does not follow the theme")
	}
	page := e.do(http.MethodGet, "/", "")
	if p := page.Header().Get("Content-Security-Policy"); strings.Contains(p, "unsafe-inline") {
		t.Fatalf("page policy allows inline style: %q", p)
	}
}
