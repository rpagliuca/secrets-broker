package broker

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// phpSite is a fake site with a login form and a session cookie.
type phpSite struct {
	mu       sync.Mutex
	logins   int
	sessions map[string]bool // valid, logged-in session ids
	next     int
	cookies  []string // Cookie headers of the pages
}

func (p *phpSite) handler(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sid := ""
	if c, err := r.Cookie("PHPSESSID"); err == nil {
		sid = c.Value
	}
	newSession := func() {
		p.next++
		sid = "sess-0123456789abcdef-" + strings.Repeat("x", p.next)
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: sid, Path: "/"})
	}
	switch r.URL.Path {
	case "/login":
		if sid == "" {
			newSession()
		}
		io.WriteString(w, "login page")
	case "/login/logar":
		r.ParseForm()
		if sid == "" || r.PostForm.Get("usuario") != "rafael@example.com" || r.PostForm.Get("senha") != secretValue {
			http.Redirect(w, r, "/login?erro=1", http.StatusFound)
			return
		}
		p.logins++
		p.sessions[sid] = true
		http.SetCookie(w, &http.Cookie{Name: "id_usuario_md5", Value: "x", MaxAge: -1})
		http.Redirect(w, r, "/navegacao", http.StatusFound)
	case "/rotate":
		delete(p.sessions, sid)
		newSession()
		p.sessions[sid] = true
		io.WriteString(w, "rotated")
	case "/logout":
		delete(p.sessions, sid)
		http.Redirect(w, r, "/login", http.StatusFound)
	case "/expire":
		delete(p.sessions, sid)
		io.WriteString(w, "expired")
	default:
		p.cookies = append(p.cookies, r.Header.Get("Cookie"))
		if !p.sessions[sid] {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		io.WriteString(w, "page "+r.URL.Path)
	}
}

func formCred() Credential {
	return Credential{
		Name: "svc", Hosts: []string{goodHost}, Groups: []string{"team-a"}, Scheme: "form_login",
		Username: "rafael@example.com",
		FormLogin: &FormLogin{
			PageURL: "https://" + goodHost + "/login", LoginURL: "https://" + goodHost + "/login/logar",
			UserField: "usuario", PasswordField: "senha", Cookie: "PHPSESSID",
			Success: "/navegacao", LoggedOut: "/login",
		},
	}
}

func noRedirect(c *http.Client) *http.Client {
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func TestFormLoginInjectsTheSessionCookie(t *testing.T) {
	site := &phpSite{sessions: map[string]bool{}}
	h := newHarness(t, formCred(), site.handler)
	c := noRedirect(h.client("token-a"))

	get := func(path, cookie string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, "https://"+goodHost+path, nil)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := get("/navegacao", "PHPSESSID=forged; other=1")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "page /navegacao" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	if got := site.cookies[0]; strings.Contains(got, "forged") || !strings.Contains(got, "other=1") || !strings.Contains(got, "PHPSESSID=sess-") {
		t.Fatalf("cookie at the site: %q", got)
	}
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if strings.Contains(sc, "PHPSESSID") {
			t.Fatalf("session cookie reached the client: %q", sc)
		}
	}
	get("/x", "").Body.Close()
	if site.logins != 1 {
		t.Fatalf("logins = %d, want 1 (the session is reused)", site.logins)
	}

	// A rotated session id is kept by the broker, never shown.
	resp = get("/rotate", "")
	resp.Body.Close()
	if len(resp.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("Set-Cookie reached the client: %v", resp.Header.Values("Set-Cookie"))
	}
	if resp = get("/y", ""); resp.StatusCode != 200 {
		t.Fatalf("after rotation: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// The session ends on the site: the client sees the redirect once, and
	// the next request logs in again.
	get("/expire", "").Body.Close()
	if resp = get("/z", ""); resp.StatusCode != http.StatusFound {
		t.Fatalf("stale session: %d", resp.StatusCode)
	}
	resp.Body.Close()
	if resp = get("/z", ""); resp.StatusCode != 200 {
		t.Fatalf("after a new login: %d", resp.StatusCode)
	}
	resp.Body.Close()
	if site.logins != 2 {
		t.Fatalf("logins = %d, want 2", site.logins)
	}
	// A logout through the client drops the session at once.
	get("/logout", "").Body.Close()
	if resp = get("/w", ""); resp.StatusCode != 200 {
		t.Fatalf("after logout: %d", resp.StatusCode)
	}
	resp.Body.Close()
	if site.logins != 3 {
		t.Fatalf("logins = %d, want 3", site.logins)
	}
}

func TestFormLoginRefused(t *testing.T) {
	site := &phpSite{sessions: map[string]bool{}}
	cred := formCred()
	cred.Username = "wrong@example.com"
	h := newHarness(t, cred, site.handler)
	resp, err := noRedirect(h.client("token-a")).Get("https://" + goodHost + "/navegacao")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "login refused") || strings.Contains(string(body), secretValue) {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestFormLoginConfig(t *testing.T) {
	cred := formCred()
	cred.FormLogin.LoginURL = "https://" + evilHost + "/login"
	if err := (&Config{Credentials: []Credential{cred}}).Validate(); err == nil {
		t.Fatal("a login URL on another host was accepted")
	}
	cred = formCred()
	if err := (&Config{Credentials: []Credential{cred}}).Validate(); err != nil {
		t.Fatal(err)
	}
}
