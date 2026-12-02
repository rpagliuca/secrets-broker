package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// FormLogin makes a credential out of a user name and password typed in a
// web login form, for a site that keeps the login in a session cookie (a
// PHP session, for instance). The secret is the password. The broker posts
// the form itself, keeps the session cookie, and puts it on each request of
// a client that holds a grant: the client sees neither the password nor the
// cookie, and revoking the grant cuts it off at once, while the session on
// the site goes on serving whoever the broker lets through.
type FormLogin struct {
	// PageURL, when set, is fetched before the login to get the session
	// cookie the form expects (the login page).
	PageURL string `json:"page_url,omitempty"`
	// LoginURL is where the form is posted, as
	// application/x-www-form-urlencoded.
	LoginURL string `json:"login_url"`
	// UserField and PasswordField are the names of the form fields. The
	// user name is the credential's Username.
	UserField     string `json:"user_field"`
	PasswordField string `json:"password_field"`
	// Cookie is the name of the session cookie.
	Cookie string `json:"cookie"`
	// Success is the start of the Location of the redirect that answers a
	// good login, such as "/home". Anything else is a failed login.
	Success string `json:"success"`
	// LoggedOut is the start of the Location of a redirect that means the
	// session is over, such as "/login": the broker drops the cookie and
	// logs in again on the next request.
	LoggedOut string `json:"logged_out"`
	// MaxAge is how long a session is used before a new login, whatever
	// the site says (default 4h).
	MaxAge string `json:"max_age,omitempty"`
}

type formSession struct {
	cookie string
	since  time.Time
}

const formDefaultAge = 4 * time.Hour

func (f *FormLogin) maxAge() time.Duration {
	d, err := time.ParseDuration(f.MaxAge)
	if err != nil || d <= 0 {
		return formDefaultAge
	}
	return d
}

func (cr *Credential) validateFormLogin() error {
	f := cr.FormLogin
	if f == nil || f.LoginURL == "" || f.UserField == "" || f.PasswordField == "" || f.Cookie == "" ||
		!strings.HasPrefix(f.Success, "/") || !strings.HasPrefix(f.LoggedOut, "/") {
		return fmt.Errorf("credential %q: scheme form_login needs form_login with login_url, user_field, password_field, cookie, success and logged_out", cr.Name)
	}
	if cr.Username == "" || cr.TokenURL != "" || cr.Upstream != "" {
		return fmt.Errorf("credential %q: scheme form_login needs a username, and takes no token_url or upstream", cr.Name)
	}
	if f.MaxAge != "" {
		if d, err := time.ParseDuration(f.MaxAge); err != nil || d <= 0 {
			return fmt.Errorf("credential %q: form_login max_age must be a duration", cr.Name)
		}
	}
	for _, raw := range []string{f.PageURL, f.LoginURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || !slices.Contains(cr.Hosts, u.Host) {
			return fmt.Errorf("credential %q: form_login URLs must be https on one of the credential's hosts", cr.Name)
		}
	}
	return nil
}

// formCookie returns the session cookie of a form_login credential, logging
// in when there is none or it is too old, and the values that must never
// come back in a response.
func (s *Server) formCookie(ctx context.Context, cred *Credential, sec Secret) (string, [][]byte, error) {
	f := cred.FormLogin
	needles := [][]byte{sec.Value}
	s.cacheMu.Lock()
	sess, hit := s.formCache[cred.Name]
	s.cacheMu.Unlock()
	if hit && time.Since(sess.since) < f.maxAge() {
		return sess.cookie, append(needles, []byte(sess.cookie)), nil
	}
	// One login at a time: requests that arrive together share it.
	s.formLoginMu.Lock()
	defer s.formLoginMu.Unlock()
	s.cacheMu.Lock()
	sess, hit = s.formCache[cred.Name]
	s.cacheMu.Unlock()
	if hit && time.Since(sess.since) < f.maxAge() {
		return sess.cookie, append(needles, []byte(sess.cookie)), nil
	}
	cookie, err := s.formLogin(ctx, cred, sec)
	if err != nil {
		return "", nil, err
	}
	s.cacheMu.Lock()
	if s.formCache == nil {
		s.formCache = map[string]formSession{}
	}
	s.formCache[cred.Name] = formSession{cookie, time.Now()}
	s.cacheMu.Unlock()
	return cookie, append(needles, []byte(cookie)), nil
}

func (s *Server) formLogin(ctx context.Context, cred *Credential, sec Secret) (string, error) {
	f := cred.FormLogin
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cookie := ""
	take := func(resp *http.Response) {
		for _, c := range resp.Cookies() {
			if c.Name == f.Cookie && c.Value != "" && c.MaxAge >= 0 {
				cookie = c.Value
			}
		}
	}
	send := func(req *http.Request) (*http.Response, error) {
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: f.Cookie, Value: cookie})
		}
		resp, err := s.Transport.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		take(resp)
		return resp, nil
	}
	if f.PageURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.PageURL, nil)
		if err != nil {
			return "", err
		}
		if _, err := send(req); err != nil {
			return "", fmt.Errorf("login page: %w", err)
		}
	}
	form := url.Values{f.UserField: {cred.Username}, f.PasswordField: {string(sec.Value)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.LoginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if u, err := url.Parse(f.LoginURL); err == nil {
		req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	}
	if f.PageURL != "" {
		req.Header.Set("Referer", f.PageURL)
	}
	resp, err := send(req)
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	// Only the status and the redirect: the body may echo the form.
	loc := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode > 399 || !strings.HasPrefix(redirectPath(loc), f.Success) {
		return "", fmt.Errorf("login refused: the site answered %d to %q", resp.StatusCode, redirectPath(loc))
	}
	if len(cookie) < minSecretLen {
		return "", errors.New("login: the site set no session cookie")
	}
	return cookie, nil
}

// redirectPath is the path of a Location header, without the host.
func redirectPath(loc string) string {
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	return u.Path
}

// formResponse looks at a response of a form_login credential before it goes
// to the client: a new session cookie replaces the kept one and never
// reaches the client; a redirect to the login page drops the session, so
// that the next request logs in again.
func (s *Server) formResponse(cred *Credential, resp *http.Response) {
	f := cred.FormLogin
	var kept []string
	for _, line := range resp.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil || c.Name != f.Cookie {
			kept = append(kept, line)
			continue
		}
		s.cacheMu.Lock()
		if c.Value == "" || c.MaxAge < 0 {
			delete(s.formCache, cred.Name)
		} else if s.formCache != nil {
			s.formCache[cred.Name] = formSession{c.Value, time.Now()}
		}
		s.cacheMu.Unlock()
	}
	resp.Header.Del("Set-Cookie")
	for _, line := range kept {
		resp.Header.Add("Set-Cookie", line)
	}
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 && strings.HasPrefix(redirectPath(resp.Header.Get("Location")), f.LoggedOut) {
		s.cacheMu.Lock()
		delete(s.formCache, cred.Name)
		s.cacheMu.Unlock()
	}
}

// withSessionCookie returns the Cookie header of a request with the session
// cookie set to value, dropping whatever the client sent under that name.
func withSessionCookie(h http.Header, name, value string) string {
	parts := []string{name + "=" + value}
	for _, line := range h.Values("Cookie") {
		for _, p := range strings.Split(line, ";") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if k, _, _ := strings.Cut(p, "="); strings.TrimSpace(k) == name {
				continue
			}
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "; ")
}
