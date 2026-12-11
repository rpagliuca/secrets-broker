package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// YESSecurity makes a credential out of a user's e-mail and password on a
// platform that signs its users in through a security service (POST /login,
// then POST /upgrade-token-with-credentials with the chosen user,
// organization and application system) and takes the resulting JWT in the
// AUTH_TOKEN header, with the credentials of the token repeated in
// SECURITY_TOKEN_* headers. The secret is the password. The broker signs in
// itself, keeps the token until shortly before it expires, and puts the
// headers on each request of a client that holds a grant: the client sees
// neither the password nor the token.
//
// The security service is never one of the credential's hosts: a client
// reaches only the API hosts, so it cannot ask the security service for a
// fresh token of its own. The secret must be bound to the security
// service's host as well as to the API hosts.
type YESSecurity struct {
	// LoginURL is the sign-in endpoint (POST, JSON {"email","password"}).
	LoginURL string `json:"login_url"`
	// UpgradeURL is where the token is upgraded with the chosen
	// credentials. It must be on the host of LoginURL.
	UpgradeURL string `json:"upgrade_url"`
	// User, Organization and ApplicationSystem choose one entry of the
	// credential list the sign-in returns. Each matches the entry's SID or
	// description, case ignored. When nothing matches, the error lists the
	// choices (their SIDs and descriptions, never a token).
	User              string `json:"user"`
	Organization      string `json:"organization"`
	ApplicationSystem string `json:"applicationsystem"`
	// MFA marks a user with a second factor: the sign-in also takes the
	// one-time code of the user's authenticator app (mfa_code), typed by
	// the approver with the approval. The broker cannot sign in again on
	// its own, so the grant ends with the token it opened, and each client
	// keeps its own token.
	MFA bool `json:"mfa,omitempty"`
}

// yesSession is a token kept for a credential, with what the token says
// about itself.
type yesSession struct {
	spec   string
	token  string
	claims yesClaims
	since  time.Time
	until  time.Time
}

type yesClaims struct {
	ExpirationDate int64 `json:"expiration_date"`
	Exp            int64 `json:"exp"`
	Credentials    struct {
		UserUUID              string `json:"user_uuid"`
		OrganizationUUID      string `json:"organization_uuid"`
		ApplicationsystemUUID string `json:"applicationsystem_uuid"`
	} `json:"credentials"`
}

const (
	// yesMargin is how long before its expiry a token stops being used.
	yesMargin = 5 * time.Minute
	// yesDefaultAge is how long a token without an expiry is used.
	yesDefaultAge = time.Hour
	// yesRetry is how old a token must be before a 401 drops it.
	yesRetry = time.Minute
)

// yesHeaders are the request headers the broker owns on a yes_security
// credential: whatever a client sends under these names is dropped.
// OVERRIDE_ACS is a bypass header of the platform that no client of the
// broker may send.
var yesHeaders = []string{
	"Authorization",
	"AUTH_TOKEN",
	"SECURITY_TOKEN_USER_ID",
	"SECURITY_TOKEN_CREDENTIALS_USER_UUID",
	"SECURITY_TOKEN_CREDENTIALS_ORGANIZATION_UUID",
	"SECURITY_TOKEN_CREDENTIALS_APPLICATIONSYSTEM_UUID",
	"OVERRIDE_ACS",
}

func (cr *Credential) validateYESSecurity() error {
	y := cr.YESSecurity
	if y == nil || y.LoginURL == "" || y.UpgradeURL == "" || y.User == "" || y.Organization == "" || y.ApplicationSystem == "" {
		return fmt.Errorf("credential %q: scheme yes_security needs yes_security with login_url, upgrade_url, user, organization and applicationsystem", cr.Name)
	}
	if cr.Username == "" || cr.TokenURL != "" || cr.Upstream != "" {
		return fmt.Errorf("credential %q: scheme yes_security needs a username (the e-mail), and takes no token_url or upstream", cr.Name)
	}
	login, err1 := url.Parse(y.LoginURL)
	upgrade, err2 := url.Parse(y.UpgradeURL)
	if err1 != nil || err2 != nil || login.Scheme != "https" || upgrade.Scheme != "https" ||
		login.User != nil || upgrade.User != nil || !hostRE.MatchString(login.Host) || login.Host != upgrade.Host {
		return fmt.Errorf("credential %q: yes_security login_url and upgrade_url must be https on one host", cr.Name)
	}
	if slices.Contains(cr.Hosts, login.Host) {
		return fmt.Errorf("credential %q: the security service %s must not be one of the credential's hosts", cr.Name, login.Host)
	}
	if y.MFA && strings.Contains(cr.Name, "{") {
		return fmt.Errorf("credential %q: yes_security with mfa takes no {repo} name: the code opens one token for the credential", cr.Name)
	}
	return nil
}

func (y *YESSecurity) loginHost() string {
	u, _ := url.Parse(y.LoginURL)
	return u.Host
}

// spec is what a kept token depends on: a reload that changes it signs in
// again.
func (cr *Credential) yesSpec() string {
	y := cr.YESSecurity
	return strings.Join([]string{cr.Username, y.LoginURL, y.UpgradeURL, y.User, y.Organization, y.ApplicationSystem, fmt.Sprint(y.MFA)}, "\x00")
}

// yesKey is where the token of a credential is kept: one per credential, or,
// with mfa, one per client, opened with the code typed for that client.
func yesKey(p Principal, cred *Credential) string {
	if cred.YESSecurity.MFA {
		return p.ID + "\x00" + cred.Name
	}
	return cred.Name
}

func (s *Server) yesCached(key string, cred *Credential) (yesSession, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	sess, ok := s.yesCache[key]
	return sess, ok && sess.spec == cred.yesSpec() && time.Now().Before(sess.until)
}

// yesToken returns the token of a yes_security credential, signing in when
// there is none or it is about to expire, and the values that must never
// come back in a response.
func (s *Server) yesToken(ctx context.Context, p Principal, cred *Credential, sec Secret) (yesSession, [][]byte, error) {
	needles := [][]byte{sec.Value}
	key := yesKey(p, cred)
	if sess, ok := s.yesCached(key, cred); ok {
		return sess, append(needles, []byte(sess.token)), nil
	}
	if cred.YESSecurity.MFA {
		// The token was opened with the one-time code when the request
		// was approved. The broker cannot open another on its own.
		// Every grant that rode on it ends: the credential's own and
		// those of its scopes.
		if e, ok := s.Approver.(interface {
			End(principal, credential, why string)
		}); ok {
			for _, name := range append([]string{cred.Name}, s.heldScopes(p, cred)...) {
				e.End(p.ID, name, "the token opened with the one-time code is over")
			}
		}
		return yesSession{}, nil, errYESCodeOver
	}
	// One sign-in at a time: requests that arrive together share it.
	s.formLoginMu.Lock()
	defer s.formLoginMu.Unlock()
	if sess, ok := s.yesCached(key, cred); ok {
		return sess, append(needles, []byte(sess.token)), nil
	}
	if !slices.Contains(sec.Hosts, cred.YESSecurity.loginHost()) {
		return yesSession{}, nil, errHostNotBound
	}
	sess, err := s.yesLogin(ctx, cred, sec, "")
	if err != nil {
		return yesSession{}, nil, err
	}
	s.yesKeep(key, sess)
	return sess, append(needles, []byte(sess.token)), nil
}

var errYESCodeOver = errors.New("the token opened with the one-time code is over; ask again")

func (s *Server) yesKeep(key string, sess yesSession) {
	s.cacheMu.Lock()
	if s.yesCache == nil {
		s.yesCache = map[string]yesSession{}
	}
	s.yesCache[key] = sess
	s.cacheMu.Unlock()
}

// yesWithCode reports the yes_security credential with mfa that a grant
// name stands for, or nil: the credential itself or one of its scopes. A
// scope is granted with the code too, and its grant rides on the token the
// code opens; what the scope allows is still judged on every request.
func (c *Config) yesWithCode(credential string) *Credential {
	for i := range c.Credentials {
		cr := &c.Credentials[i]
		if cr.Scheme != "yes_security" || cr.YESSecurity == nil || !cr.YESSecurity.MFA {
			continue
		}
		if cr.Name == credential {
			return cr
		}
		if sc, _ := cr.scopeFor(credential); sc != nil {
			return cr
		}
	}
	return nil
}

// yesUnlock signs in to a yes_security credential with mfa, with the
// one-time code typed by the approver, and keeps the token for the client.
// It returns when the token stops being used: the grant must not outlive it.
func (s *Server) yesUnlock(p Principal, cred *Credential, code string) (time.Time, error) {
	if !yesCodeRE.MatchString(code) {
		return time.Time{}, fmt.Errorf("the one-time code for %s must be 6 digits", cred.Name)
	}
	sec, err := s.store.Get(cred.secretName())
	if err == nil && !slices.Contains(sec.Hosts, cred.YESSecurity.loginHost()) {
		err = errHostNotBound
	}
	if err != nil {
		return time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.formLoginMu.Lock()
	defer s.formLoginMu.Unlock()
	sess, err := s.yesLogin(ctx, cred, sec, code)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", cred.Name, err)
	}
	s.yesKeep(yesKey(p, cred), sess)
	return sess.until, nil
}

var yesCodeRE = regexp.MustCompile(`^[0-9]{6}$`)

// yesDrop forgets the token of a credential after the platform refused it,
// so that the next request signs in again. The platform also answers 401
// for lack of a right; a token signed in less than yesRetry ago is kept, so
// that such answers never turn into one sign-in per request.
//
// A token opened with a one-time code is kept: the broker could not open
// another, and the grant ends with it anyway.
func (s *Server) yesDrop(p Principal, cred *Credential) {
	if cred.YESSecurity.MFA {
		return
	}
	s.cacheMu.Lock()
	if sess, ok := s.yesCache[cred.Name]; ok && time.Since(sess.since) >= yesRetry {
		delete(s.yesCache, cred.Name)
	}
	s.cacheMu.Unlock()
}

type yesChoice struct {
	UserUUID              string `json:"user_uuid"`
	UserSID               string `json:"user_sid"`
	UserDes               string `json:"user_des"`
	OrganizationUUID      string `json:"organization_uuid"`
	OrganizationSID       string `json:"organization_sid"`
	OrganizationDes       string `json:"organization_des"`
	ApplicationsystemUUID string `json:"applicationsystem_uuid"`
	ApplicationsystemSID  string `json:"applicationsystem_sid"`
	ApplicationsystemDes  string `json:"applicationsystem_des"`
}

type yesLoginData struct {
	Token                string `json:"token"`
	AvailableCredentials struct {
		CredentialList []yesChoice `json:"credential_list"`
	} `json:"available_credentials"`
}

func yesMatch(want, sid, des string) bool {
	return strings.EqualFold(want, sid) || strings.EqualFold(want, des)
}

func (s *Server) yesLogin(ctx context.Context, cred *Credential, sec Secret, code string) (yesSession, error) {
	y := cred.YESSecurity
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	form := map[string]string{"email": cred.Username, "password": string(sec.Value)}
	if code != "" {
		form["mfa_code"] = code
	}
	var login yesLoginData
	if err := s.yesPost(ctx, y.LoginURL, "", form, &login); err != nil {
		return yesSession{}, fmt.Errorf("sign-in: %w", err)
	}
	var chosen *yesChoice
	var offered []string
	for i, c := range login.AvailableCredentials.CredentialList {
		if yesMatch(y.User, c.UserSID, c.UserDes) && yesMatch(y.Organization, c.OrganizationSID, c.OrganizationDes) &&
			yesMatch(y.ApplicationSystem, c.ApplicationsystemSID, c.ApplicationsystemDes) {
			chosen = &login.AvailableCredentials.CredentialList[i]
			break
		}
		offered = append(offered, fmt.Sprintf("user %s (%s) / organization %s (%s) / applicationsystem %s (%s)",
			c.UserSID, c.UserDes, c.OrganizationSID, c.OrganizationDes, c.ApplicationsystemSID, c.ApplicationsystemDes))
	}
	if chosen == nil {
		return yesSession{}, fmt.Errorf("sign-in: no credential matches user %q, organization %q and applicationsystem %q; offered: %s",
			y.User, y.Organization, y.ApplicationSystem, strings.Join(offered, "; "))
	}
	body := map[string]any{
		"credentials": map[string]string{
			"user_uuid":              chosen.UserUUID,
			"organization_uuid":      chosen.OrganizationUUID,
			"applicationsystem_uuid": chosen.ApplicationsystemUUID,
		},
		"token": login.Token,
	}
	var upgraded yesLoginData
	if err := s.yesPost(ctx, y.UpgradeURL, login.Token, body, &upgraded); err != nil {
		return yesSession{}, fmt.Errorf("upgrade of the token: %w", err)
	}
	claims, err := yesParseClaims(upgraded.Token)
	if err != nil {
		return yesSession{}, err
	}
	until := time.Now().Add(yesDefaultAge)
	exp := claims.ExpirationDate
	if exp == 0 {
		exp = claims.Exp
	}
	if exp > 0 {
		until = time.Unix(exp, 0).Add(-yesMargin)
	}
	if !time.Now().Before(until) {
		return yesSession{}, errors.New("sign-in: the token is already expiring")
	}
	return yesSession{spec: cred.yesSpec(), token: upgraded.Token, claims: claims, since: time.Now(), until: until}, nil
}

// yesPost posts a JSON body and reads the token data of the answer, which
// may come bare or inside "data". The body of a refusal is not repeated: it
// may echo what was sent.
func (s *Server) yesPost(ctx context.Context, target, token string, body any, out *yesLoginData) error {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header["AUTH_TOKEN"] = []string{token}
	}
	resp, err := s.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the service answered %d", resp.StatusCode)
	}
	var wrapped struct {
		Data yesLoginData `json:"data"`
		yesLoginData
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return errors.New("the answer is not JSON")
	}
	*out = wrapped.yesLoginData
	if out.Token == "" {
		*out = wrapped.Data
	}
	if len(out.Token) < minSecretLen {
		return errors.New("the answer has no token")
	}
	return nil
}

func yesParseClaims(token string) (yesClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return yesClaims{}, errors.New("the token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return yesClaims{}, errors.New("the token payload is not base64url")
	}
	var c yesClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return yesClaims{}, errors.New("the token payload is not JSON")
	}
	if c.Credentials.UserUUID == "" || c.Credentials.OrganizationUUID == "" || c.Credentials.ApplicationsystemUUID == "" {
		return yesClaims{}, errors.New("the token carries no credentials")
	}
	return c, nil
}

// setYESHeaders drops what the client sent under the headers the broker
// owns and writes the token and its credentials. The names are written as
// the platform spells them, not canonicalized.
func setYESHeaders(h http.Header, sess yesSession) {
	for k := range h {
		for _, owned := range yesHeaders {
			if strings.EqualFold(k, owned) {
				delete(h, k)
			}
		}
	}
	c := sess.claims.Credentials
	h["AUTH_TOKEN"] = []string{sess.token}
	h["SECURITY_TOKEN_USER_ID"] = []string{c.UserUUID}
	h["SECURITY_TOKEN_CREDENTIALS_USER_UUID"] = []string{c.UserUUID}
	h["SECURITY_TOKEN_CREDENTIALS_ORGANIZATION_UUID"] = []string{c.OrganizationUUID}
	h["SECURITY_TOKEN_CREDENTIALS_APPLICATIONSYSTEM_UUID"] = []string{c.ApplicationsystemUUID}
}
