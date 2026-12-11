// Package web is the phone panel of the broker: grants in force, requests to
// answer (with a passkey), what happened, the vault (open with a passkey,
// close, rotation). It sits behind a Google login and listens on loopback
// only; a tunnel publishes it. It talks to the broker through the control
// socket and reads the audit log; it sees no secret, except the vault key
// on its way to the broker when the vault is opened with a passkey.
package web

import (
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rpagliuca/secrets-broker/broker"
)

// faviconPath is the only response whose policy allows an inline style.
const faviconPath = "/static/favicon.svg"

//go:embed pages/*.html static/*
var files embed.FS

// SessionNames gives a client a name and a state when the broker did not:
// for instance, the task system the clients are sessions of. Optional.
type SessionNames interface {
	// Name of the client, or "".
	Name(id string) string
	// State of the client ("active", "ended"), or "".
	State(id string) string
}

type noNames struct{}

func (noNames) Name(string) string  { return "" }
func (noNames) State(string) string { return "" }

// Server is the screens and actions of the panel. It is always behind the
// login.
type Server struct {
	broker Broker
	// refusalGrace is, with a broker without "release", how long a refusal
	// without cooldown stays in force before the panel ends it: the client
	// learns of a refusal, and reads the approver's text, only when it asks
	// again (secrets-broker wait asks every 5 s), and ending the cooldown at
	// once erased both. later runs f after d (time.AfterFunc); nil runs it
	// at once, for the tests.
	refusalGrace time.Duration
	later        func(d time.Duration, f func())
	passkeys     *Passkeys
	names        SessionNames
	// risks classify the credentials; one not listed shows as high.
	risks map[string]Risk
	// cards give some credentials the look of their service.
	cards []Card
	// orgs give the owners of the credentials a name and a colour.
	orgs []Org
	// rotation, brokerConfig and vaultPublicKey serve the vault page.
	rotation       *Rotation
	brokerConfig   string
	vaultPublicKey string
	durations      []time.Duration
	origin         string // public origin, checked on every action
	zone           *time.Location
	now            func() time.Time
	tr             *Translator
	pages          *template.Template
	// mfaDevices maps a key name in the risks ("yk1") to its serial, and
	// mfaCommand is the command that copies a code (see Config).
	mfaDevices map[string]string
	mfaCommand string
	// storeKeyCommand is shown on the vault page: how to store the vault
	// key for the enabled passkeys, from where that key is kept.
	storeKeyCommand string
}

// Routes returns the panel without the login; the caller puts it behind
// Login.Protect.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /passkey", s.passkeyPage)
	mux.HandleFunc("GET /usage", s.usage)
	mux.HandleFunc("GET /request/{id}", s.requestPage)
	mux.HandleFunc("GET /vault", s.vaultPage)
	mux.HandleFunc("POST /vault/prf/begin", s.prfBegin)
	mux.HandleFunc("POST /vault/prf/finish", s.prfFinish)
	mux.HandleFunc("POST /vault/open/begin", s.openBegin)
	mux.HandleFunc("POST /vault/open/finish", s.openFinish)
	mux.HandleFunc("POST /vault/close", s.closeVault)
	mux.HandleFunc("GET /live", s.live)
	// The colours of the owners come from the configuration, as a
	// stylesheet: the policy below forbids inline styles.
	mux.HandleFunc("GET /static/orgs.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		io.WriteString(w, orgsCSS(s.orgs))
	})
	static, _ := fs.Sub(files, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("POST /revoke", s.revoke)
	mux.HandleFunc("POST /deny", s.deny)
	mux.HandleFunc("POST /unblock", s.unblock)
	mux.HandleFunc("POST /approve/begin", s.approveBegin)
	mux.HandleFunc("POST /approve/finish", s.approveFinish)
	mux.HandleFunc("POST /passkey/register/begin", s.registerBegin)
	mux.HandleFunc("POST /passkey/register/finish", s.registerFinish)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		csp := "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
		if r.URL.Path == faviconPath {
			// The favicon follows the theme with a <style> of its own; as an
			// image it runs no script.
			csp += "; style-src 'unsafe-inline'"
		}
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer the browser sends
		// "Origin: null" on form posts, and the check below refuses it.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		// Every action must come from a page of this panel.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.sameOrigin(r) {
			replyError(w, http.StatusForbidden, s.tr.T("err.other_origin"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Risk is how risky a credential is and why, from the risks file. MFA says
// where the one-time code of a credential that needs one is: "yk1 ·
// Issuer (account)", the key and the account as the authenticator app
// shows it. MFAEnforced says the provider itself refuses the key without
// the code, so that a leaked key is worth nothing. Access says whether the
// credential only reads ("read") or can change something ("write"); one
// without it shows as write.
type Risk struct {
	Risk        string `json:"risk"`
	Why         string `json:"why"`
	Access      string `json:"access,omitempty"`
	MFA         string `json:"mfa,omitempty"`
	MFAEnforced bool   `json:"mfa_enforced_by_provider,omitempty"`
}

var riskOrder = map[string]int{"high": 0, "medium": 1, "low": 2}

// LoadRisks reads the classification, by name as the broker grants it.
func LoadRisks(path string) (map[string]Risk, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var risks map[string]Risk
	if err := json.Unmarshal(raw, &risks); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for name, r := range risks {
		if _, ok := riskOrder[r.Risk]; !ok {
			return nil, fmt.Errorf("%s: %s has risk %q; use high, medium or low", path, name, r.Risk)
		}
		if r.Access != "" && r.Access != "read" && r.Access != "write" {
			return nil, fmt.Errorf("%s: %s has access %q; use read or write", path, name, r.Access)
		}
	}
	return risks, nil
}

// patternRisk finds the risk of a name that is an instance of a scope with
// parameters: "org/git/repo/app/read" uses "org/git/repo/{repo}/read".
func patternRisk(risks map[string]Risk, name string) (Risk, bool) {
	parts := strings.Split(name, "/")
	for pattern, r := range risks {
		p := strings.Split(pattern, "/")
		if len(p) != len(parts) || !strings.Contains(pattern, "{") {
			continue
		}
		match := true
		for i := range p {
			if !(strings.HasPrefix(p[i], "{") && strings.HasSuffix(p[i], "}")) && p[i] != parts[i] {
				match = false
				break
			}
		}
		if match {
			return r, true
		}
	}
	return Risk{}, false
}

// badge is a credential with its risk, ready for a page. One without a
// classification shows as high risk: better too much attention.
func (s *Server) badge(name string) badgeView {
	r, ok := s.risks[name]
	if !ok {
		r, ok = patternRisk(s.risks, name)
	}
	if !ok {
		r = Risk{Risk: "high", Why: s.tr.T("risk.unclassified")}
	}
	b := badgeView{Name: name, Risk: r.Risk, Label: s.tr.T("risk." + r.Risk), Why: r.Why, MFA: r.MFA, Access: r.Access}
	if b.Access != "read" {
		b.Access = "write"
	}
	b.AccessLabel = s.tr.T("access." + b.Access)
	if b.Card = cardFor(s.cards, name); b.Card != nil {
		dress(s.orgs, b.Card)
	}
	if key, account, ok := strings.Cut(r.MFA, " · "); ok {
		b.MFAKey, b.MFAAccount = key, account
	} else {
		b.MFAAccount = r.MFA
	}
	b.MFACommand = s.codeCommand(b.MFAKey, b.MFAAccount)
	return b
}

// codeCommand fills the configured command that copies the code of an
// authenticator account: {serial} is the key's serial and {account} the
// account as the CLI looks it up ("Issuer:account"), quoted for a shell.
func (s *Server) codeCommand(key, account string) string {
	serial := s.mfaDevices[key]
	if s.mfaCommand == "" || serial == "" || account == "" {
		return ""
	}
	if issuer, rest, ok := strings.Cut(account, " ("); ok && strings.HasSuffix(rest, ")") {
		account = issuer + ":" + strings.TrimSuffix(rest, ")")
	}
	return strings.NewReplacer("{serial}", serial, "{account}", strconv.Quote(account)).Replace(s.mfaCommand)
}

type view struct {
	Email       string
	Sealed      bool
	BrokerError string
	Notice      string
	// Renew lists the secrets past 70% of their validity, or expired.
	Renew      []string
	Period     string
	BySecret   bool
	HasPasskey bool
	Requests   []requestView
	// Open is what each client holds open now, one card for each, and
	// OpenTotal how many grants that is in all.
	Open      []openView
	OpenTotal int
	Cooldowns []cooldownView
	Sessions  []sessionView
	Secrets   []secretView
	Unused    []badgeView
	Passkeys  []passkeyView
	Vault     *vaultView
	// Request is the request opened alone, full screen (/request/<id>).
	Request *requestView
}

type badgeView struct {
	Name, Risk, Label, Why, MFA string
	// Access is "read" or "write", and AccessLabel its word on the page.
	Access, AccessLabel string
	// MFAKey and MFAAccount split MFA: the key ("yk1") and the account to
	// look up in the authenticator app. MFACommand copies its code.
	MFAKey, MFAAccount, MFACommand string
	// Card is the look of its service, when a card matches the name.
	Card *cardView
}

// pieceView is the mark of a service in a summary, once for each access:
// filled where the permissions can change something, pale where they only
// read. What no card reads shows the sign of its access instead of a mark.
// Tip says it in words, for whoever points at it.
type pieceView struct {
	Access, Brand, Logo, Initials, Org, OrgClass, Tip string
	N                                                 int
}

// pieces sums up permissions as pieces: those that only read first.
func (s *Server) pieces(badges []badgeView) []pieceView {
	var out []pieceView
	for _, access := range []string{"read", "write"} {
		at := map[string]int{}
		for _, b := range badges {
			if b.Access != access {
				continue
			}
			p := pieceView{Access: access}
			if c := b.Card; c != nil {
				p.Brand, p.Logo, p.Initials, p.Org, p.OrgClass = c.Brand, c.Logo, c.Initials, c.Org, c.OrgClass
			}
			key := p.Brand + "\x00" + p.Org
			i, ok := at[key]
			if !ok {
				i = len(out)
				at[key] = i
				out = append(out, p)
			}
			out[i].N++
		}
	}
	// The pieces of one owner come together, those that only read first.
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Access != b.Access {
			return a.Access == "read"
		}
		if (a.Brand == "") != (b.Brand == "") {
			return b.Brand == ""
		}
		if a.Org != b.Org {
			return a.Org < b.Org
		}
		return a.Brand < b.Brand
	})
	for i := range out {
		p := &out[i]
		if p.Access == "read" {
			p.Tip = s.tr.T("home.n_read", p.N)
		} else {
			p.Tip = s.tr.T("home.n_write", p.N)
		}
		if p.Brand != "" {
			p.Tip = p.Brand + " · " + p.Tip
		}
		if p.Org != "" {
			p.Tip = p.Org + " · " + p.Tip
		}
	}
	return out
}

// orgClasses are the classes of the owners among some pieces, each once.
func orgClasses(pieces []pieceView) []string {
	var out []string
	for _, p := range pieces {
		if p.OrgClass != "" && !slices.Contains(out, p.OrgClass) {
			out = append(out, p.OrgClass)
		}
	}
	sort.Strings(out)
	return out
}

// requestView is what one client waits for: every request of it waiting,
// answered together. ID is the oldest, IDs all of them.
type requestView struct {
	ID, Session, Name, Ago string
	IDs                    []string
	High                   bool
	// For the summary card of the home page: how many of each risk, and
	// whether one needs a one-time code.
	Highs, Mediums, Lows int
	NeedsCode            bool
	// Reads and Writes count the credentials that only read and those that
	// can change something; Split says the request has both, and then each
	// kind takes its own duration.
	Reads, Writes int
	Split         bool
	// Suggested is the duration the client asked for, for the page.
	Suggested   string
	Credentials []credentialView
	// Sections are the credentials for the request page: those that only
	// read first, then those that can change something, each grouped by
	// service and by the thing they are of. What only reads is quicker to
	// review and is granted first, with a button of its own, so the client
	// starts working while the rest waits.
	Sections  []sectionView
	Durations []durationView
	// Pieces sum the request up on the home page; Orgs are the classes of
	// the owners among them, for the edge of the card.
	Pieces []pieceView
	Orgs   []string
}

// Kinds are the two accesses, in the order of the page.
func (requestView) Kinds() []string { return []string{"read", "write"} }

// sectionView is the credentials of a request of one access, "read" or
// "write".
type sectionView struct {
	Access    string
	N         int
	Providers []providerView
}

// credentialView is a credential in a request, with the client's reason.
type credentialView struct {
	Badge badgeView
	// Request is the id of the request it came in.
	Request string
	Reason  string
	// NeedsCode: granted only with the one-time code typed with it.
	NeedsCode bool
	// Query is the SQL the client wants to run once, and Timeout the most
	// it asked for; empty for what is not a database.
	Query, Timeout string
	QueryLines     int
	// Parts is the name split on slashes, shown with the same weight.
	Parts []string
}

type durationView struct {
	Label     string
	Seconds   int64
	Suggested bool
}

type cooldownView struct {
	Session, Name, Until, Left string
	Credentials                []badgeView
}

// itemView is what a client did with a credential in the period.
type itemView struct {
	Badge                           badgeView
	Session, Name, State            string
	Open                            bool
	Until, Left, Window             string
	LastUse                         string // "3 min ago" or "none yet", for the grant in force
	Tail                            string // the end of the name, for a line with little room
	Reason                          string // the client's, for the grant in force
	Requests, Grants, Uses, Denials int
	Lines                           []lineView
}

type sessionView struct {
	Session, Name, State, Last string
	Open, High                 bool
	Items                      []itemView
}

type secretView struct {
	Badge               badgeView
	Open, Uses, Denials int
	Items               []itemView
}

type lineView struct {
	When, Method, Target, Reason string
	Status                       int
	Denied                       bool
}

type passkeyView struct{ Name, Created string }

// maxLines is how many recent uses each client and credential pair shows.
const maxLines = 5

// home is the entry page: only what is alive now (waiting requests, grants
// in force, cooldowns). It does not read the log.
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	v := view{Email: emailOf(r), Notice: r.URL.Query().Get("notice")}
	if s.rotation != nil {
		v.Renew = s.rotation.toRenew(s.now().In(s.zone), s.tr)
	}
	if err := s.alive(&v); err != nil {
		v.BrokerError = err.Error()
	}
	s.show(w, "home.html", v)
}

// live returns only the part of the home page that changes by itself; the
// page fetches it every few seconds. A sealed vault and a broker that does
// not answer go in it too, so the page never looks merely empty.
func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	var v view
	if err := s.alive(&v); err != nil {
		v.BrokerError = err.Error()
	}
	s.show(w, "live", v)
}

// alive fills the waiting requests, the grants in force and the cooldowns,
// from the broker's state only.
func (s *Server) alive(v *view) error {
	sealed, err := s.broker.Sealed()
	if err != nil {
		return err
	}
	v.Sealed = sealed
	requests, err := s.broker.Pending()
	if err != nil {
		return err
	}
	grants, err := s.broker.Grants()
	if err != nil {
		return err
	}
	blocked, err := s.broker.Blocked()
	if err != nil {
		return err
	}
	v.HasPasskey = len(s.passkeys.List()) > 0
	now := s.now()
	names := map[string]string{}
	for _, ps := range byClient(requests) {
		rv := s.requestView(ps, now)
		names[rv.Session] = rv.Name
		v.Requests = append(v.Requests, rv)
	}
	name := func(id string) string {
		if n, ok := names[id]; ok && n != "" {
			return n
		}
		return s.names.Name(id)
	}
	v.Open = s.openGrants(grants, name, now)
	v.OpenTotal = len(grants)
	v.Cooldowns = s.cooldowns(blocked, name, now)
	return nil
}

// requestPage shows, full screen, the request and every other request of
// the same client still waiting: where each reason is read and the
// decision made, once for all. The home page only summarizes.
func (s *Server) requestPage(w http.ResponseWriter, r *http.Request) {
	v := view{Email: emailOf(r), HasPasskey: len(s.passkeys.List()) > 0, Notice: r.URL.Query().Get("notice")}
	if ps := s.clientRequests(r.PathValue("id")); len(ps) > 0 {
		rv := s.requestView(ps, s.now())
		v.Request = &rv
	}
	s.show(w, "request.html", v)
}

// usage is the page of what happened, from the log: by client or by
// credential, in the last 24 hours or 7 days.
func (s *Server) usage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v := view{Email: emailOf(r), Period: "24h", BySecret: q.Get("view") == "secrets"}
	window := 24 * time.Hour
	if q.Get("period") == "7d" {
		v.Period, window = "7d", 7*24*time.Hour
	}
	now := s.now()
	fail := func(err error) {
		if err != nil && v.BrokerError == "" {
			v.BrokerError = err.Error()
		}
	}
	grants, err := s.broker.Grants()
	fail(err)
	events, err := s.broker.Events(now.Add(-window))
	fail(err)

	names := map[string]string{}
	for _, ev := range events {
		if ev.Name != "" {
			names[ev.Principal] = ev.Name
		}
	}
	for _, g := range grants {
		if g.Name != "" {
			names[g.Principal] = g.Name
		}
	}
	name := func(id string) string {
		if n, ok := names[id]; ok {
			return n
		}
		n := s.names.Name(id) // what the log did not name
		names[id] = n
		return n
	}
	counts := s.count(events, grants)
	v.Sessions, v.Secrets = s.summary(counts, name, now)
	if v.BySecret {
		used := map[string]bool{}
		for k := range counts {
			used[k.secret] = true
		}
		for secret := range s.risks {
			if !used[secret] {
				v.Unused = append(v.Unused, s.badge(secret))
			}
		}
		sort.Slice(v.Unused, func(i, j int) bool {
			a, b := v.Unused[i], v.Unused[j]
			if a.Risk != b.Risk {
				return riskOrder[a.Risk] < riskOrder[b.Risk]
			}
			return a.Name < b.Name
		})
	}
	s.show(w, "usage.html", v)
}

// openView is what one client holds open now, summed up for its card on
// the home page: how much, whether any of it can change something, how
// risky, when it ends and what was used last. The card is a few lines, to
// fit many on a phone; it opens into the list of the grants.
type openView struct {
	Session, Name string
	High          bool
	// N grants: Reads only read, Writes can change something; by risk,
	// Highs, Mediums and Lows.
	N, Reads, Writes     int
	Highs, Mediums, Lows int
	// FirstEnd and FirstLeft are when the first grant ends and how long
	// until then.
	FirstEnd, FirstLeft string
	// LastUse is how long ago any of it was used, empty when none was yet;
	// Unused counts the grants never used.
	LastUse string
	Unused  int
	// Recent are the grants used last, the latest first; Items, all.
	Recent []itemView
	Items  []itemView
	// Pieces sum the grants up: the services, by access; Orgs are the
	// classes of the owners among them, for the edge of the card.
	Pieces []pieceView
	Orgs   []string
	// Sections are the grants as the request page shows a request: what
	// only reads first, by service and by target.
	Sections []sectionView
}

// tail is the last two parts of a name, which tell it apart in a card
// where the whole name does not fit.
func tail(name string) string {
	parts := strings.Split(name, "/")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, "/")
}

// recentGrants is how many of the grants used last a card shows.
const recentGrants = 3

// openGrants sums up the grants in force by client, one card for each:
// those with high risk first, then those that can change something.
func (s *Server) openGrants(grants []broker.Grant, name func(string) string, now time.Time) []openView {
	type held struct {
		item        itemView
		until, used time.Time
	}
	byClient := map[string][]held{}
	names := map[string]string{}
	for _, g := range grants {
		item := itemView{Badge: s.badge(g.Credential), Open: true, Until: s.clock(g.Until, now), Left: Short(g.Until.Sub(now)),
			Reason: g.Reason, LastUse: s.tr.T("grant.no_use_yet"), Tail: tail(g.Credential)}
		h := held{item: item, until: g.Until}
		if g.LastUse != nil {
			h.item.LastUse = s.tr.T("grant.ago", Short(now.Sub(*g.LastUse)))
			h.used = *g.LastUse
		}
		byClient[g.Principal] = append(byClient[g.Principal], h)
		if names[g.Principal] == "" {
			names[g.Principal] = g.Name
		}
	}
	out := make([]openView, 0, len(byClient))
	for id, hs := range byClient {
		ov := openView{Session: id, Name: names[id], N: len(hs)}
		if ov.Name == "" {
			ov.Name = name(id)
		}
		first, used := hs[0].until, time.Time{}
		for _, h := range hs {
			b := h.item.Badge
			if b.Access == "read" {
				ov.Reads++
			} else {
				ov.Writes++
			}
			switch b.Risk {
			case "high":
				ov.Highs++
			case "medium":
				ov.Mediums++
			default:
				ov.Lows++
			}
			if h.until.Before(first) {
				first = h.until
			}
			if h.used.IsZero() {
				ov.Unused++
			} else if h.used.After(used) {
				used = h.used
			}
		}
		ov.High = ov.Highs > 0
		ov.FirstEnd, ov.FirstLeft = s.clock(first, now), Short(first.Sub(now))
		if !used.IsZero() {
			ov.LastUse = s.tr.T("grant.ago", Short(now.Sub(used)))
		}
		// Used last: the latest first.
		sort.SliceStable(hs, func(i, j int) bool { return hs[i].used.After(hs[j].used) })
		for _, h := range hs {
			if !h.used.IsZero() && len(ov.Recent) < recentGrants {
				ov.Recent = append(ov.Recent, h.item)
			}
		}
		// All: what can change something first, then the riskiest.
		sort.SliceStable(hs, func(i, j int) bool {
			a, b := hs[i].item.Badge, hs[j].item.Badge
			switch {
			case a.Access != b.Access:
				return a.Access == "write"
			case a.Risk != b.Risk:
				return riskOrder[a.Risk] < riskOrder[b.Risk]
			}
			return a.Name < b.Name
		})
		var badges []badgeView
		for _, h := range hs {
			ov.Items = append(ov.Items, h.item)
			badges = append(badges, h.item.Badge)
		}
		ov.Pieces = s.pieces(badges)
		ov.Orgs = orgClasses(ov.Pieces)
		ov.Sections = groupOpen(slices.Clone(ov.Items))
		out = append(out, ov)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.High != b.High:
			return a.High
		case (a.Writes > 0) != (b.Writes > 0):
			return a.Writes > 0
		}
		return a.Session < b.Session
	})
	return out
}

// byClient groups the waiting requests by client, each group oldest
// first, the groups in the order of their oldest request.
func byClient(requests []broker.Request) [][]broker.Request {
	sorted := slices.Clone(requests)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Created.Before(sorted[j].Created) })
	var out [][]broker.Request
	at := map[string]int{}
	for _, p := range sorted {
		i, ok := at[p.Principal.ID]
		if !ok {
			i = len(out)
			at[p.Principal.ID] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], p)
	}
	return out
}

// clientRequests finds a waiting request and returns it with the other
// requests of its client still waiting, oldest first; nil without it.
func (s *Server) clientRequests(id string) []broker.Request {
	requests, err := s.broker.Pending()
	if err != nil {
		return nil
	}
	for _, ps := range byClient(requests) {
		if slices.ContainsFunc(ps, func(p broker.Request) bool { return p.ID == id }) {
			return ps
		}
	}
	return nil
}

// requestView joins the requests of one client. The duration suggested is
// the shortest any of them asked for.
func (s *Server) requestView(ps []broker.Request, now time.Time) requestView {
	first := ps[0]
	name := ""
	var suggested time.Duration
	for _, p := range ps {
		if name == "" {
			name = p.Principal.Name
		}
		if p.Suggested > 0 && (suggested == 0 || p.Suggested < suggested) {
			suggested = p.Suggested
		}
	}
	if name == "" {
		name = s.names.Name(first.Principal.ID)
	}
	rv := requestView{ID: first.ID, Session: first.Principal.ID, Name: name, Ago: Short(now.Sub(first.Created)), Durations: s.durationViews(suggested)}
	if suggested > 0 {
		rv.Suggested = Short(suggested)
	}
	for _, p := range ps {
		rv.IDs = append(rv.IDs, p.ID)
		s.addCredentials(&rv, p)
	}
	for _, access := range []string{"read", "write"} {
		var of []credentialView
		for _, cv := range rv.Credentials {
			if cv.Badge.Access == access {
				of = append(of, cv)
			}
		}
		if len(of) > 0 {
			rv.Sections = append(rv.Sections, sectionView{Access: access, N: len(of), Providers: groupProviders(of)})
		}
	}
	rv.Split = rv.Reads > 0 && rv.Writes > 0
	var badges []badgeView
	for _, cv := range rv.Credentials {
		badges = append(badges, cv.Badge)
	}
	rv.Pieces = s.pieces(badges)
	rv.Orgs = orgClasses(rv.Pieces)
	return rv
}

// addCredentials puts the credentials of one request in the view.
func (s *Server) addCredentials(rv *requestView, p broker.Request) {
	for _, c := range p.Credentials {
		b := s.badge(c)
		rv.High = rv.High || b.Risk == "high"
		switch b.Risk {
		case "high":
			rv.Highs++
		case "medium":
			rv.Mediums++
		default:
			rv.Lows++
		}
		if b.Access == "read" {
			rv.Reads++
		} else {
			rv.Writes++
		}
		needs := slices.Contains(p.NeedsCode, c)
		rv.NeedsCode = rv.NeedsCode || needs
		cv := credentialView{Badge: b, Request: p.ID, Reason: p.Reasons[c], NeedsCode: needs, Parts: strings.Split(c, "/")}
		if q, ok := p.Queries[c]; ok {
			cv.Query, cv.QueryLines = q.SQL, strings.Count(strings.TrimSpace(q.SQL), "\n")+1
			if q.Timeout > 0 {
				cv.Timeout = Short(time.Duration(q.Timeout))
			}
		}
		rv.Credentials = append(rv.Credentials, cv)
	}
}

func (s *Server) passkeyPage(w http.ResponseWriter, r *http.Request) {
	v := view{Email: emailOf(r), Notice: r.URL.Query().Get("notice")}
	for _, k := range s.passkeys.List() {
		v.Passkeys = append(v.Passkeys, passkeyView{Name: k.Name, Created: k.Created.In(s.zone).Format(s.tr.T("time.date"))})
	}
	s.show(w, "passkey.html", v)
}

func (s *Server) show(w http.ResponseWriter, page string, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages.ExecuteTemplate(w, page, v); err != nil {
		log.Printf("web: %s: %v", page, err)
	}
}

// durationViews returns the durations always in the configured order, so
// the buttons never move. The client's suggestion comes marked; when it is
// not one of them, the first that covers it (or the largest) is marked.
func (s *Server) durationViews(suggested time.Duration) []durationView {
	marked := time.Duration(0)
	if suggested > 0 && len(s.durations) > 0 {
		marked = slices.Max(s.durations)
		for _, d := range s.durations {
			if d >= suggested && d < marked {
				marked = d
			}
		}
	}
	var out []durationView
	for _, d := range s.durations {
		out = append(out, durationView{Label: Short(d), Seconds: int64(d / time.Second), Suggested: d == marked})
	}
	return out
}

// pair is a client using a credential; tally, what it did in the period.
type pair struct{ session, secret string }

type tally struct {
	requests, grants, uses, denials int
	first, last                     time.Time // window of the uses allowed
	activity                        time.Time // last event of any kind
	until                           time.Time // grant in force
	lines                           []broker.Event
}

// count adds up, by client and credential, the requests, grants and uses.
func (s *Server) count(events []broker.Event, grants []broker.Grant) map[pair]*tally {
	tallies := map[pair]*tally{}
	of := func(session, secret string) *tally {
		k := pair{session, secret}
		if tallies[k] == nil {
			tallies[k] = &tally{}
		}
		return tallies[k]
	}
	for _, ev := range events {
		if ev.Principal == "" || ev.Credential == "" {
			continue
		}
		switch {
		case ev.Decision == "requested":
			of(ev.Principal, ev.Credential).requests++
		case ev.Decision == "granted":
			of(ev.Principal, ev.Credential).grants++
		case (ev.Decision == "allowed" || ev.Decision == "denied") && ev.Method != "request":
			t := of(ev.Principal, ev.Credential)
			if ev.Decision == "allowed" {
				t.uses++
				if t.first.IsZero() {
					t.first = ev.Time
				}
				t.last = ev.Time
			} else {
				t.denials++
			}
			t.lines = append(t.lines, ev)
			if len(t.lines) > maxLines {
				t.lines = t.lines[1:]
			}
		default:
			continue
		}
		t := of(ev.Principal, ev.Credential)
		if ev.Time.After(t.activity) {
			t.activity = ev.Time
		}
	}
	for _, g := range grants {
		of(g.Principal, g.Credential).until = g.Until
	}
	return tallies
}

// summary builds the two views of the period: by client and by credential.
func (s *Server) summary(tallies map[pair]*tally, name func(string) string, now time.Time) ([]sessionView, []secretView) {
	states := map[string]string{}
	state := func(id string) string {
		if e, ok := states[id]; ok {
			return e
		}
		e := s.names.State(id)
		if strings.HasPrefix(id, "service:") {
			e = s.tr.T("state.service")
		}
		states[id] = e
		return e
	}
	bySession := map[string]*sessionView{}
	bySecret := map[string]*secretView{}
	last := map[string]time.Time{}
	for k, t := range tallies {
		item := itemView{
			Badge: s.badge(k.secret), Session: k.session, Name: name(k.session), State: state(k.session),
			Requests: t.requests, Grants: t.grants, Uses: t.uses, Denials: t.denials,
		}
		if now.Before(t.until) {
			item.Open, item.Until, item.Left = true, s.clock(t.until, now), Short(t.until.Sub(now))
		}
		if !t.first.IsZero() {
			item.Window = s.clock(t.first, now)
			if end := s.clock(t.last, now); end != item.Window {
				item.Window = s.tr.T("usage.window", item.Window, end)
			}
		}
		for i := len(t.lines) - 1; i >= 0; i-- {
			ev := t.lines[i]
			target := ev.Host
			if ev.Path != "" && !strings.HasPrefix(ev.Path, "/") {
				target += " "
			}
			target += ev.Path
			if len(target) > 90 {
				target = target[:90] + "…"
			}
			item.Lines = append(item.Lines, lineView{When: s.clock(ev.Time, now), Method: ev.Method, Target: target,
				Status: ev.Status, Denied: ev.Decision == "denied", Reason: ev.Reason})
		}

		sv := bySession[k.session]
		if sv == nil {
			sv = &sessionView{Session: k.session, Name: item.Name, State: item.State}
			bySession[k.session] = sv
		}
		sv.Items = append(sv.Items, item)
		sv.Open = sv.Open || item.Open
		sv.High = sv.High || (item.Open && item.Badge.Risk == "high")
		if t.activity.After(last[k.session]) {
			last[k.session] = t.activity
		}

		gv := bySecret[k.secret]
		if gv == nil {
			gv = &secretView{Badge: item.Badge}
			bySecret[k.secret] = gv
		}
		gv.Items = append(gv.Items, item)
		gv.Uses += t.uses
		gv.Denials += t.denials
		if item.Open {
			gv.Open++
		}
	}

	// Items: open first, then the riskiest, then the most used.
	order := func(items []itemView) {
		sort.Slice(items, func(i, j int) bool {
			a, b := items[i], items[j]
			switch {
			case a.Open != b.Open:
				return a.Open
			case a.Badge.Risk != b.Badge.Risk:
				return riskOrder[a.Badge.Risk] < riskOrder[b.Badge.Risk]
			case a.Uses != b.Uses:
				return a.Uses > b.Uses
			case a.Badge.Name != b.Badge.Name:
				return a.Badge.Name < b.Badge.Name
			}
			return a.Session < b.Session
		})
	}
	sessions := make([]sessionView, 0, len(bySession))
	for id, sv := range bySession {
		order(sv.Items)
		if t := last[id]; !t.IsZero() {
			sv.Last = s.clock(t, now)
		}
		sessions = append(sessions, *sv)
	}
	// Clients: high risk open, then something open, then the latest activity.
	sort.Slice(sessions, func(i, j int) bool {
		a, b := sessions[i], sessions[j]
		switch {
		case a.High != b.High:
			return a.High
		case a.Open != b.Open:
			return a.Open
		case !last[a.Session].Equal(last[b.Session]):
			return last[a.Session].After(last[b.Session])
		}
		return a.Session < b.Session
	})

	secrets := make([]secretView, 0, len(bySecret))
	for _, gv := range bySecret {
		order(gv.Items)
		secrets = append(secrets, *gv)
	}
	// Credentials: the riskiest, then what is open, then the most used.
	sort.Slice(secrets, func(i, j int) bool {
		a, b := secrets[i], secrets[j]
		switch {
		case a.Badge.Risk != b.Badge.Risk:
			return riskOrder[a.Badge.Risk] < riskOrder[b.Badge.Risk]
		case a.Open != b.Open:
			return a.Open > b.Open
		case a.Uses != b.Uses:
			return a.Uses > b.Uses
		}
		return a.Badge.Name < b.Badge.Name
	})
	return sessions, secrets
}

// cooldowns groups the blocks by client: who had a request refused and
// cannot ask again yet.
func (s *Server) cooldowns(blocked []broker.Block, name func(string) string, now time.Time) []cooldownView {
	bySession := map[string]*cooldownView{}
	end := map[string]time.Time{}
	var order []string
	for _, b := range blocked {
		cv := bySession[b.Principal]
		if cv == nil {
			cv = &cooldownView{Session: b.Principal, Name: name(b.Principal)}
			bySession[b.Principal] = cv
			order = append(order, b.Principal)
		}
		cv.Credentials = append(cv.Credentials, s.badge(b.Credential))
		if b.Until.After(end[b.Principal]) {
			end[b.Principal] = b.Until
		}
	}
	sort.Strings(order)
	var out []cooldownView
	for _, id := range order {
		cv := bySession[id]
		cv.Until, cv.Left = s.clock(end[id], now), Short(end[id].Sub(now))
		out = append(out, *cv)
	}
	return out
}

// clock shows only the time for today, and day and time for other days.
func (s *Server) clock(t, now time.Time) string {
	t, now = t.In(s.zone), now.In(s.zone)
	if t.YearDay() == now.YearDay() && t.Year() == now.Year() {
		return t.Format(s.tr.T("time.today"))
	}
	return t.Format(s.tr.T("time.other_day"))
}

// noticeContext says, in a notice, whose request it was and how much it
// took, in the way of the panel's other lines: " · client name · 2
// permissions". The names of the credentials are on the page already.
func (s *Server) noticeContext(p broker.Request, credentials []string) string {
	out := ""
	if who := cmp.Or(p.Principal.Name, p.Principal.ID); who != "" {
		out += " · " + who
	}
	switch n := len(credentials); n {
	case 0:
	case 1:
		out += " · " + s.tr.T("notice.count_one")
	default:
		out += " · " + s.tr.T("notice.count_n", n)
	}
	return out
}

// noticeKept is the end of a notice for what stays waiting: " · 2 still
// waiting".
func (s *Server) noticeKept(kept []string) string {
	if len(kept) == 0 {
		return ""
	}
	return " · " + s.tr.T("request.kept", len(kept))
}

// Short writes a duration for a page: "5 min", "4 h", "1 h 30 min".
func Short(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d/time.Second))
	}
	h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case m == 0:
		return fmt.Sprintf("%d h", h)
	case h == 0:
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

// The actions.

func back(w http.ResponseWriter, r *http.Request, path, notice string) {
	http.Redirect(w, r, path+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
}

// closeVault seals the vault. It only reduces access, like deny and revoke:
// no passkey, only the confirmation on the page.
func (s *Server) closeVault(w http.ResponseWriter, r *http.Request) {
	if _, err := s.broker.Seal(); err != nil {
		back(w, r, "/vault", s.tr.T("vault.close_failed", err.Error()))
		return
	}
	log.Printf("web: %s closed the vault", emailOf(r))
	back(w, r, "/vault", s.tr.T("vault.closed"))
}

// revoke ends the grants of a client, or of all. It only reduces access:
// the login is enough.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	who := r.FormValue("who")
	if who != "all" {
		grants, err := s.broker.Grants()
		if err != nil {
			back(w, r, "/", s.tr.T("err.broker", err.Error()))
			return
		}
		if !slices.ContainsFunc(grants, func(g broker.Grant) bool { return g.Principal == who }) {
			back(w, r, "/", s.tr.T("revoke.none"))
			return
		}
	}
	n, err := s.broker.Revoke(who)
	if err != nil {
		back(w, r, "/", s.tr.T("revoke.failed", err.Error()))
		return
	}
	log.Printf("web: %s revoked %s (%d grants)", emailOf(r), who, n)
	back(w, r, "/", s.tr.T("revoke.done", n))
}

// unblock ends the cooldown of a client, or of all: it may ask again at
// once. It grants nothing, so the login is enough.
func (s *Server) unblock(w http.ResponseWriter, r *http.Request) {
	who := r.FormValue("who")
	if who != "all" {
		blocked, err := s.broker.Blocked()
		if err != nil {
			back(w, r, "/", s.tr.T("err.broker", err.Error()))
			return
		}
		if !slices.ContainsFunc(blocked, func(b broker.Block) bool { return b.Principal == who }) {
			back(w, r, "/", s.tr.T("unblock.none"))
			return
		}
	}
	n, err := s.broker.Unblock(who)
	if err != nil {
		back(w, r, "/", s.tr.T("unblock.failed", err.Error()))
		return
	}
	log.Printf("web: %s ended the cooldown of %s (%d)", emailOf(r), who, n)
	back(w, r, "/", s.tr.T("unblock.done"))
}

// deny refuses the requests of a client shown on the page ("id", once
// each), but for the credentials marked to stay waiting ("keep"). It only
// reduces access too.
func (s *Server) deny(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	keep := r.PostForm["keep"]
	var first broker.Request
	var refused, kept []string
	for _, id := range r.PostForm["id"] {
		p, ok := s.request(id)
		if !ok {
			continue
		}
		var keepHere, refuseHere []string
		for _, c := range p.Credentials {
			if slices.Contains(keep, c) {
				keepHere = append(keepHere, c)
			} else {
				refuseHere = append(refuseHere, c)
			}
		}
		if len(refuseHere) == 0 {
			kept = append(kept, keepHere...)
			continue
		}
		if err := s.broker.Deny(id, keepHere, r.FormValue("why")); err != nil {
			back(w, r, "/", s.tr.T("deny.failed", err.Error()))
			return
		}
		log.Printf("web: %s denied request %s (kept waiting: %d)", emailOf(r), id, len(keepHere))
		if first.ID == "" {
			first = p
		}
		refused, kept = append(refused, refuseHere...), append(kept, keepHere...)
	}
	if first.ID == "" {
		back(w, r, "/", s.tr.T("request.gone"))
		return
	}
	notice := s.tr.T("deny.done") + s.noticeContext(first, refused) + s.noticeKept(kept)
	if !keepCooldown(r) {
		if more := s.endCooldown(r, first, refused, "deny.no_cooldown_told", "deny.no_cooldown"); more != "" {
			notice += "." + more
		}
	}
	back(w, r, "/", notice)
}

// keepCooldown says whether a refusal keeps the client in its cooldown. The
// page sends "quarantine" twice, a hidden 0 and the box's 1 when checked; a
// form without the field (an old page) keeps the cooldown.
func keepCooldown(r *http.Request) bool {
	r.ParseForm()
	v, ok := r.PostForm["quarantine"]
	return !ok || slices.Contains(v, "1")
}

// endCooldown ends the cooldown of the credentials just refused, when the
// approver chose no quarantine, and returns the text for the notice. The
// broker keeps the refusal to tell it once to the client, with the
// approver's text. A broker without that ("release") gets the old way: the
// panel ends the client's cooldowns after refusalGrace, once the client has
// read the refusal; those end by client, so an earlier cooldown of the same
// session ends too.
func (s *Server) endCooldown(r *http.Request, p broker.Request, refused []string, told, grace string) string {
	who, by := p.Principal.ID, emailOf(r)
	n, err := s.broker.ReleaseRefusal(who, refused)
	if err == nil {
		log.Printf("web: %s refused %s without cooldown (%d released)", by, p.ID, n)
		return s.tr.T(told)
	}
	if !errors.Is(err, ErrNoRelease) {
		return " " + s.tr.T("unblock.failed", err.Error())
	}
	log.Printf("web: %s refused %s without cooldown; the broker cannot release, it ends in %s", by, p.ID, s.refusalGrace)
	unblock := func() {
		if n, err := s.broker.Unblock(who); err != nil {
			log.Printf("web: ending the cooldown of %s: %v", who, err)
		} else {
			log.Printf("web: cooldown of %s ended (%d), refused by %s without cooldown", who, n, by)
		}
	}
	if s.later == nil {
		unblock()
	} else {
		s.later(s.refusalGrace, unblock)
	}
	return s.tr.T(grace, s.graceText())
}

// graceText is refusalGrace for the notice.
func (s *Server) graceText() string { return Short(s.refusalGrace) }

func (s *Server) request(id string) (broker.Request, bool) {
	requests, err := s.broker.Pending()
	if err != nil {
		return broker.Request{}, false
	}
	for _, p := range requests {
		if p.ID == id {
			return p, true
		}
	}
	return broker.Request{}, false
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

// approveBegin returns the passkey challenge to answer the requests of a
// client for a duration. What is granted, kept and refused is kept here
// with the challenge.
func (s *Server) approveBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		// Requests are the ids answered, all of one client; Request is
		// the one id of a page with a single request.
		Request  string   `json:"request"`
		Requests []string `json:"requests"`
		Seconds  int64    `json:"seconds"`
		// SecondsWrite, when given, is the duration of the credentials
		// that can change something; Seconds is then of those that only
		// read. Without it Seconds is of all.
		SecondsWrite int64             `json:"seconds_write"`
		Codes        map[string]string `json:"codes"`
		// Only lists the credentials granted, when not all; Keep those
		// left waiting. The rest is refused.
		Only []string `json:"only"`
		Keep []string `json:"keep"`
		// Why is what the client reads about those refused.
		Why string `json:"why"`
		// NoCooldown: those refused may be asked for again at once.
		NoCooldown bool `json:"no_cooldown"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		replyError(w, http.StatusBadRequest, s.tr.T("err.malformed"))
		return
	}
	d := time.Duration(in.Seconds) * time.Second
	dWrite := time.Duration(in.SecondsWrite) * time.Second
	if !slices.Contains(s.durations, d) || dWrite != 0 && !slices.Contains(s.durations, dWrite) {
		replyError(w, http.StatusBadRequest, s.tr.T("approve.bad_duration"))
		return
	}
	if dWrite == d {
		dWrite = 0
	}
	ids := in.Requests
	if len(ids) == 0 {
		ids = []string{in.Request}
	}
	var ps []broker.Request
	for _, id := range ids {
		p, ok := s.request(id)
		if !ok {
			replyError(w, http.StatusConflict, s.tr.T("request.gone"))
			return
		}
		if len(ps) > 0 && p.Principal.ID != ps[0].Principal.ID || slices.ContainsFunc(ps, func(q broker.Request) bool { return q.ID == id }) {
			replyError(w, http.StatusBadRequest, s.tr.T("err.malformed"))
			return
		}
		ps = append(ps, p)
	}
	// The names marked must be of the requests, once each, and none both
	// granted and kept.
	all := map[string]string{} // credential: request
	for _, p := range ps {
		for _, c := range p.Credentials {
			all[c] = p.ID
		}
	}
	var marked []string
	for _, c := range append(slices.Clone(in.Only), in.Keep...) {
		if _, ok := all[c]; !ok || slices.Contains(marked, c) {
			replyError(w, http.StatusBadRequest, s.tr.T("approve.not_in_request", c))
			return
		}
		marked = append(marked, c)
	}
	grantAll := len(in.Only) == 0 // an old page: everything not kept
	granted := func(c string) bool { return !slices.Contains(in.Keep, c) && (grantAll || slices.Contains(in.Only, c)) }
	var parts []part
	var untouched []string
	codes := map[string]string{}
	anyGrant, anyRefused := false, false
	for _, p := range ps {
		pt := part{Request: p.ID}
		for _, c := range p.Credentials {
			switch {
			case slices.Contains(in.Keep, c):
				pt.Keep = append(pt.Keep, c)
			case granted(c):
				pt.Only = append(pt.Only, c)
			default:
				anyRefused = true
			}
		}
		pt.Grants = len(pt.Only) > 0
		anyGrant = anyGrant || pt.Grants
		if len(pt.Keep) == len(p.Credentials) {
			untouched = append(untouched, pt.Keep...)
			continue // all of it stays waiting: nothing to tell the broker
		}
		if len(pt.Only) == len(p.Credentials) {
			pt.Only = nil // the whole request
		}
		// Only the codes of the granted credentials that need one go on,
		// and all of them.
		for _, c := range p.NeedsCode {
			if !granted(c) {
				continue
			}
			code := strings.TrimSpace(in.Codes[c])
			if !oneTimeCode.MatchString(code) {
				replyError(w, http.StatusBadRequest, s.tr.T("approve.need_code", c))
				return
			}
			codes[c] = code
		}
		parts = append(parts, pt)
	}
	if !anyGrant {
		replyError(w, http.StatusBadRequest, s.tr.T("approve.mark_one"))
		return
	}
	token, options, err := s.passkeys.BeginApproval(emailOf(r), action{Duration: d, WriteDuration: dWrite, Codes: codes, Parts: parts, Untouched: untouched, Why: in.Why, NoCooldown: in.NoCooldown && anyRefused})
	if err != nil {
		replyError(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, map[string]any{"token": token, "options": options})
}

// approveFinish checks the passkey signature and answers each request.
func (s *Server) approveFinish(w http.ResponseWriter, r *http.Request) {
	a, err := s.passkeys.FinishApproval(emailOf(r), r.URL.Query().Get("token"), r)
	if err != nil {
		replyError(w, http.StatusForbidden, err.Error())
		return
	}
	var first broker.Request
	var granted, refused, kept, done []string
	// Which durations were used: Duration for what only reads (usedRead)
	// or for everything (usedPlain), WriteDuration for what can change
	// something (usedWrite).
	usedRead, usedWrite, usedPlain := false, false, false
	for _, pt := range a.Parts {
		p, _ := s.request(pt.Request)
		if first.ID == "" {
			first = p
		}
		if pt.Grants {
			// What this part grants, by access: with a duration of its own
			// for what can change something, the request is answered in two
			// steps, first what only reads (the rest kept waiting), then
			// the rest.
			var reads, writes []string
			for _, c := range p.Credentials {
				if slices.Contains(pt.Keep, c) || len(pt.Only) > 0 && !slices.Contains(pt.Only, c) {
					continue
				}
				if s.badge(c).Access == "read" {
					reads = append(reads, c)
				} else {
					writes = append(writes, c)
				}
			}
			codes := func(of []string) map[string]string {
				out := map[string]string{}
				for _, c := range p.NeedsCode {
					if code, ok := a.Codes[c]; ok && slices.Contains(of, c) {
						out[c] = code
					}
				}
				return out
			}
			switch {
			case a.WriteDuration == 0 || len(writes) == 0:
				usedRead = usedRead || len(reads) > 0
				usedPlain = usedPlain || len(writes) > 0
				err = s.broker.Approve(pt.Request, a.Duration, codes(append(slices.Clone(reads), writes...)), pt.Only, pt.Keep, a.Why)
			case len(reads) == 0:
				usedWrite = true
				err = s.broker.Approve(pt.Request, a.WriteDuration, codes(writes), pt.Only, pt.Keep, a.Why)
			default:
				usedRead, usedWrite = true, true
				if err = s.broker.Approve(pt.Request, a.Duration, codes(reads), reads, append(slices.Clone(pt.Keep), writes...), a.Why); err == nil {
					err = s.broker.Approve(pt.Request, a.WriteDuration, codes(writes), writes, pt.Keep, a.Why)
				}
			}
		} else {
			err = s.broker.Deny(pt.Request, pt.Keep, a.Why)
		}
		if err != nil {
			msg := s.tr.T("approve.broker_refused", err.Error())
			if len(done) > 0 {
				msg += " " + s.tr.T("approve.partly_done", strings.Join(done, ", "))
			}
			replyError(w, http.StatusConflict, msg)
			return
		}
		log.Printf("web: %s answered request %s for %s (write: %s), with a passkey (granted %v, kept %v)", emailOf(r), pt.Request, a.Duration, a.WriteDuration, pt.Grants, pt.Keep)
		for _, c := range p.Credentials {
			switch {
			case slices.Contains(pt.Keep, c):
				kept = append(kept, c)
			case pt.Grants && (len(pt.Only) == 0 || slices.Contains(pt.Only, c)):
				granted = append(granted, c)
			default:
				refused = append(refused, c)
			}
		}
		done = append(done, pt.Request)
	}
	kept = append(kept, a.Untouched...)
	notice := s.tr.T("approve.done", Short(a.Duration))
	switch {
	case usedWrite && (usedRead || usedPlain):
		notice = s.tr.T("approve.done_two", Short(a.Duration), Short(a.WriteDuration))
	case usedWrite:
		notice = s.tr.T("approve.done", Short(a.WriteDuration))
	}
	notice += s.noticeContext(first, granted) + s.noticeKept(kept)
	if a.NoCooldown && len(refused) > 0 {
		if more := s.endCooldown(r, first, refused, "approve.no_cooldown_told", "approve.no_cooldown"); more != "" {
			notice += "." + more
		}
	}
	reply(w, map[string]string{"notice": notice})
}

func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		replyError(w, http.StatusBadRequest, s.tr.T("err.malformed"))
		return
	}
	token, options, err := s.passkeys.BeginRegistration(emailOf(r), in.Code)
	if err != nil {
		log.Printf("web: passkey registration refused for %s: %v", emailOf(r), err)
		replyError(w, http.StatusForbidden, err.Error())
		return
	}
	reply(w, map[string]any{"token": token, "options": options})
}

func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if err := s.passkeys.FinishRegistration(emailOf(r), q.Get("token"), q.Get("name"), r); err != nil {
		replyError(w, http.StatusForbidden, err.Error())
		return
	}
	log.Printf("web: %s registered a passkey", emailOf(r))
	reply(w, map[string]string{"notice": s.tr.T("passkey.registered")})
}

// sameOrigin says whether a request came from a page of this panel: the
// Origin of the panel; or, for a form posted with "Origin: null" or none,
// the Sec-Fetch-Site the browser fills and page script cannot forge.
func (s *Server) sameOrigin(r *http.Request) bool {
	switch origin := r.Header.Get("Origin"); origin {
	case s.origin:
		return true
	case "", "null":
		return r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	return false
}
