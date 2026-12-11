package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// clock is a time source the tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// notified collects the requests sent to the approver.
type notified struct{ ch chan Request }

func (n *notified) Notify(_ context.Context, _ *Grants, req Request) { n.ch <- req }

func newTestGrants() (*Grants, *clock, *notified, *recorder) {
	c := &clock{t: time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)}
	n := &notified{ch: make(chan Request, 100)}
	audit := &recorder{}
	g := NewGrants(Approval{Durations: []Duration{Duration(time.Hour)}}, n, audit)
	g.now = c.now
	return g, c, n, audit
}

func requestID(t *testing.T, err error) string {
	t.Helper()
	var ae *ApprovalError
	if !errors.As(err, &ae) || ae.RequestID == "" {
		t.Fatalf("err = %v, want a waiting request", err)
	}
	return ae.RequestID
}

func TestGrantLifecycle(t *testing.T) {
	g, c, n, audit := newTestGrants()
	a := Principal{ID: "agent-a", Groups: []string{"team-a"}}
	b := Principal{ID: "agent-b", Groups: []string{"team-a"}}

	id := requestID(t, g.Authorize(a, "svc", []string{goodHost}))
	if req := <-n.ch; req.ID != id || req.Principal.ID != "agent-a" || req.Credential != "svc" {
		t.Fatalf("notified %+v", req)
	}
	// Asking again while waiting does not create or notify a second request.
	again := requestID(t, g.Authorize(a, "svc", nil))
	time.Sleep(50 * time.Millisecond) // a second notification would arrive by now
	if again != id || len(n.ch) != 0 {
		t.Fatalf("second request %s, %d notifications", again, len(n.ch))
	}
	if err := g.Decide(id, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	if err := g.Authorize(a, "svc", nil); err != nil {
		t.Fatalf("after grant: %v", err)
	}
	// The grant is for that client and that credential only.
	if err := g.Authorize(b, "svc", nil); err == nil {
		t.Fatal("grant leaked to another client")
	}
	if err := g.Authorize(a, "other", nil); err == nil {
		t.Fatal("grant leaked to another credential")
	}
	if err := g.Decide(id, time.Hour, "test"); err == nil {
		t.Fatal("a request was answered twice")
	}

	c.advance(time.Hour)
	if err := g.Authorize(a, "svc", nil); err == nil {
		t.Fatal("grant outlived its duration")
	}
	if !audit.has("granted", "for 1h0m0s, by test") {
		t.Error("grant was not audited")
	}
}

func TestRefusalStartsACooldownAndSilenceDoesNot(t *testing.T) {
	g, c, n, audit := newTestGrants()
	a := Principal{ID: "agent-a"}

	id := requestID(t, g.Authorize(a, "svc", nil))
	if err := g.Decide(id, 0, "test"); err != nil {
		t.Fatal(err)
	}
	var ae *ApprovalError
	if err := g.Authorize(a, "svc", nil); !errors.As(err, &ae) || ae.RequestID != "" || ae.Until.IsZero() {
		t.Fatalf("after refusal: %v, want a cooldown", err)
	}
	c.advance(10 * time.Minute)
	id = requestID(t, g.Authorize(a, "svc", nil)) // may ask again

	// Nobody answers: the request expires. That is not a refusal, so the
	// client may ask again at once, and the approver is asked again.
	c.advance(10 * time.Minute)
	if err := g.Decide(id, time.Hour, "test"); err == nil {
		t.Fatal("an expired request was granted")
	}
	if !audit.has("expired", "no answer in 10m0s") {
		t.Error("the expiry was not audited")
	}
	if again := requestID(t, g.Authorize(a, "svc", nil)); again == id {
		t.Fatal("the expired request is still the one waiting")
	}
	time.Sleep(50 * time.Millisecond) // let the notifier goroutines run
	if len(n.ch) != 3 {
		t.Fatalf("%d notifications, want 3", len(n.ch))
	}
}

func TestPendingRequestsAreCapped(t *testing.T) {
	g, _, n, _ := newTestGrants()
	for i := 0; i < maxPending+5; i++ {
		g.Authorize(Principal{ID: "agent-" + strings.Repeat("x", i+1)}, "svc", nil)
	}
	if got := len(g.Pending()); got != maxPending {
		t.Fatalf("%d waiting requests, want %d", got, maxPending)
	}
	time.Sleep(50 * time.Millisecond) // let the notifier goroutines run
	if len(n.ch) != maxPending {
		t.Fatalf("%d notifications, want %d", len(n.ch), maxPending)
	}
}

func TestProxyNeedsAGrant(t *testing.T) {
	h := newHarness(t, Credential{}, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	g, c, n, _ := newTestGrants()
	h.srv.Approver = g
	client := h.client("token-a")

	_, err := client.Get("https://" + goodHost + "/")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("without a grant: %v, want 403", err)
	}
	req := <-n.ch
	if req.Principal.ID != "agent-a" || req.Credential != "svc" || len(req.Hosts) != 1 {
		t.Fatalf("request %+v", req)
	}
	if n := len(h.good.requests()); n != 0 {
		t.Fatalf("origin received %d requests before the grant", n)
	}

	if err := g.Decide(req.ID, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	get := func() int {
		resp, err := client.Get("https://" + goodHost + "/")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body) // read to the end, so the transport reuses the tunnel
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(); code != 200 {
		t.Fatalf("with a grant: %d", code)
	}
	// The grant ends while the keep-alive tunnel is still open.
	c.advance(time.Hour)
	if code := get(); code != http.StatusForbidden {
		t.Fatalf("after the grant expired: %d, want 403", code)
	}
	if n := len(h.good.requests()); n != 1 {
		t.Fatalf("origin received %d requests, want 1", n)
	}
}

func TestApprovalConfig(t *testing.T) {
	base := func() *Config {
		return &Config{
			Approval:    &Approval{Durations: []Duration{Duration(time.Hour)}},
			Credentials: []Credential{{Name: "svc", Hosts: []string{goodHost}, Groups: []string{"g"}, Scheme: "bearer"}},
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Approval){
		"no duration":   func(a *Approval) { a.Durations = nil },
		"zero duration": func(a *Approval) { a.Durations = []Duration{0} },
		"too long":      func(a *Approval) { a.Durations = []Duration{Duration(48 * time.Hour)} },
	} {
		c := base()
		mutate(c.Approval)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var d Duration
	if err := d.UnmarshalJSON([]byte(`"90m"`)); err != nil || time.Duration(d) != 90*time.Minute {
		t.Errorf("duration = %v, %v", time.Duration(d), err)
	}
	if err := d.UnmarshalJSON([]byte(`3600`)); err == nil {
		t.Error("a bare number was accepted as a duration")
	}
}

// The log of an approval says who the principal was, not only its id.
func TestApprovalEventsCarryTheName(t *testing.T) {
	g, _, _, audit := newTestGrants()
	p := Principal{ID: "agent-a", Name: "fix the build", Groups: []string{"team-a"}}
	id := requestID(t, g.Authorize(p, "svc", []string{goodHost}))
	if err := g.Decide(id, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	seen := map[string]bool{}
	for _, ev := range audit.events {
		if ev.Name != "fix the build" {
			t.Errorf("%s event has name %q", ev.Decision, ev.Name)
		}
		seen[ev.Decision] = true
	}
	if !seen["requested"] || !seen["granted"] {
		t.Fatalf("events = %+v", audit.events)
	}
}

// The approver may end a cooldown, so that the client asks again at once.
func TestUnblockEndsACooldown(t *testing.T) {
	g, _, n, audit := newTestGrants()
	a := Principal{ID: "agent-a"}
	b := Principal{ID: "agent-b"}
	for _, p := range []Principal{a, b} {
		if err := g.Decide(requestID(t, g.Authorize(p, "svc", nil)), 0, "test"); err != nil {
			t.Fatal(err)
		}
	}
	blocked := g.Blocked()
	if len(blocked) != 2 || blocked[0].Principal != "agent-a" || blocked[0].Credential != "svc" || blocked[0].Until.IsZero() {
		t.Fatalf("blocked = %+v", blocked)
	}
	if got := g.Unblock("agent-a", "test"); got != 1 {
		t.Fatalf("unblocked %d, want 1", got)
	}
	if !audit.has("unblocked", "by test") {
		t.Error("the unblock was not audited")
	}
	requestID(t, g.Authorize(a, "svc", nil)) // asks again at once
	var ae *ApprovalError
	if err := g.Authorize(b, "svc", nil); !errors.As(err, &ae) || ae.Until.IsZero() {
		t.Fatalf("agent-b after unblocking agent-a: %v, want a cooldown", err)
	}
	if left := g.Blocked(); len(left) != 1 || left[0].Principal != "agent-b" {
		t.Fatalf("blocked = %+v", left)
	}
	if got := g.Unblock("all", "test"); got != 1 {
		t.Fatalf("unblocked %d, want 1", got)
	}
	// Unblocking grants nothing.
	if g.Granted("agent-b", "svc") || len(g.Active()) != 0 {
		t.Error("unblocking granted access")
	}
	time.Sleep(50 * time.Millisecond)
	if len(n.ch) != 3 {
		t.Fatalf("%d notifications, want 3", len(n.ch))
	}
}

// A client may say why it wants each credential. The reason is cleaned, cut
// and kept apart from what the broker itself says about the request.
func TestRequestCarriesTheReasonsOfTheClient(t *testing.T) {
	g, _, n, _ := newTestGrants()
	p := Principal{ID: "agent-a", Name: "fix the build"}
	long := strings.Repeat("x", 300)
	_, err := g.Request(p, []string{"svc", "other"}, nil, time.Hour, map[string]string{
		"svc":     "  open the pull request\nof the\tfix\x00 ",
		"other":   long,
		"unasked": "not part of the request",
	})
	if err != nil {
		t.Fatal(err)
	}
	req := <-n.ch
	if got := req.Reasons["svc"]; got != "open the pull request of the fix" {
		t.Errorf("reason = %q", got)
	}
	if got := req.Reasons["other"]; len(got) != 200 {
		t.Errorf("long reason kept %d characters", len(got))
	}
	if _, ok := req.Reasons["unasked"]; ok || len(req.Reasons) != 2 {
		t.Errorf("reasons = %v", req.Reasons)
	}
	// No reason, no map.
	_, err = g.Request(Principal{ID: "agent-b"}, []string{"svc"}, nil, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if req := <-n.ch; req.Reasons != nil {
		t.Errorf("reasons = %v", req.Reasons)
	}
}

// "pending json" and "grants json" on the control socket give a program the
// waiting requests and the grants whole, reasons included.
func TestControlListsPendingRequestsAsJSON(t *testing.T) {
	g, _, _, _ := newTestGrants()
	if _, err := g.Request(Principal{ID: "agent-a", Name: `fix "the" build`}, []string{"svc"}, []string{goodHost}, time.Hour,
		map[string]string{"svc": "open the pull request"}); err != nil {
		t.Fatal(err)
	}
	c := &Control{Grants: g}
	out, err := c.run([]string{"pending", "json"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	head, raw, ok := strings.Cut(out, "\n")
	if !ok || head != "ok: 1 waiting" {
		t.Fatalf("reply = %q", out)
	}
	var reqs []Request
	if err := json.Unmarshal([]byte(raw), &reqs); err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	if len(reqs) != 1 || reqs[0].Principal.Name != `fix "the" build` || reqs[0].Reasons["svc"] != "open the pull request" ||
		reqs[0].Suggested != time.Hour || len(reqs[0].Credentials) != 1 {
		t.Fatalf("requests = %+v", reqs)
	}

	// Once granted, the grant keeps the name and the reason it was given for.
	if err := g.Decide(reqs[0].ID, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	out, err = c.run([]string{"grants", "json"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	head, raw, _ = strings.Cut(out, "\n")
	var grants []Grant
	if err := json.Unmarshal([]byte(raw), &grants); err != nil || head != "ok: 1 in force" {
		t.Fatalf("%v in %q", err, out)
	}
	if len(grants) != 1 || grants[0].Principal != "agent-a" || grants[0].Name != `fix "the" build` ||
		grants[0].Reason != "open the pull request" || grants[0].Until.IsZero() {
		t.Fatalf("grants = %+v", grants)
	}
}

// The approver may grant part of a request: the names left out are refused,
// each with its cooldown, and the codes of the names left out are not used.
func TestPartialGrant(t *testing.T) {
	g, _, _, audit := newTestGrants()
	var unlocked []string
	g.CodeHooks(func(c string) bool { return c == "b" || c == "c" },
		func(p Principal, c, code string, d time.Duration) (time.Time, error) {
			unlocked = append(unlocked, c+"="+code)
			return time.Time{}, nil
		})
	a := Principal{ID: "agent-a"}
	id, err := g.Request(a, []string{"a", "b", "c"}, nil, 0, nil)
	if err != nil || id == "" {
		t.Fatalf("request: %q, %v", id, err)
	}
	// A name that is not in the request, or a missing code of a name that
	// is granted, leaves the request waiting.
	if err := g.DecideSome(id, time.Hour, "test", nil, []string{"a", "z"}); err == nil || !strings.Contains(err.Error(), "not in request") {
		t.Fatalf("unknown name: %v", err)
	}
	if err := g.DecideSome(id, time.Hour, "test", nil, []string{"a", "b"}); err == nil || !strings.Contains(err.Error(), "one-time code for: b") {
		t.Fatalf("missing code: %v", err)
	}
	if len(g.Pending()) != 1 {
		t.Fatal("the request is no longer waiting")
	}
	// a and b are granted; c is left out, and its code is not asked for.
	if err := g.DecideSome(id, time.Hour, "test", map[string]string{"b": "123456"}, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if !g.Granted("agent-a", "a") || !g.Granted("agent-a", "b") || g.Granted("agent-a", "c") {
		t.Fatal("want a and b granted, c not")
	}
	if len(unlocked) != 1 || unlocked[0] != "b=123456" {
		t.Fatalf("codes used: %v", unlocked)
	}
	if len(g.Pending()) != 0 {
		t.Fatal("the request is still waiting")
	}
	// c is in its cooldown: asking again is refused, and asking for the
	// three asks nobody.
	var ae *ApprovalError
	if err := g.Authorize(a, "c", nil); !errors.As(err, &ae) || ae.RequestID != "" || ae.Until.IsZero() {
		t.Fatalf("c after being left out: %v, want a cooldown", err)
	}
	if again, err := g.Request(a, []string{"a", "b", "c"}, nil, 0, nil); again != "" || !errors.As(err, &ae) {
		t.Fatalf("asking again: %q, %v", again, err)
	}
	blocked := g.Blocked()
	if len(blocked) != 1 || blocked[0].Credential != "c" {
		t.Fatalf("blocked: %+v", blocked)
	}
	if !audit.has("granted", "for 1h0m0s, by test") || !audit.has("refused", "left out of the grant, by test") {
		t.Error("the partial grant was not audited")
	}
}

func TestRefusalCarriesWhatTheApproverSaid(t *testing.T) {
	g, c, _, audit := newTestGrants()
	a := Principal{ID: "agent-a"}

	id := requestID(t, g.Authorize(a, "svc", nil))
	if err := g.DecideWhy(id, 0, "test", nil, nil, "  ask for\nthe repository scope  "); err != nil {
		t.Fatal(err)
	}
	err := g.Authorize(a, "svc", nil)
	var ae *ApprovalError
	if !errors.As(err, &ae) || ae.Refusal != "ask for the repository scope" {
		t.Fatalf("after refusal: %#v", err)
	}
	if msg := err.Error(); !strings.Contains(msg, `(the approver said: "ask for the repository scope")`) || !strings.Contains(msg, "accepted after") {
		t.Fatalf("message %q", msg)
	}
	if !audit.has("refused", `by test: "ask for the repository scope"`) {
		t.Error("the text was not audited")
	}
	// The text goes with the cooldown.
	c.advance(10 * time.Minute)
	id = requestID(t, g.Authorize(a, "svc", nil))
	if err := g.Decide(id, 0, "test"); err != nil {
		t.Fatal(err)
	}
	if err := g.Authorize(a, "svc", nil); !errors.As(err, &ae) || ae.Refusal != "" {
		t.Fatalf("a refusal without text kept the old one: %v", err)
	}
}

// A client that waits by asking again (POST /requests) gets the text too,
// not only the one that tries to use the credential.
func TestRequestAgainCarriesTheRefusal(t *testing.T) {
	g, _, _, _ := newTestGrants()
	a := Principal{ID: "agent-a"}
	id, err := g.Request(a, []string{"one", "two"}, nil, 0, nil)
	if err != nil || id == "" {
		t.Fatalf("request: %q %v", id, err)
	}
	if err := g.DecideWhy(id, 0, "test", nil, nil, "too broad"); err != nil {
		t.Fatal(err)
	}
	_, err = g.Request(a, []string{"one", "two"}, nil, 0, nil)
	var ae *ApprovalError
	if !errors.As(err, &ae) || ae.Refusal != "too broad" || ae.Until.IsZero() {
		t.Fatalf("asking again: %#v", err)
	}
	if !strings.Contains(err.Error(), `(the approver said: "too broad"); a new request`) {
		t.Fatalf("message %q", err.Error())
	}
}

func TestPartialGrantTellsTheRefusedWhy(t *testing.T) {
	g, _, _, _ := newTestGrants()
	a := Principal{ID: "agent-a"}
	id, err := g.Request(a, []string{"one", "two"}, nil, 0, nil)
	if err != nil || id == "" {
		t.Fatalf("request: %q %v", id, err)
	}
	if err := g.DecideWhy(id, time.Hour, "test", nil, []string{"one"}, strings.Repeat("é", 400)); err != nil {
		t.Fatal(err)
	}
	if err := g.Authorize(a, "one", nil); err != nil {
		t.Fatalf("granted one: %v", err)
	}
	var ae *ApprovalError
	if err := g.Authorize(a, "two", nil); !errors.As(err, &ae) || len(ae.Refusal) > maxRefusal || !utf8.ValidString(ae.Refusal) || ae.Refusal == "" {
		t.Fatalf("refused two: %v", err)
	}
}

// Each grant tells when it was last used: never right after it is given,
// then the time of the last use it allowed.
func TestGrantTellsTheLastUse(t *testing.T) {
	g, c, _, _ := newTestGrants()
	a := Principal{ID: "agent-a"}
	id := requestID(t, g.Authorize(a, "svc", nil))
	if err := g.Decide(id, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	if got := g.Active(); len(got) != 1 || got[0].LastUse != nil {
		t.Fatalf("before any use: %+v", got)
	}
	c.advance(5 * time.Minute)
	if err := g.Authorize(a, "svc", nil); err != nil {
		t.Fatal(err)
	}
	used := c.now()
	c.advance(time.Minute)
	if got := g.Active(); len(got) != 1 || got[0].LastUse == nil || !got[0].LastUse.Equal(used) {
		t.Fatalf("after a use: %+v", got)
	}
}

// A refusal without cooldown is told once, with the approver's text, to the
// client that asks again; the time after that it may ask at once. Other
// cooldowns of the same client stay.
func TestReleasedRefusalIsToldOnce(t *testing.T) {
	g, c, _, audit := newTestGrants()
	a := Principal{ID: "agent-a"}
	old, _ := g.Request(a, []string{"other"}, nil, 0, nil)
	if err := g.DecideWhy(old, 0, "test", nil, nil, "no"); err != nil {
		t.Fatal(err)
	}
	id, _ := g.Request(a, []string{"one", "two"}, nil, 0, nil)
	if err := g.DecideWhy(id, 0, "test", nil, nil, "ask for one only"); err != nil {
		t.Fatal(err)
	}
	if n := g.ReleaseRefusal("agent-a", []string{"one", "two", "never-asked"}, "web"); n != 2 {
		t.Fatalf("released %d, want 2", n)
	}
	if !audit.has("unblocked", "by web; the refusal is told to the client once") {
		t.Error("the release was not audited")
	}
	if b := g.Blocked(); len(b) != 1 || b[0].Credential != "other" {
		t.Fatalf("blocked = %+v, want only the earlier cooldown", b)
	}
	c.advance(time.Minute)
	_, err := g.Request(a, []string{"one", "two"}, nil, 0, nil)
	var ae *ApprovalError
	if !errors.As(err, &ae) || ae.Refusal != "ask for one only" || ae.Until.IsZero() || ae.Until.After(c.now()) {
		t.Fatalf("asking again right after: %#v", err)
	}
	if id, err := g.Request(a, []string{"one"}, nil, 0, nil); err != nil || id == "" {
		t.Fatalf("asking once more: %q %v, want a new request", id, err)
	}
	// Using the credential instead of asking tells it too, once.
	id2, _ := g.Request(a, []string{"three"}, nil, 0, nil)
	g.DecideWhy(id2, 0, "test", nil, nil, "not this one")
	g.ReleaseRefusal("agent-a", []string{"three"}, "web")
	if err := g.Authorize(a, "three", nil); !errors.As(err, &ae) || ae.Refusal != "not this one" {
		t.Fatalf("using it: %v", err)
	}
	requestID(t, g.Authorize(a, "three", nil))
}

// An approver may answer part of a request and keep the rest waiting: the
// kept credentials stay in the same request, neither granted nor refused,
// and the client goes on waiting for them, without being told the refusal
// of the rest until then.
func TestKeepPartOfARequestWaiting(t *testing.T) {
	g, _, _, _ := newTestGrants()
	var unlocked []string
	g.CodeHooks(func(c string) bool { return c == "b" || c == "c" },
		func(p Principal, c, code string, d time.Duration) (time.Time, error) {
			unlocked = append(unlocked, c+"="+code)
			return time.Time{}, nil
		})
	a := Principal{ID: "agent-a"}
	all := []string{"a", "b", "c", "d"}
	id, err := g.Request(a, all, nil, 0, map[string]string{"c": "the reason of c"})
	if err != nil || id == "" {
		t.Fatalf("request: %q, %v", id, err)
	}
	if err := g.DecideKeep(id, time.Hour, "test", nil, nil, all, ""); err == nil || !strings.Contains(err.Error(), "decides nothing") {
		t.Fatalf("keeping everything: %v", err)
	}
	if err := g.DecideKeep(id, time.Hour, "test", nil, []string{"a"}, []string{"a"}, ""); err == nil || !strings.Contains(err.Error(), "granted and kept") {
		t.Fatalf("granted and kept: %v", err)
	}
	// b granted with its code, d refused, a and c kept: c's code is not
	// asked for yet.
	if err := g.DecideKeep(id, time.Hour, "test", map[string]string{"b": "111111"}, []string{"b"}, []string{"a", "c"}, "not d"); err != nil {
		t.Fatal(err)
	}
	if !g.Granted("agent-a", "b") || g.Granted("agent-a", "a") || g.Granted("agent-a", "d") {
		t.Fatal("want only b granted")
	}
	p := g.Pending()
	if len(p) != 1 || p[0].ID != id || !slices.Equal(p[0].Credentials, []string{"a", "c"}) ||
		!slices.Equal(p[0].NeedsCode, []string{"c"}) || p[0].Reasons["c"] != "the reason of c" || p[0].Credential != "a" {
		t.Fatalf("what is left waiting: %+v", p)
	}
	// The client asking again keeps waiting: no new request, no refusal yet.
	if id2, err := g.Request(a, all, nil, 0, nil); id2 != "" || err != nil {
		t.Fatalf("asking again while part waits: %q, %v", id2, err)
	}
	// Refusing what is left, keeping a: then refusing a ends the request.
	if err := g.DecideKeep(id, 0, "test", nil, nil, []string{"a"}, ""); err != nil {
		t.Fatal(err)
	}
	if p := g.Pending(); len(p) != 1 || !slices.Equal(p[0].Credentials, []string{"a"}) {
		t.Fatalf("after refusing c: %+v", p)
	}
	if err := g.Decide(id, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	if len(g.Pending()) != 0 || !g.Granted("agent-a", "a") {
		t.Fatal("a not granted at the end")
	}
	if !slices.Equal(unlocked, []string{"b=111111"}) {
		t.Fatalf("codes used: %v", unlocked)
	}
	// Now nothing waits: the refusal of c and d is told.
	var ae *ApprovalError
	if _, err := g.Request(a, all, nil, 0, nil); !errors.As(err, &ae) || ae.Refusal != "not d" {
		t.Fatalf("the refusal is not told at the end: %v", err)
	}
}

func TestControlKeepsPartWaiting(t *testing.T) {
	g, _, _, _ := newTestGrants()
	a := Principal{ID: "agent-a"}
	id, _ := g.Request(a, []string{"a", "b", "c"}, nil, 0, nil)
	c := &Control{Grants: g}
	if out, err := c.run(strings.Fields("approve "+id+" 1h -only a -keep b,c"), nil); err != nil || out != "ok: granted for 1h0m0s; kept waiting: b,c" {
		t.Fatalf("approve: %q, %v", out, err)
	}
	if out, err := c.run(strings.Fields("deny "+id+" -keep c not now"), nil); err != nil || out != "ok: refused; kept waiting: c" {
		t.Fatalf("deny: %q, %v", out, err)
	}
	if p := g.Pending(); len(p) != 1 || !slices.Equal(p[0].Credentials, []string{"c"}) || !g.Granted("agent-a", "a") {
		t.Fatalf("pending: %+v", p)
	}
	if b := g.Blocked(); len(b) != 1 || b[0].Credential != "b" {
		t.Fatalf("blocked: %+v", b)
	}
}

func TestClientGivesGrantsBack(t *testing.T) {
	g, _, n, audit := newTestGrants()
	a := Principal{ID: "agent-a", Name: "task a", Groups: []string{"team-a"}}
	b := Principal{ID: "agent-b", Groups: []string{"team-a"}}
	why := map[string]string{"one": "read the first", "two": "read the second", "three": "read the third"}
	id, err := g.Request(a, []string{"one", "two"}, nil, time.Hour, why)
	if err != nil {
		t.Fatal(err)
	}
	<-n.ch
	if err := g.Decide(id, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	other, _ := g.Request(b, []string{"one"}, nil, time.Hour, why)
	<-n.ch
	if err := g.Decide(other, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	// One name: only that grant of that client ends.
	if got := g.Release("agent-a", []string{"one", "never-held"}); len(got) != 1 || got[0] != "one" {
		t.Fatalf("released %v", got)
	}
	if g.Granted("agent-a", "one") || !g.Granted("agent-a", "two") || !g.Granted("agent-b", "one") {
		t.Fatal("the wrong grants ended")
	}
	if !audit.has("revoked", "given back by the client") {
		t.Fatal("giving back is not in the audit log")
	}
	// Given back is not ran out: a later use is not told that it ended.
	if !g.Ended("agent-a", "one").IsZero() {
		t.Fatal("a grant given back reads as one that ran out")
	}
	// A name waiting in a request leaves it; the rest goes on waiting.
	waiting, _ := g.Request(a, []string{"one", "three"}, nil, time.Hour, why)
	<-n.ch
	if got := g.Release("agent-a", []string{"three"}); len(got) != 0 {
		t.Fatalf("released %v", got)
	}
	if p := g.Pending(); len(p) != 1 || p[0].ID != waiting || len(p[0].Credentials) != 1 || p[0].Credentials[0] != "one" {
		t.Fatalf("pending %+v", p)
	}
	// No names: everything of the client, with what waits.
	if got := g.Release("agent-a", nil); len(got) != 1 || got[0] != "two" {
		t.Fatalf("released %v", got)
	}
	if len(g.Pending()) != 0 || len(g.Active()) != 1 || g.Active()[0].Principal != "agent-b" {
		t.Fatalf("pending %v, active %v", g.Pending(), g.Active())
	}
	// It may ask again at once: giving back is not a refusal.
	if again, err := g.Request(a, []string{"one"}, nil, time.Hour, why); err != nil || again == "" {
		t.Fatalf("%q %v", again, err)
	}
}

func TestEndOfAGrantIsRemembered(t *testing.T) {
	g, c, n, _ := newTestGrants()
	a := Principal{ID: "agent-a", Groups: []string{"team-a"}}
	id, _ := g.Request(a, []string{"svc"}, nil, 4*time.Hour, nil)
	<-n.ch
	if err := g.Decide(id, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
	end := c.now().Add(time.Hour)
	if !g.Ended("agent-a", "svc").IsZero() {
		t.Fatal("a grant in force reads as ended")
	}
	c.t = c.t.Add(90 * time.Minute)
	if got := g.Ended("agent-a", "svc"); !got.Equal(end) || g.Granted("agent-a", "svc") {
		t.Fatalf("ended %v, want %v", got, end)
	}
	// Under explicit requests the refusal of a use says that it ran out.
	sv := &services{cfg: func() *Config { return &Config{Approval: &Approval{ExplicitOnly: true}} }, inner: g}
	err := sv.Authorize(a, "svc", nil)
	if !errors.Is(err, ErrNotGranted) || !strings.Contains(err.Error(), "the grant ended at 2030-01-01T13:00:00Z") {
		t.Fatalf("%v", err)
	}
	if err := sv.Authorize(a, "never", nil); err != ErrNotGranted {
		t.Fatalf("%v", err)
	}
	// A new grant forgets the end; so does a day.
	id, _ = g.Request(a, []string{"svc"}, nil, 0, nil)
	<-n.ch
	g.Decide(id, time.Hour, "test")
	if !g.Ended("agent-a", "svc").IsZero() {
		t.Fatal("ended, with a grant in force")
	}
	c.t = c.t.Add(time.Hour + endedFor + time.Minute)
	g.Pending() // expires
	if !g.Ended("agent-a", "svc").IsZero() || len(g.entries) != 0 {
		t.Fatalf("the end is remembered for ever: %d entries", len(g.entries))
	}
}
