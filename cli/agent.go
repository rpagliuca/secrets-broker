package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// client talks to the broker's HTTP side as a client (an agent).
type client struct {
	url   string
	token string
	http  *http.Client
}

func newClient(url, tokenEnv string) (*client, error) {
	token := os.Getenv(tokenEnv)
	if token == "" {
		return nil, fmt.Errorf("no client token in $%s", tokenEnv)
	}
	return &client{url: strings.TrimRight(url, "/"), token: token,
		http: &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: nil}}}, nil
}

func (c *client) call(method, path string, body any, out any) (int, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, c.url+path, r)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, errors.New(strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return resp.StatusCode, json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

// requestAnswer is the answer of POST /requests.
type requestAnswer struct {
	Grants []struct {
		Credential string    `json:"credential"`
		Until      time.Time `json:"until"`
	} `json:"grants"`
	Request string `json:"request"`
	Refused string `json:"refused"`
}

func (a requestAnswer) holds(name string) bool {
	for _, g := range a.Grants {
		if g.Credential == name {
			return true
		}
	}
	return false
}

// Exit statuses of wait and sql.
const (
	exitGranted = 0
	exitError   = 1
	exitRefused = 2
	exitTimeout = 3
)

var (
	acceptedAfter = regexp.MustCompile(`accepted after (\S+)`)
	approverSaid  = regexp.MustCompile(`\(the approver said: ("(?:[^"\\]|\\.)*")\)`)
)

// explainRefusal turns the broker's refusal into one line: when a new
// request is accepted (local time) and what the approver said.
func explainRefusal(refused string) string {
	var parts []string
	if m := acceptedAfter.FindStringSubmatch(refused); m != nil {
		if t, err := time.Parse(time.RFC3339Nano, strings.TrimRight(m[1], ".;,")); err == nil {
			parts = append(parts, "ask again after "+t.Local().Format("15:04")+", and only with a new reason")
		}
	}
	if m := approverSaid.FindStringSubmatch(refused); m != nil {
		var said string
		if json.Unmarshal([]byte(m[1]), &said) == nil && said != "" {
			parts = append(parts, "the approver said: "+said)
		}
	}
	if len(parts) == 0 {
		return refused
	}
	return strings.Join(parts, "; ")
}

// wait asks for credentials, as "request" does, and waits for the answer,
// asking again every few seconds (which does not notify the approver
// again). It prints what was granted and what was refused.
func wait(c *client, payload map[string]any, names []string, every, limit time.Duration, out, errOut io.Writer) int {
	end := time.Now().Add(limit)
	told := false
	for time.Now().Before(end) {
		var a requestAnswer
		if _, err := c.call(http.MethodPost, "/requests", payload, &a); err != nil {
			fmt.Fprintln(errOut, err)
			return exitError
		}
		var got, missing []string
		for _, n := range names {
			if a.holds(n) {
				got = append(got, n)
			} else {
				missing = append(missing, n)
			}
		}
		suggested := time.Duration(0)
		if s, _ := payload["duration"].(string); s != "" {
			suggested, _ = time.ParseDuration(s)
		}
		switch {
		case len(missing) == 0:
			fmt.Fprintln(out, "granted: "+strings.Join(got, " "))
			fmt.Fprint(out, untilLines(a, got, suggested, time.Now()))
			return exitGranted
		case a.Refused != "":
			msg := "refused: " + strings.Join(missing, " ") + " (" + explainRefusal(a.Refused) + ")"
			if len(got) > 0 {
				msg = "partly granted: " + strings.Join(got, " ") + "; " + msg
			}
			fmt.Fprintln(out, msg)
			fmt.Fprint(out, untilLines(a, got, suggested, time.Now()))
			return exitRefused
		}
		if !told {
			fmt.Fprintln(errOut, "waiting for the approver: "+strings.Join(missing, " "))
			told = true
		}
		time.Sleep(every)
	}
	fmt.Fprintln(errOut, "no answer in "+limit.String()+": the request expired; it may be made again")
	return exitTimeout
}

// untilLines says until when the grants hold, one line for the names that
// end together, and warns when that is less than the client suggested: the
// approver chooses the time, and the client plans for what it got.
func untilLines(a requestAnswer, names []string, suggested time.Duration, now time.Time) string {
	var ends []time.Time
	by := map[time.Time][]string{}
	for _, g := range a.Grants {
		if g.Until.IsZero() || !slices.Contains(names, g.Credential) {
			continue
		}
		u := g.Until.Truncate(time.Minute)
		if by[u] == nil {
			ends = append(ends, u)
		}
		by[u] = append(by[u], g.Credential)
	}
	if len(ends) == 0 {
		return ""
	}
	slices.SortFunc(ends, func(a, b time.Time) int { return a.Compare(b) })
	var b strings.Builder
	for _, u := range ends {
		at := u.Local().Format("15:04")
		if y, m, d := u.Local().Date(); y != now.Local().Year() || m != now.Local().Month() || d != now.Local().Day() {
			at = u.Local().Format("Jan 2 15:04")
		}
		fmt.Fprintf(&b, "until %s (%s left): %s\n", at, left(u.Sub(now)), strings.Join(by[u], " "))
	}
	if suggested > 0 && ends[0].Sub(now) < suggested-time.Minute {
		fmt.Fprintf(&b, "note: this is less than the %s suggested. The approver chooses the time: plan for the times above and ask again when they end\n", left(suggested))
	}
	return b.String()
}

// left writes a time left as hours and minutes: "45m", "1h", "3h30m".
func left(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case d <= 0:
		return "0m"
	case h == 0:
		return fmt.Sprintf("%dm", m)
	case m == 0:
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

// release gives grants of this client back before their time: those named,
// or all of them and its waiting requests. A broker from before this call
// answers 405; the grants then end at their time, which is no error.
func release(c *client, names []string, out, errOut io.Writer) int {
	var a struct {
		Released []string `json:"released"`
	}
	var body any
	if len(names) > 0 {
		body = map[string]any{"credentials": names}
	}
	code, err := c.call(http.MethodDelete, "/grants", body, &a)
	switch {
	case code == http.StatusMethodNotAllowed:
		fmt.Fprintln(errOut, "not released: the broker running is from before this command; the grants end at their time")
		return exitGranted
	case err != nil:
		fmt.Fprintln(errOut, err)
		return exitError
	case len(a.Released) == 0:
		fmt.Fprintln(out, "nothing to release")
	default:
		fmt.Fprintln(out, "released: "+strings.Join(a.Released, " "))
	}
	return exitGranted
}

// parseNames reads NAME[=WHY] arguments.
func parseNames(args []string) ([]string, map[string]string) {
	var names []string
	reasons := map[string]string{}
	for _, a := range args {
		name, why, has := strings.Cut(a, "=")
		names = append(names, name)
		if has {
			reasons[name] = why
		}
	}
	return names, reasons
}

// sqlResult is the answer of POST /sql/<name>.
type sqlResult struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"`
	Truncated bool        `json:"truncated"`
}

// runSQL asks for one query on a database, waits for the approver to read
// and grant it, runs it once and prints the result as tab-separated text.
func runSQL(c *client, name, timeout, why, query string, every, limit time.Duration, out, errOut io.Writer) int {
	payload := map[string]any{
		"credentials": []string{name},
		"reasons":     map[string]string{name: why},
		"queries":     map[string]any{name: map[string]string{"sql": query, "timeout": timeout}},
	}
	if code := wait(c, payload, []string{name}, every, limit, errOut, errOut); code != exitGranted {
		return code
	}
	var res sqlResult
	if _, err := c.call(http.MethodPost, "/sql/"+name, nil, &res); err != nil {
		fmt.Fprintln(errOut, err)
		return exitError
	}
	if len(res.Columns) > 0 {
		fmt.Fprintln(out, strings.Join(res.Columns, "\t"))
		clean := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
		for _, row := range res.Rows {
			cells := make([]string, len(row))
			for i, v := range row {
				if v == nil {
					cells[i] = "NULL"
				} else {
					cells[i] = clean.Replace(*v)
				}
			}
			fmt.Fprintln(out, strings.Join(cells, "\t"))
		}
	}
	if res.Truncated {
		fmt.Fprintln(errOut, "(result cut at the row limit)")
	}
	return exitGranted
}
