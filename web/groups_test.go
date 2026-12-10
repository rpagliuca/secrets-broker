package web

import (
	"strings"
	"testing"
)

func credsOf(cards []Card, names ...string) []credentialView {
	var out []credentialView
	for _, n := range names {
		out = append(out, credentialView{Badge: badgeView{Name: n, Card: cardFor(cards, n)}, Parts: strings.Split(n, "/")})
	}
	return out
}

// The permissions of a section come by service and, within it, one line
// for each thing they are of; those no card reads come last, by full name.
func TestGroupProviders(t *testing.T) {
	cards := []Card{
		{Kind: "github", Pattern: "{org}/github/{owner}/{repo}/{access}"},
		{Kind: "aws", Pattern: "{org}/aws/{account}/{role}"},
	}
	creds := credsOf(cards,
		"work/github/team/site/write",
		"plain",
		"me/github/someone/app/write",
		"work/aws/prod/role-read",
		"me/github/someone/app/read",
		"me/github/someone/tool/read",
	)
	creds[3].NeedsCode = true
	var got []string
	for _, p := range groupProviders(creds) {
		line := p.Brand + "(" + p.Org + "):"
		for _, tg := range p.Targets {
			line += " [" + tg.Title + " | " + tg.What
			if tg.NeedsCode {
				line += " | code"
			}
			for _, c := range tg.Creds {
				line += " " + c.Badge.Name
			}
			line += "]"
		}
		got = append(got, line)
	}
	want := []string{
		"GitHub(me): [someone / app | read · write me/github/someone/app/read me/github/someone/app/write] [someone / tool | read me/github/someone/tool/read]",
		"AWS(work): [prod | role-read | code work/aws/prod/role-read]",
		"GitHub(work): [team / site | write work/github/team/site/write]",
		"(): [plain |  plain]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if groupProviders(nil) != nil {
		t.Fatal("no permissions, no groups")
	}
}
