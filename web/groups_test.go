package web

import (
	"fmt"
	"strings"
	"testing"
)

func cv(name string) credentialView {
	return credentialView{Badge: badgeView{Name: name}, Parts: strings.Split(name, "/")}
}

func render(rows []groupRow) string {
	var b strings.Builder
	for _, r := range rows {
		switch {
		case r.Open:
			b.WriteString("[" + prefixText(r.Prefix) + " ")
		case r.Close:
			b.WriteString("] ")
		default:
			b.WriteString(r.Cred.Badge.Name + " ")
		}
	}
	return strings.TrimSpace(b.String())
}

func TestGroupRows(t *testing.T) {
	got := render(groupRows([]credentialView{
		cv("pessoal/github/rpagliuca/secrets-broker/escrita"),
		cv("yes/bitbucket/repo/db-masterdata/leitura"),
		cv("pessoal/github/rpagliuca/monitor-alertas-unificado/escrita"),
		cv("pessoal/aws/conta-pessoal/role-leitura-com-mfa"),
		cv("pessoal/github/rpagliuca/claude-config/escrita"),
	}))
	want := "[pessoal/ " +
		"pessoal/aws/conta-pessoal/role-leitura-com-mfa " +
		"[pessoal/github/rpagliuca/ pessoal/github/rpagliuca/claude-config/escrita pessoal/github/rpagliuca/monitor-alertas-unificado/escrita pessoal/github/rpagliuca/secrets-broker/escrita ] " +
		"] yes/bitbucket/repo/db-masterdata/leitura"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// A nested group knows how much of its prefix the enclosing group shows.
	rows := groupRows([]credentialView{cv("y/b/a/x"), cv("y/b/r/i/c"), cv("y/b/r/i/l"), cv("y/b/r/w/l")})
	var from []int
	for _, r := range rows {
		if r.Open {
			from = append(from, r.From)
		}
	}
	if fmt.Sprint(from) != "[0 2 3]" {
		t.Fatalf("From of the groups: %v in %s", from, render(rows))
	}
	if got := render(groupRows([]credentialView{cv("a/b")})); got != "a/b" {
		t.Fatalf("one credential: %q", got)
	}
	if got := render(groupRows([]credentialView{cv("a/b"), cv("a/b/c"), cv("x")})); got != "[a/ a/b a/b/c ] x" {
		t.Fatalf("a name that is a prefix of another: %q", got)
	}
}

func TestCredentialKnowsItsGroupPrefix(t *testing.T) {
	rows := groupRows([]credentialView{cv("y/b/a/x"), cv("y/b/r/i/c"), cv("y/b/r/i/l"), cv("z")})
	from := map[string]int{}
	for _, r := range rows {
		if r.Cred != nil {
			from[r.Cred.Badge.Name] = r.From
		}
	}
	want := map[string]int{"y/b/a/x": 2, "y/b/r/i/c": 4, "y/b/r/i/l": 4, "z": 0}
	if fmt.Sprint(from) != fmt.Sprint(want) {
		t.Fatalf("From = %v, want %v", from, want)
	}
}
