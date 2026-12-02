package web

import (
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
	if got := render(groupRows([]credentialView{cv("a/b")})); got != "a/b" {
		t.Fatalf("one credential: %q", got)
	}
	if got := render(groupRows([]credentialView{cv("a/b"), cv("a/b/c"), cv("x")})); got != "[a/ a/b a/b/c ] x" {
		t.Fatalf("a name that is a prefix of another: %q", got)
	}
}
