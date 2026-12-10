package web

import (
	"html/template"
	"sort"
	"strings"
)

// providerView is the permissions of one service in a section of the
// request page, under its mark: those whose name a Card reads. Brand is
// empty for the permissions no card reads, which come last, each under its
// full name.
type providerView struct {
	Kind, Brand, Logo, Initials, Org string
	Style                            template.CSS
	Targets                          []targetView
}

// targetView is one line of the request page: the permissions over the
// same thing (a repository, an account), told by what each gives. Tapping
// it opens each permission, with its full name and the client's reason.
type targetView struct {
	Title string
	// What joins what each permission gives ("git-push · open-pr").
	What string
	// NeedsCode: one of them is granted only with a one-time code, and
	// the line comes open, with the field in sight.
	NeedsCode bool
	Creds     []credentialView
}

// groupProviders sorts the permissions by name and groups them by service
// and, within it, by the thing they are of. The services of one owner come
// together, the owners in the order of their names on the page.
func groupProviders(creds []credentialView) []providerView {
	sort.SliceStable(creds, func(i, j int) bool { return creds[i].Badge.Name < creds[j].Badge.Name })
	var out []providerView
	var loose []targetView
	at := map[string]int{}
	for _, cv := range creds {
		card := cv.Badge.Card
		if card == nil {
			loose = append(loose, targetView{Title: cv.Badge.Name, NeedsCode: cv.NeedsCode, Creds: []credentialView{cv}})
			continue
		}
		key := card.Brand + "\x00" + card.Org
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			out = append(out, providerView{Kind: card.Kind, Brand: card.Brand, Logo: card.Logo, Initials: card.Initials, Org: card.Org, Style: card.Style})
		}
		title := strings.Join(card.Title, " / ")
		p := &out[i]
		j := 0
		for j < len(p.Targets) && p.Targets[j].Title != title {
			j++
		}
		if j == len(p.Targets) {
			p.Targets = append(p.Targets, targetView{Title: title})
		}
		t := &p.Targets[j]
		if card.What != "" {
			if t.What != "" {
				t.What += " · "
			}
			t.What += card.What
		}
		t.NeedsCode = t.NeedsCode || cv.NeedsCode
		t.Creds = append(t.Creds, cv)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Org != out[j].Org {
			return out[i].Org < out[j].Org
		}
		return out[i].Brand < out[j].Brand
	})
	if len(loose) > 0 {
		out = append(out, providerView{Targets: loose})
	}
	return out
}
