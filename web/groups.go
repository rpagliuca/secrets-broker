package web

import (
	"sort"
	"strings"
)

// providerView is the permissions of one service in a section of the
// request page, under its mark: those whose name a Card reads. Brand is
// empty for the permissions no card reads, which come last, each under its
// full name.
type providerView struct {
	Kind, Brand, Logo, Initials, Org string
	OrgClass                         string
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
	// Items are the grants in force of the target, on the home page.
	Items []itemView
}

// member is one permission to group: of a request (cred) or in force (item).
type member struct {
	badge badgeView
	cred  *credentialView
	item  *itemView
}

// groupProviders groups the permissions of a request (see groupMembers).
func groupProviders(creds []credentialView) []providerView {
	ms := make([]member, len(creds))
	for i := range creds {
		ms[i] = member{badge: creds[i].Badge, cred: &creds[i]}
	}
	return groupMembers(ms)
}

// groupOpen groups what a client holds open as the request page does: what
// only reads first, apart from the rest, by service and by target.
func groupOpen(items []itemView) []sectionView {
	var out []sectionView
	for _, access := range []string{"read", "write"} {
		var ms []member
		for i := range items {
			if items[i].Badge.Access == access {
				ms = append(ms, member{badge: items[i].Badge, item: &items[i]})
			}
		}
		if len(ms) > 0 {
			out = append(out, sectionView{Access: access, N: len(ms), Providers: groupMembers(ms)})
		}
	}
	return out
}

// groupMembers sorts the permissions by name and groups them by service
// and, within it, by the thing they are of. The services of one owner come
// together, the owners in the order of their names on the page.
func groupMembers(ms []member) []providerView {
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].badge.Name < ms[j].badge.Name })
	var out []providerView
	var loose []targetView
	at := map[string]int{}
	add := func(t *targetView, m member) {
		if m.cred != nil {
			t.NeedsCode = t.NeedsCode || m.cred.NeedsCode
			t.Creds = append(t.Creds, *m.cred)
		}
		if m.item != nil {
			t.Items = append(t.Items, *m.item)
		}
	}
	for _, m := range ms {
		card := m.badge.Card
		if card == nil {
			t := targetView{Title: m.badge.Name}
			add(&t, m)
			loose = append(loose, t)
			continue
		}
		key := card.Brand + "\x00" + card.Org
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			out = append(out, providerView{Kind: card.Kind, Brand: card.Brand, Logo: card.Logo, Initials: card.Initials, Org: card.Org, OrgClass: card.OrgClass})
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
		add(t, m)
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
