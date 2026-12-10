package web

import (
	"fmt"
	"strings"
)

// Card gives the credentials whose name matches Pattern the look of a
// service: its own colours and wordmark, and the parts of the name that
// matter read apart from the rest. Pattern is a name with placeholders,
// "{org}/github/{owner}/{repo}/{access}"; a placeholder takes one part.
// "{org}" is whose the credential is; "{owner}", "{repo}", "{account}",
// "{workspace}", "{project}" and "{target}" make the title; any other
// placeholder says what the credential gives.
type Card struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

// cardKinds are the looks the panel knows, with the wordmark of each.
var cardKinds = map[string]string{"aws": "AWS", "bitbucket": "Bitbucket", "github": "GitHub"}

// titleParts are the placeholders that say which thing a credential is of.
var titleParts = map[string]bool{"owner": true, "repo": true, "account": true, "workspace": true, "project": true, "target": true}

// cardView is a credential read through a Card, for a page.
type cardView struct {
	Kind, Brand string
	// Org is whose it is; Title, which thing (owner and repository, or
	// account); What, what it gives (the role, the action, the level).
	Org   string
	Title []string
	What  string
	// Logo is the path of the service's mark (see cardLogos).
	Logo string
}

func validateCards(cards []Card) error {
	for _, c := range cards {
		if cardKinds[c.Kind] == "" {
			return fmt.Errorf("cards: kind %q of %q is not one of aws, bitbucket, github", c.Kind, c.Pattern)
		}
		if !strings.Contains(c.Pattern, "{") {
			return fmt.Errorf("cards: pattern %q has no placeholder such as {repo}", c.Pattern)
		}
		for _, p := range strings.Split(c.Pattern, "/") {
			if p == "" || strings.ContainsAny(p, "{}") && !(strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") && len(p) > 2 && strings.Count(p, "{")+strings.Count(p, "}") == 2) {
				return fmt.Errorf("cards: in %q, a placeholder is a whole part of the name, as in {repo}", c.Pattern)
			}
		}
	}
	return nil
}

// Name is the title as one text: "owner / repository".
func (c cardView) Name() string { return strings.Join(c.Title, " / ") }

// cardFor reads a name through the first card whose pattern it matches;
// nil when none does.
func cardFor(cards []Card, name string) *cardView {
	parts := strings.Split(name, "/")
	for _, c := range cards {
		p := strings.Split(c.Pattern, "/")
		if len(p) != len(parts) {
			continue
		}
		v := &cardView{Kind: c.Kind, Brand: cardKinds[c.Kind], Logo: cardLogos[c.Kind]}
		var what []string
		match := true
		for i := range p {
			key, placeholder := strings.CutPrefix(p[i], "{")
			key = strings.TrimSuffix(key, "}")
			switch {
			case !placeholder:
				match = match && p[i] == parts[i]
			case key == "org":
				v.Org = parts[i]
			case titleParts[key]:
				v.Title = append(v.Title, parts[i])
			default:
				what = append(what, parts[i])
			}
		}
		if !match {
			continue
		}
		// A name with nothing for the title is told by what it gives.
		if len(v.Title) == 0 {
			v.Title, what = what, nil
		}
		v.What = strings.Join(what, " · ")
		return v
	}
	return nil
}
