package web

import (
	"fmt"
	"html/template"
	"regexp"
	"strings"
)

// Card gives the credentials whose name matches Pattern the look of a
// service: its own colours and wordmark, and the parts of the name that
// matter read apart from the rest. Pattern is a name with placeholders,
// "{org}/github/{owner}/{repo}/{access}"; a placeholder takes one part.
// "{org}" is whose the credential is; "{owner}", "{repo}", "{account}",
// "{workspace}", "{project}" and "{target}" make the title; any other
// placeholder says what the credential gives.
//
// Kind is one of the services the panel has a mark for (cardKinds). A
// service it has none for takes any Kind and a Label, its name on the
// pages; its piece then shows the first two letters of the label.
type Card struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Label   string `json:"label,omitempty"`
}

// cardKinds are the services the panel has a mark for, with the name of each.
var cardKinds = map[string]string{
	"ansible": "Ansible", "atlassian": "Atlassian", "aws": "AWS", "bitbucket": "Bitbucket", "cloudflare": "Cloudflare",
	"confluence": "Confluence", "github": "GitHub", "googledrive": "Google Drive", "grafana": "Grafana", "jira": "Jira",
	"npm": "npm", "ssh": "SSH",
}

// Org gives the credentials of some owners a name and a colour: Names are
// the values the "{org}" of a card may take for it (more than one when the
// same owner goes by several), Label its name on the pages and Color the
// colour of its pieces, "#rrggbb". An owner no Org names keeps the part of
// the name as it is, in the colour of the text.
type Org struct {
	Names []string `json:"names"`
	Label string   `json:"label"`
	Color string   `json:"color"`
}

var orgColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func validateOrgs(orgs []Org) error {
	seen := map[string]bool{}
	for _, o := range orgs {
		if o.Label == "" || len(o.Names) == 0 {
			return fmt.Errorf("orgs: each wants a label and at least one name")
		}
		if !orgColor.MatchString(o.Color) {
			return fmt.Errorf("orgs: the color of %q is %q, not #rrggbb", o.Label, o.Color)
		}
		for _, n := range o.Names {
			if n == "" || seen[n] {
				return fmt.Errorf("orgs: the name %q is empty or comes twice", n)
			}
			seen[n] = true
		}
	}
	return nil
}

// dress gives a card the name and the colour of its owner, when an Org
// names it. The colour was checked by validateOrgs before it goes into a
// style attribute.
func dress(orgs []Org, c *cardView) {
	for _, o := range orgs {
		for _, n := range o.Names {
			if n == c.Org {
				c.Org = o.Label
				c.Style = template.CSS("--org:" + o.Color + ";--org-text:#ffffff")
				return
			}
		}
	}
}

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
	// Logo is the path of the service's mark (see cardLogos); a service
	// without one shows Initials, the first two letters of its name.
	Logo, Initials string
	// Style carries the colour of the owner to the piece (see dress).
	Style template.CSS
}

func validateCards(cards []Card) error {
	for _, c := range cards {
		if cardKinds[c.Kind] == "" && c.Label == "" {
			return fmt.Errorf("cards: kind %q of %q is not a service the panel has a mark for; give it a label", c.Kind, c.Pattern)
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
		if c.Label != "" {
			v.Brand = c.Label
		}
		if v.Logo == "" {
			v.Initials = string([]rune(v.Brand)[:min(2, len([]rune(v.Brand)))])
		}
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
