package web

import (
	"sort"
	"strings"
)

// groupRow is one line of the credentials of a request, grouped by the
// prefixes they share: a group opens with the shared prefix, then come its
// credentials (each still shown by its full name, so that a leaf never loses
// its context) and nested groups, and the group closes.
type groupRow struct {
	Open, Close bool
	// Prefix is the whole shared prefix, from the first part, and N how many
	// credentials the group holds.
	Prefix []string
	N      int
	// From is how many parts the enclosing group already shows (of Prefix,
	// or of the credential's name); the page writes those muted and the new
	// parts in full, so siblings read as of the same group.
	From int
	Cred *credentialView
}

// groupRows sorts the credentials by name and groups those that share a
// prefix. A request with one credential has no group.
func groupRows(creds []credentialView) []groupRow {
	sort.SliceStable(creds, func(i, j int) bool { return creds[i].Badge.Name < creds[j].Badge.Name })
	if len(creds) < 2 {
		rows := make([]groupRow, len(creds))
		for i := range creds {
			rows[i] = groupRow{Cred: &creds[i]}
		}
		return rows
	}
	idx := make([]int, len(creds))
	for i := range idx {
		idx[i] = i
	}
	return buildGroups(creds, idx, 0)
}

func buildGroups(creds []credentialView, items []int, depth int) []groupRow {
	var rows []groupRow
	for start := 0; start < len(items); {
		first := creds[items[start]].Parts
		end := start + 1
		if len(first) > depth+1 {
			for end < len(items) {
				p := creds[items[end]].Parts
				if len(p) <= depth+1 || p[depth] != first[depth] {
					break
				}
				end++
			}
		}
		part := items[start:end]
		if len(part) == 1 {
			rows = append(rows, groupRow{Cred: &creds[part[0]], From: depth})
			start = end
			continue
		}
		// The prefix grows while every credential of the group shares the
		// next part and still has a part of its own after it.
		d := depth + 1
		for {
			ok := true
			for _, i := range part {
				p := creds[i].Parts
				if len(p) <= d+1 || p[d] != first[d] {
					ok = false
					break
				}
			}
			if !ok {
				break
			}
			d++
		}
		rows = append(rows, groupRow{Open: true, Prefix: first[:d], N: len(part), From: depth})
		rows = append(rows, buildGroups(creds, part, d)...)
		rows = append(rows, groupRow{Close: true})
		start = end
	}
	return rows
}

// prefixText is a prefix as written in a name, for a title attribute.
func prefixText(parts []string) string { return strings.Join(parts, "/") + "/" }
