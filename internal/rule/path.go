package rule

import (
	"net/url"
	"slices"
	"strings"
)

// maxDecodes bounds nested percent-encoding. Deeper nesting is refused.
const maxDecodes = 5

// pathViews lists every form an upstream could reduce the path to: the wire
// form, each round of percent-decoding, and each of those with repeated
// slashes collapsed. It returns false when a form contains a dot segment, a
// backslash or a control character, because upstreams disagree on those.
func pathViews(path string) ([]string, bool) {
	if path == "" {
		path = "/"
	}
	if path[0] != '/' {
		return nil, false
	}
	views := []string{path}
	current := path
	for i := 0; ; i++ {
		next, err := url.PathUnescape(current)
		if err != nil {
			if i == 0 {
				return nil, false
			}
			break // a decoded literal percent sign: nothing left to decode
		}
		if next == current {
			break
		}
		if i == maxDecodes {
			return nil, false
		}
		views = append(views, next)
		current = next
	}
	for _, v := range views {
		if hasDotSegment(v) || strings.ContainsFunc(v, unsafeRune) {
			return nil, false
		}
	}
	for _, v := range slices.Clone(views) {
		if c := collapseSlashes(v); c != v {
			views = append(views, c)
		}
	}
	return views, true
}

func unsafeRune(r rune) bool { return r == '\\' || r < 0x20 || r == 0x7f }

// hasDotSegment also catches "..;x", which some servers read as "..".
func hasDotSegment(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "/"), func(seg string) bool {
		seg, _, _ = strings.Cut(seg, ";")
		return seg == "." || seg == ".."
	})
}

func collapseSlashes(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}
