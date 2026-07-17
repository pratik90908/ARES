// Package form extracts HTML forms for CSRF-aware follow-up requests.
package form

import (
	"regexp"
	"strings"
)

// Form is a simplified HTML form.
type Form struct {
	Action string            `json:"action"`
	Method string            `json:"method"`
	Fields map[string]string `json:"fields"`
	Name   string            `json:"name,omitempty"`
}

var (
	formRe  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	attrRe  = regexp.MustCompile(`(?i)(\w+)\s*=\s*["']([^"']*)["']`)
	inputRe = regexp.MustCompile(`(?is)<input\b([^>]*)/?>`)
	// also button name/value lightly
)

// Parse extracts forms from HTML (best-effort, no full DOM).
func Parse(html string) []Form {
	var out []Form
	for _, m := range formRe.FindAllStringSubmatch(html, 30) {
		attrs, body := m[1], m[2]
		f := Form{Method: "GET", Fields: map[string]string{}}
		for _, a := range attrRe.FindAllStringSubmatch(attrs, 20) {
			k, v := strings.ToLower(a[1]), a[2]
			switch k {
			case "action":
				f.Action = v
			case "method":
				f.Method = strings.ToUpper(v)
			case "name", "id":
				if f.Name == "" {
					f.Name = v
				}
			}
		}
		for _, in := range inputRe.FindAllStringSubmatch(body, 80) {
			ia := in[1]
			var name, value, typ string
			for _, a := range attrRe.FindAllStringSubmatch(ia, 20) {
				k, v := strings.ToLower(a[1]), a[2]
				switch k {
				case "name":
					name = v
				case "value":
					value = v
				case "type":
					typ = strings.ToLower(v)
				}
			}
			if name == "" || typ == "submit" || typ == "button" || typ == "image" {
				continue
			}
			f.Fields[name] = value
		}
		if len(f.Fields) > 0 || f.Action != "" {
			out = append(out, f)
		}
	}
	return out
}

// FindToken returns first field matching common CSRF names.
func FindToken(f Form) (name, value string) {
	for _, k := range []string{"_csrf", "csrf", "csrf_token", "csrfToken", "token", "tokenKey", "_token", "authenticity_token", "nonce"} {
		if v, ok := f.Fields[k]; ok && v != "" && v != "null" {
			return k, v
		}
	}
	for k, v := range f.Fields {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "csrf") || strings.Contains(lk, "token") {
			if v != "" && v != "null" {
				return k, v
			}
		}
	}
	return "", ""
}

// Compact for agents.
func Compact(forms []Form, limit int) []map[string]any {
	if limit <= 0 || limit > len(forms) {
		limit = len(forms)
	}
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		f := forms[i]
		keys := make([]string, 0, len(f.Fields))
		for k := range f.Fields {
			keys = append(keys, k)
		}
		tokN, _ := FindToken(f)
		out = append(out, map[string]any{
			"action": f.Action, "method": f.Method, "name": f.Name,
			"fields": keys, "csrf": tokN, "n": len(f.Fields),
		})
	}
	return out
}
