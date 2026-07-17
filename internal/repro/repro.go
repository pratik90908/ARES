// Package repro stores structured reproduction specs for live prove.
package repro

import (
	"encoding/json"
	"strings"
)

const marker = "\n\n---ares-repro---\n"

// Spec is enough to re-fire the confirming experiment.
type Spec struct {
	Pack      string            `json:"pack"`
	Target    string            `json:"target"`
	Method    string            `json:"method,omitempty"`
	Body      string            `json:"body,omitempty"`
	Param     string            `json:"param,omitempty"`
	Where     string            `json:"where,omitempty"`
	IdentityA string            `json:"identity_a,omitempty"`
	IdentityB string            `json:"identity_b,omitempty"`
	Object    string            `json:"object,omitempty"`
	PayloadID string            `json:"payload_id,omitempty"`
	Stage     string            `json:"stage,omitempty"`
	Class     string            `json:"class,omitempty"` // oracle class that confirmed
	Headers   map[string]string `json:"headers,omitempty"`
	OOBID     string            `json:"oob_id,omitempty"`
	AllowTime bool              `json:"allow_time,omitempty"`
	Extra     map[string]string `json:"extra,omitempty"`
}

// Attach appends a machine-readable repro block to human reproduction text.
func Attach(human string, s Spec) string {
	b, _ := json.Marshal(s)
	human = strings.TrimSpace(human)
	// strip old block
	if i := strings.Index(human, "---ares-repro---"); i >= 0 {
		human = strings.TrimSpace(human[:i])
	}
	return human + marker + string(b)
}

// Extract pulls Spec from reproduction text.
func Extract(reproduction string) (Spec, bool) {
	i := strings.Index(reproduction, "---ares-repro---")
	if i < 0 {
		return Spec{}, false
	}
	rest := strings.TrimSpace(reproduction[i+len("---ares-repro---"):])
	// take first JSON object
	rest = strings.TrimSpace(rest)
	var s Spec
	if err := json.Unmarshal([]byte(rest), &s); err != nil {
		// try first line only
		line := rest
		if j := strings.IndexByte(rest, '\n'); j >= 0 {
			line = rest[:j]
		}
		if err2 := json.Unmarshal([]byte(line), &s); err2 != nil {
			return Spec{}, false
		}
	}
	return s, s.Pack != "" || s.Target != ""
}

// HumanOnly strips the machine block.
func HumanOnly(reproduction string) string {
	if i := strings.Index(reproduction, "---ares-repro---"); i >= 0 {
		return strings.TrimSpace(reproduction[:i])
	}
	return reproduction
}
