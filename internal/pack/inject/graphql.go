package inject

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
)

// RunGraphQL probes introspection and basic authz-ish field access.
func RunGraphQL(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "graphql")
	if opts.Method == "" || opts.Method == "GET" {
		opts.Method = "POST"
	}
	res := Result{Pack: "inject.graphql", Target: opts.Target, Stage: opts.Stage}

	headers := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	intro := `{"query":"{ __schema { queryType { name } mutationType { name } types { name kind } } }"}`
	base, err := ex.Capture(ctx, opts.Method, opts.Target, intro, headers, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("introspection: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)
	res.Tried = 1

	body := base.BodyPreview
	// Introspection enabled?
	if strings.Contains(body, `"__schema"`) || strings.Contains(body, `"queryType"`) ||
		(strings.Contains(body, `"data"`) && strings.Contains(body, `"types"`)) {
		res.Interesting = true
		res.Confirmed = true
		res.Class = "graphql"
		res.Reason = "GraphQL introspection appears enabled (recon signal — not auto-promoted)"
		res.Confidence = 0.9
		res.Severity = "info"
		res.PayloadID = "gql.introspection"
		res.Next = "authz_with_session"
		res.Impact = "recon"
		res.Skipped = "recon_not_reportable"
		// Count types if possible
		var wrap struct {
			Data struct {
				Schema struct {
					Types []struct {
						Name string `json:"name"`
					} `json:"types"`
				} `json:"__schema"`
			} `json:"data"`
		}
		_ = json.Unmarshal([]byte(extractJSONObject(body)), &wrap)
		nTypes := len(wrap.Data.Schema.Types)
		if nTypes > 0 {
			res.Reason = fmt.Sprintf("GraphQL introspection enabled (%d types) — recon only; use dual-session authz packs for impact", nTypes)
		}
		// Do NOT maybeFinding — recon only
		res.Compact = res.buildCompact()
		return res, nil
	}

	// Try field suggestion / error leakage — recon only, never a finding
	bad := `{"query":"{ aresNonexistentField123 }"}`
	probe, err := ex.Capture(ctx, opts.Method, opts.Target, bad, headers, opts.IdentityID)
	res.Tried++
	if err == nil {
		res.Evidence = append(res.Evidence, probe.ID)
		low := strings.ToLower(probe.BodyPreview)
		if strings.Contains(low, "did you mean") || strings.Contains(low, "cannot query field") {
			res.Interesting = true
			res.Class = "graphql"
			res.Reason = "GraphQL error messages leak schema hints (recon — not a finding)"
			res.Confidence = 0.65
			res.Severity = "info"
			res.Next = "authz_with_session"
			res.Impact = "recon"
			res.Skipped = "recon_not_reportable"
			res.Compact = res.buildCompact()
			return res, nil
		}
	}

	res.Reason = "no GraphQL introspection/error signal"
	res.Next = "done"
	res.Compact = res.buildCompact()
	return res, nil
}

func extractJSONObject(s string) string {
	i := strings.Index(s, "{")
	j := strings.LastIndex(s, "}")
	if i >= 0 && j > i {
		return s[i : j+1]
	}
	return s
}
