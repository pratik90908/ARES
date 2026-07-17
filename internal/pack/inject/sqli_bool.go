package inject

import (
	"context"
	"strings"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/param"
	"github.com/pratik90908/ARES/internal/payload"
)

type boolHit struct {
	Class, Reason, PayloadID string
	Confidence               float64
	Evidence                 []string
}

func tryBooleanSlot(ctx context.Context, ex *exchange.Engine, base exchange.Exchange, slot param.Slot, opts Options, tried *int) (boolHit, bool) {
	pairs := map[string][2]payload.Payload{}
	for _, p := range payload.List(payload.SQLi, payload.TierConfirm) {
		if p.Pair == "" {
			continue
		}
		arr := pairs[p.Pair]
		if strings.Contains(p.ID, "true") {
			arr[0] = p
		} else if strings.Contains(p.ID, "false") {
			arr[1] = p
		}
		pairs[p.Pair] = arr
	}
	for pairName, pair := range pairs {
		trueP, falseP := pair[0], pair[1]
		if trueP.ID == "" || falseP.ID == "" {
			continue
		}
		// Prefer numeric pair when slot value is numeric
		if isNum(slot.Value) && strings.Contains(pairName, "boolq") {
			continue
		}
		if !isNum(slot.Value) && pairName == "sqli.bool" {
			// still try string pairs
		}
		if *tried+2 > opts.MaxPayloads {
			break
		}
		pace(opts.Pace)
		tEx, err1 := inject(ctx, ex, base, slot, trueP.Value, opts.IdentityID)
		*tried++
		pace(opts.Pace)
		fEx, err2 := inject(ctx, ex, base, slot, falseP.Value, opts.IdentityID)
		*tried++
		if err1 != nil || err2 != nil {
			continue
		}
		ver := oracle.BooleanDiff(base, tEx, fEx)
		if ver.Pass {
			return boolHit{
				Class: ver.Class, Reason: ver.Reason, Confidence: ver.Confidence,
				PayloadID: trueP.ID + "," + falseP.ID,
				Evidence:  []string{tEx.ID, fEx.ID},
			}, true
		}
	}
	return boolHit{}, false
}

func isNum(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func wafModeIf(blocked bool, mode payload.WAFMode) payload.WAFMode {
	if blocked {
		if mode == payload.WAFAuto || mode == payload.WAFFull {
			return payload.WAFFull
		}
	}
	if mode == payload.WAFAuto {
		// first pass identity-only for speed; full transforms after WAF
		return payload.WAFOff
	}
	return mode
}
