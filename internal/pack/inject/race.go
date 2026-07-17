package inject

import (
	"context"
	"fmt"
	"sync"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
)

// RunRace fires N concurrent identical requests and looks for inconsistent outcomes
// (status/body/hash divergence) suggesting TOCTOU / limit races.
func RunRace(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "race")
	res := Result{Pack: "inject.race", Target: opts.Target, Stage: opts.Stage}
	n := opts.MaxPayloads
	if n < 5 {
		n = 10
	}
	if n > 30 {
		n = 30
	}

	type hit struct {
		ex  exchange.Exchange
		err error
	}
	ch := make(chan hit, n)
	var wg sync.WaitGroup
	// barrier: start all at once after spawning
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e, err := ex.Capture(ctx, opts.Method, opts.Target, opts.Body, map[string]string{}, opts.IdentityID)
			ch <- hit{e, err}
		}()
	}
	close(start)
	wg.Wait()
	close(ch)

	var statuses []int
	hashes := map[string]int{}
	var first exchange.Exchange
	ok := 0
	for h := range ch {
		if h.err != nil {
			continue
		}
		ok++
		statuses = append(statuses, h.ex.StatusCode)
		hashes[h.ex.BodyHash]++
		if first.ID == "" {
			first = h.ex
		}
		res.Evidence = append(res.Evidence, h.ex.ID)
	}
	res.Tried = ok
	if ok < 3 {
		res.Reason = "too few successful race requests"
		res.Next = "done"
		res.Compact = res.buildCompact()
		return res, nil
	}

	// Inconsistency: multiple distinct status codes or body hashes among 2xx
	uniqStatus := map[int]bool{}
	for _, s := range statuses {
		uniqStatus[s] = true
	}
	interesting := len(hashes) > 1 && len(uniqStatus) > 1
	// also: mix of success and error under same load
	has2xx, has4xx := false, false
	for s := range uniqStatus {
		if s >= 200 && s < 300 {
			has2xx = true
		}
		if s >= 400 {
			has4xx = true
		}
	}
	if has2xx && has4xx {
		interesting = true
	}
	if len(hashes) >= 3 {
		interesting = true
	}

	if interesting {
		res.Interesting = true
		res.Confirmed = false // races need manual validation
		res.Class = "race"
		res.Reason = fmt.Sprintf("concurrent requests diverged: %d status classes, %d body hashes over %d hits",
			len(uniqStatus), len(hashes), ok)
		res.Confidence = 0.6
		res.Severity = "medium"
		res.Next = "manual"
		maybeFinding(ctx, db, &res,
			fmt.Sprintf("Possible race condition on %s", opts.Target),
			"Inconsistent concurrent responses may indicate TOCTOU, double-spend, or limit bypass. Validate business impact.",
			fmt.Sprintf("ares pack run inject.race --target %q --max-payloads %d", opts.Target, n),
		)
	} else {
		res.Reason = "concurrent responses consistent"
		res.Next = "done"
	}
	res.Compact = res.buildCompact()
	return res, nil
}
