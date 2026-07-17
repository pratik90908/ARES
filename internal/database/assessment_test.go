package database

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratik90908/ARES/internal/model"
)

func TestAssessmentTaskClaimIsExclusiveAndRecoverable(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "ares.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_1", Target: "https://example.com"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.EnqueueAssessmentTask(ctx, model.AssessmentTask{ID: "task_1", AssessmentID: "assess_1", Kind: "browser", Target: "https://example.com", PayloadJSON: "{}", ResultJSON: "{}", DedupKey: "one", MaxAttempts: 3}); err != nil || !ok {
		t.Fatalf("enqueue ok=%v err=%v", ok, err)
	}
	var claims atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, _ := db.ClaimAssessmentTask(ctx, "assess_1", "worker", 15*time.Millisecond)
			if ok {
				claims.Add(1)
			}
		}()
	}
	wg.Wait()
	if claims.Load() != 1 {
		t.Fatalf("expected one claim, got %d", claims.Load())
	}
	time.Sleep(20 * time.Millisecond)
	task, ok, err := db.ClaimAssessmentTask(ctx, "assess_1", "recovery", time.Second)
	if err != nil || !ok {
		t.Fatalf("recovery ok=%v err=%v", ok, err)
	}
	if task.Attempts != 2 {
		t.Fatalf("expected second attempt, got %d", task.Attempts)
	}
	if err := db.RenewAssessmentTaskLease(ctx, task.ID, "recovery", time.Second); err != nil {
		t.Fatalf("renew active lease: %v", err)
	}
	if err := db.RenewAssessmentTaskLease(ctx, task.ID, "wrong-worker", time.Second); err == nil {
		t.Fatal("expected wrong owner lease renewal to fail")
	}
}

func TestAssessmentTaskBudgetIsAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "ares.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_budget", Target: "https://example.com"}); err != nil {
		t.Fatal(err)
	}
	var created atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ok, _, _ := db.EnqueueAssessmentTaskBounded(ctx, model.AssessmentTask{ID: fmt.Sprintf("task_%d", n), AssessmentID: "assess_budget", Kind: "browser", Target: fmt.Sprintf("https://example.com/%d", n), PayloadJSON: "{}", ResultJSON: "{}", DedupKey: fmt.Sprintf("dedup_%d", n)}, 4)
			if ok {
				created.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if created.Load() != 4 {
		t.Fatalf("expected exactly four tasks, got %d", created.Load())
	}
}

func TestPrioritizedEnqueueEvictsLowestQueuedTask(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "priority.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_priority", Target: "https://example.com"}); err != nil {
		t.Fatal(err)
	}
	for i, priority := range []int{10, 20} {
		created, _, _, err := db.EnqueueAssessmentTaskPrioritized(ctx, model.AssessmentTask{ID: fmt.Sprintf("low_%d", i), AssessmentID: "assess_priority", Kind: "operation", Target: fmt.Sprintf("host-%d", i), Priority: priority, PayloadJSON: "{}", ResultJSON: "{}", DedupKey: fmt.Sprintf("low-%d", i)}, 2)
		if err != nil || !created {
			t.Fatalf("seed task: created=%v err=%v", created, err)
		}
	}
	created, reached, evicted, err := db.EnqueueAssessmentTaskPrioritized(ctx, model.AssessmentTask{ID: "proof", AssessmentID: "assess_priority", Kind: "validate", Target: "find_1", Priority: 100, PayloadJSON: "{}", ResultJSON: "{}", DedupKey: "proof"}, 2)
	if err != nil || !created || reached || evicted != "low_0" {
		t.Fatalf("priority insert created=%v reached=%v evicted=%q err=%v", created, reached, evicted, err)
	}
	tasks, err := db.ListAssessmentTasks(ctx, "assess_priority", "queued", 10)
	if err != nil || len(tasks) != 2 {
		t.Fatalf("tasks=%#v err=%v", tasks, err)
	}
}

func TestResearchHypothesesDedupAndCoverage(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "research.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_research", Target: "https://example.gov"}); err != nil {
		t.Fatal(err)
	}
	h := model.ResearchHypothesis{ID: "hyp_1", AssessmentID: "assess_research", Kind: "async_ingress", Surface: "async", Target: "https://example.gov/docs/email", Title: "Trace sender authorization", Score: 90, Confidence: .9}
	stored, created, err := db.UpsertResearchHypothesis(ctx, h, "same")
	if err != nil || !created || stored.ID != "hyp_1" {
		t.Fatalf("first upsert: created=%v stored=%#v err=%v", created, stored, err)
	}
	h.ID = "hyp_2"
	h.Score = 95
	stored, created, err = db.UpsertResearchHypothesis(ctx, h, "same")
	if err != nil || created || stored.ID != "hyp_1" || stored.Score != 95 {
		t.Fatalf("dedup update: created=%v stored=%#v err=%v", created, stored, err)
	}
	if err := db.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: "assess_research", Surface: "async", Target: h.Target, Technique: "async_ingress", State: "supported", Detail: "handler match", Value: 90}); err != nil {
		t.Fatal(err)
	}
	coverage, err := db.ListAssessmentCoverage(ctx, "assess_research", "supported", 10)
	if err != nil || len(coverage) != 1 || coverage[0].Technique != "async_ingress" {
		t.Fatalf("coverage=%#v err=%v", coverage, err)
	}
}

func TestAssessmentEventsReturnRecentWindowWithoutCursor(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_events", Target: "https://example.gov"}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if err := db.AddAssessmentEvent(ctx, model.AssessmentEvent{AssessmentID: "assess_events", Type: "step", Message: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := db.ListAssessmentEvents(ctx, "assess_events", 0, 2)
	if err != nil || len(events) != 2 || events[0].Message != "4" || events[1].Message != "5" {
		t.Fatalf("recent events=%#v err=%v", events, err)
	}
	stream, err := db.ListAssessmentEvents(ctx, "assess_events", events[0].Seq, 10)
	if err != nil || len(stream) != 1 || stream[0].Message != "5" {
		t.Fatalf("stream events=%#v err=%v", stream, err)
	}
}
