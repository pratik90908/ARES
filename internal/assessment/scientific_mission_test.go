package assessment

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/model"
)

func TestUniversalScientificGrammarCoversEveryExecutingPackFamily(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(filepath.Join(t.TempDir(), "universal-science.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_universal", Target: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	e := &Engine{DB: db}
	packs := []string{
		"inject.sqli", "inject.ssrf", "auth.oauth", "inject.race",
		"inject.graphql", "authz.mass_assign", "live.cors",
	}
	for i, pack := range packs {
		task := model.AssessmentTask{
			ID: fmt.Sprintf("task_%d", i), AssessmentID: "assess_universal", Kind: "attack",
			Target: "https://example.test/api/items?id=1", DedupKey: fmt.Sprintf("dedup_%d", i), Attempts: 1,
		}
		mission, err := e.prepareMissionScience(ctx, task, conductor.Mission{
			Pack: pack, Target: task.Target, Method: "GET", Param: "id", Where: "query", IdentityA: "identity_a", MaxPayloads: 2,
		}, DefaultConfig())
		if err != nil {
			t.Fatalf("prepare %s: %v", pack, err)
		}
		result := conductor.MissionResult{OK: true, Pack: pack, Result: map[string]any{"interesting": false, "reason": "secure control"}, Skipped: "not_interesting"}
		if i == 0 {
			result.Result["evidence"] = []string{"ex_baseline", "ex_probe"}
		}
		if err := e.finalizeMissionScience(ctx, task, mission, result); err != nil {
			t.Fatalf("finalize %s: %v", pack, err)
		}
	}

	counts, err := db.ScientificCounts(ctx, "assess_universal")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"observations": 7, "experiments": 7, "runs": 7, "claims": 7, "proofs": 0, "edges": 36}
	for kind, n := range want {
		if counts[kind] != n {
			t.Fatalf("scientific %s=%d want=%d; all=%#v", kind, counts[kind], n, counts)
		}
	}
}

func TestBlockedMissionRecordsRunWithoutManufacturingClaim(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(filepath.Join(t.TempDir(), "blocked-science.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_blocked", Target: "https://example.test"}); err != nil {
		t.Fatal(err)
	}
	e := &Engine{DB: db}
	task := model.AssessmentTask{ID: "task_blocked", AssessmentID: "assess_blocked", DedupKey: "blocked", Attempts: 1}
	mission, err := e.prepareMissionScience(ctx, task, conductor.Mission{Pack: "inject.ssrf", Target: "https://example.test/fetch?url=x"}, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.finalizeMissionScience(ctx, task, mission, conductor.MissionResult{OK: true, Pack: mission.Pack, BlockedOn: "needs_oob"}); err != nil {
		t.Fatal(err)
	}
	counts, _ := db.ScientificCounts(ctx, "assess_blocked")
	if counts["experiments"] != 1 || counts["runs"] != 1 || counts["claims"] != 0 {
		t.Fatalf("blocked experiment manufactured a conclusion: %#v", counts)
	}
}

func TestExecutionMissionsUseBoundedTypedDesigns(t *testing.T) {
	for pack, want := range map[string]string{
		"inject.cmd":  "command_injection",
		"inject.ssti": "template_execution",
	} {
		kind, objective, _, controls, _ := missionExperimentDesign(conductor.Mission{Pack: pack, Target: "https://example.test", Param: "input", MaxPayloads: 4})
		if kind != want || objective == "" {
			t.Fatalf("execution design %s = kind %q objective %q", pack, kind, objective)
		}
		if controls["non_destructive"] != true || controls["arbitrary_post_exploitation"] != false || controls["independent_live_retest"] != true {
			t.Fatalf("execution safety controls missing for %s: %#v", pack, controls)
		}
	}
}
