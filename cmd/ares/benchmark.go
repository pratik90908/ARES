package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/pratik90908/ARES/internal/assessment"
	bench "github.com/pratik90908/ARES/internal/benchmark"
)

func benchmarkCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("benchmark requires run --manifest FILE | golden-oracles | golden-authz | golden-injection | golden-rce | golden-passive")
	}
	if args[0] == "golden-oracles" {
		r, err := bench.RunGoldenOracles()
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(r)
	}
	if args[0] == "golden-authz" {
		r, err := bench.RunGoldenAuthorization(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(r)
	}
	if args[0] == "golden-passive" {
		r, err := bench.RunGoldenPassive(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(r)
	}
	if args[0] == "golden-injection" {
		r, err := bench.RunGoldenInjection(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(r)
	}
	if args[0] == "golden-rce" {
		r, err := bench.RunGoldenRCE(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(r)
	}
	if args[0] != "run" {
		return fmt.Errorf("benchmark requires run --manifest FILE | golden-oracles | golden-authz | golden-injection | golden-rce | golden-passive")
	}
	fs := flag.NewFlagSet("benchmark run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	manifest := fs.String("manifest", "", "benchmark YAML")
	workers := fs.Int("workers", 4, "workers per case")
	maxTasks := fs.Int("max-tasks", 300, "tasks per case")
	duration := fs.Duration("duration", 20*time.Minute, "duration per case")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *manifest == "" {
		return fmt.Errorf("--manifest required")
	}
	m, err := bench.Load(*manifest)
	if err != nil {
		return err
	}
	ae, closeFn, err := loadAssessmentEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	cfg := assessment.DefaultConfig()
	cfg.Workers = *workers
	cfg.MaxTasks = *maxTasks
	cfg.MaxDuration = *duration
	r, err := bench.Run(ctx, ae, m, cfg)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(r)
}
