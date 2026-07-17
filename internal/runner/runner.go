package runner

import (
	"context"
	"time"
)

type Request struct {
	Binary      string
	Args        []string
	Environment []string
	Timeout     time.Duration
}
type Result struct {
	Stdout, Stderr     []byte
	ExitCode           int
	StartedAt, EndedAt time.Time
	Err                error
	TimedOut           bool
}
type Runner interface {
	Name() string
	Run(context.Context, Request) Result
}
