# Adapter development

An adapter declares identity, capabilities, risk, health, deterministic argument construction, and parsing. It never accepts arbitrary arguments from an agent.

```go
type Adapter interface {
    Name() string
    Description() string
    Version() string
    Capabilities() []string
    Risk() model.Risk
    Health(context.Context) tool.Health
    Build(target, profile string) (tool.Plan, error)
    Parse(stdout []byte) (tool.Parsed, error)
}
```

Implementation checklist:

1. Prefer JSON, JSONL, XML, or SARIF output.
2. Reject targets that could be parsed as flags or shell syntax.
3. Return a direct binary and argv vector; never a command string.
4. Keep credentials out of `SanitizedArgs`.
5. Fail on malformed structured output instead of returning an empty result.
6. Treat every parsed target as untrusted; the engine revalidates it against scope.
7. Add health, argv, fixture parser, malicious output, and unavailable-tool tests.

See `adapters/subfinder` for the initial implementation.
