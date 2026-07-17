# Contributing

ARES welcomes focused, program-agnostic improvements to authorized bug bounty
research workflows.

Before opening a pull request:

1. Keep live targets, credentials, sessions, HARs, databases, and reports out
   of the repository. Use local fixtures and `example.test` names.
2. Preserve the invariant that no out-of-scope target reaches an external tool.
3. Add healthy controls for new detectors and proof paths. A positive fixture
   alone is not enough.
4. Keep operations generic. Do not add program-, brand-, or vendor-specific
   ranking rules to core packages.
5. Run:

   ```bash
   go test ./...
   go vet ./...
   ```

New adapters require health detection, deterministic argument construction,
parser coverage, explicit failure behavior, malicious-output tests, and local
fixtures. Changes to browser, planner, pack, or proof behavior should also add
or run the relevant golden benchmark.

By contributing, you agree that your contribution is licensed under
Apache-2.0.
