# ADR 0003: workflows, adapters, and execution-time scope

Status: accepted

Workflows are declarative DAGs. Tool integrations are adapters selected by capability. Scope is enforced during planning and again immediately before execution because discovered targets, redirects, DNS answers, and persisted plans can change between those points.
