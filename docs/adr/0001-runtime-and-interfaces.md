# ADR 0001: runtime and public interface

Status: accepted

ARES uses Go for portable binaries and context-aware process control. Agent integrations receive semantic operations rather than raw tool commands. MCP over stdio is the first agent protocol because it is local, widely supported, and permits a small typed surface.
