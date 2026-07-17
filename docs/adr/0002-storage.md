# ADR 0002: SQLite and content-addressed artifacts

Status: accepted

Metadata and normalized records use SQLite transactions. Large evidence uses SHA-256 addressed files. This gives local queries, immutable receipts, deduplication, and inspectable evidence without growing the database with scanner output.
