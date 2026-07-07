-- Runs once, on first container init (empty data volume), via Postgres's
-- /docker-entrypoint-initdb.d convention. The pgvector image ships the
-- extension binary but doesn't enable it in a fresh database by default.
CREATE EXTENSION IF NOT EXISTS vector;
