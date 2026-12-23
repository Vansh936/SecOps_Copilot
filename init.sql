CREATE EXTENSION IF NOT EXISTS vector;

-- 1. Full UNSW-NB15 Attack Logs (~2.54M rows)
CREATE TABLE IF NOT EXISTS attack_logs (
    id              BIGSERIAL PRIMARY KEY,
    srcip           TEXT,
    sport           TEXT,
    dstip           TEXT,
    dsport          TEXT,
    proto           TEXT,
    state           TEXT,
    service         TEXT,
    dur             REAL,
    sbytes          BIGINT,
    dbytes          BIGINT,
    sttl            INTEGER,
    dttl            INTEGER,
    spkts           INTEGER,
    dpkts           INTEGER,
    stime           BIGINT,
    ltime           BIGINT,
    event_time      TIMESTAMPTZ,
    attack_cat      TEXT,
    label           INTEGER,
    severity        TEXT
);

CREATE INDEX IF NOT EXISTS idx_attack_cat ON attack_logs (attack_cat);
CREATE INDEX IF NOT EXISTS idx_srcip      ON attack_logs (srcip);
CREATE INDEX IF NOT EXISTS idx_dstip      ON attack_logs (dstip);
CREATE INDEX IF NOT EXISTS idx_dsport     ON attack_logs (dsport);
CREATE INDEX IF NOT EXISTS idx_proto      ON attack_logs (proto);
CREATE INDEX IF NOT EXISTS idx_event_time ON attack_logs (event_time);

-- 2. MITRE ATT&CK Knowledge Base (RAG vector store)
CREATE TABLE IF NOT EXISTS mitre_docs (
    id              BIGSERIAL PRIMARY KEY,
    mitre_id        TEXT UNIQUE NOT NULL,
    doc_type        TEXT NOT NULL,        -- 'technique' or 'mitigation'
    name            TEXT NOT NULL,
    tactics         TEXT,
    description     TEXT NOT NULL,
    embedding       vector(384)
);

CREATE INDEX IF NOT EXISTS idx_mitre_embedding
    ON mitre_docs USING hnsw (embedding vector_cosine_ops);