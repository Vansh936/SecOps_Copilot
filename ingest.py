import json
import pandas as pd
import psycopg
from sentence_transformers import SentenceTransformer

DB_URL = "postgresql://secops:secops_password@localhost:5432/secops_db"

FEATURE_FILE = "data/NUSW-NB15_features.csv"
SHARD_FILES = [
    "data/UNSW-NB15_1.csv",
    "data/UNSW-NB15_2.csv",
    "data/UNSW-NB15_3.csv",
    "data/UNSW-NB15_4.csv",
]
MITRE_PATH = "data/enterprise-attack.json"

SEVERITY_MAP = {
    "normal": "None",
    "analysis": "Low",
    "reconnaissance": "Low",
    "fuzzers": "Medium",
    "generic": "Medium",
    "dos": "High",
    "exploits": "High",
    "backdoor": "Critical",
    "shellcode": "Critical",
    "worms": "Critical",
}

KEEP_COLS = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "service",
    "dur", "sbytes", "dbytes", "sttl", "dttl", "spkts", "dpkts",
    "stime", "ltime", "attack_cat", "label", "severity",
]


def get_column_names(feature_file: str) -> list[str]:
    feat_df = pd.read_csv(feature_file, encoding="cp1252")
    return [c.strip().lower().replace(" ", "") for c in feat_df["Name"].tolist()]


def load_attack_logs(conn):
    all_cols = get_column_names(FEATURE_FILE)
    total_rows = 0

    with conn.cursor() as cur:
        cur.execute("TRUNCATE TABLE attack_logs RESTART IDENTITY;")

        for path in SHARD_FILES:
            print(f"Loading {path}...")
            for chunk in pd.read_csv(
                path,
                header=None,
                names=all_cols,
                chunksize=100_000,
                low_memory=False,
            ):
                chunk["service"] = chunk["service"].replace("-", "unknown").fillna("unknown")
                chunk["attack_cat"] = (
                    chunk["attack_cat"]
                    .fillna("normal")
                    .astype(str)
                    .str.strip()
                    .str.lower()
                    .replace({"backdoors": "backdoor"})
                )
                chunk["severity"] = chunk["attack_cat"].map(SEVERITY_MAP).fillna("Medium")
                chunk["sport"] = chunk["sport"].astype(str).str.strip()
                chunk["dsport"] = chunk["dsport"].astype(str).str.strip()

                rows = chunk[KEEP_COLS].itertuples(index=False, name=None)
                with cur.copy(f"COPY attack_logs ({', '.join(KEEP_COLS)}) FROM STDIN") as copy:
                    for row in rows:
                        copy.write_row(row)

                total_rows += len(chunk)
                print(f"  Loaded {total_rows:,} rows so far...")

        # Populate human-readable timestamps directly in SQL (fast)
        cur.execute("UPDATE attack_logs SET event_time = to_timestamp(stime) WHERE stime IS NOT NULL;")

    conn.commit()
    print(f"Done! Inserted {total_rows:,} rows into attack_logs.")


def extract_mitre_docs(path: str):
    with open(path, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    docs = []
    for obj in bundle.get("objects", []):
        obj_type = obj.get("type")
        if obj_type not in ("attack-pattern", "course-of-action"):
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        ext_refs = obj.get("external_references", [])
        mitre_id = next(
            (r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"),
            None,
        )
        name = obj.get("name", "").strip()
        desc = obj.get("description", "").strip()
        if not mitre_id or not name or not desc:
            continue

        tactics = ", ".join(p.get("phase_name", "") for p in obj.get("kill_chain_phases", []))
        doc_type = "technique" if obj_type == "attack-pattern" else "mitigation"
        text = f"{name} ({mitre_id}). Tactics: {tactics}. {desc[:1200]}"
        docs.append((mitre_id, doc_type, name, tactics, desc[:2000], text))

    return docs


def load_mitre_docs(conn):
    print(f"Parsing {MITRE_PATH}...")
    docs = extract_mitre_docs(MITRE_PATH)
    print(f"Found {len(docs):,} active MITRE documents. Generating embeddings...")

    model = SentenceTransformer("all-MiniLM-L6-v2")
    embeddings = model.encode(
        [d[5] for d in docs],
        batch_size=64,
        show_progress_bar=True,
        normalize_embeddings=True,
    )

    with conn.cursor() as cur:
        for (mitre_id, doc_type, name, tactics, desc, _), emb in zip(docs, embeddings):
            cur.execute(
                """
                INSERT INTO mitre_docs (mitre_id, doc_type, name, tactics, description, embedding)
                VALUES (%s, %s, %s, %s, %s, %s::vector)
                ON CONFLICT (mitre_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    tactics = EXCLUDED.tactics,
                    description = EXCLUDED.description,
                    embedding = EXCLUDED.embedding;
                """,
                (mitre_id, doc_type, name, tactics, desc, emb.tolist()),
            )
    conn.commit()
    print(f"Upserted {len(docs):,} rows into mitre_docs.")


if __name__ == "__main__":
    with psycopg.connect(DB_URL) as conn:
        load_attack_logs(conn)
        load_mitre_docs(conn)
    print("All data ingested successfully!")