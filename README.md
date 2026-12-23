# SecOps Copilot

**An AI-powered incident investigation API that lets security analysts ask plain-English questions across ~2.54M network attack logs and the MITRE ATT&CK knowledge base in a single request.**

Instead of writing complex SQL queries and manually cross-referencing threat frameworks, analysts send a question to `POST /ask`. A **LangGraph** workflow routes the query to **Text-to-SQL** (PostgreSQL), **semantic RAG** (`pgvector`), or **both**, returning a grounded answer backed by exact log evidence and cited MITRE IDs.

---

## At a Glance

| | |
| :--- | :--- |
| **Problem** | SOC analysts lose time switching between raw log queries and threat-intelligence playbooks during investigations. |
| **Solution** | Hybrid **Text-to-SQL + RAG** Copilot served via FastAPI that unifies log analytics and MITRE ATT&CK guidance. |
| **Data Scale** | **~2.54M** UNSW-NB15 network flow records + active MITRE ATT&CK Enterprise techniques & mitigations. |
| **Orchestration** | **LangGraph** conditional workflow (`sql_only` · `rag_only` · `hybrid`) powered by **Groq** (`openai/gpt-oss-120b`). |
| **Storage & Search** | Single **PostgreSQL 17 + pgvector** database for both SQL analytics and HNSW vector similarity search. |

---

## Architecture

```mermaid
flowchart LR
    Q["Analyst Question<br/>POST /ask"] --> R["Router<br/>(LangGraph + Groq)"]
    R -->|sql_only| S["Text-to-SQL<br/>(Validated Read-Only)"]
    R -->|hybrid| S
    R -->|rag_only| V["RAG Search<br/>(pgvector Cosine)"]
    S -->|sql_only| A["Synthesizer<br/>(Grounded Answer)"]
    S -->|hybrid| V
    V --> A
    S -.-> DB1[("attack_logs<br/>UNSW-NB15")]
    V -.-> DB2[("mitre_docs<br/>MITRE ATT&CK")]
```

**Three smart routes:**
1. **`sql_only`** — Traffic stats, top IPs, ports, protocols, and log lookups.
2. **`rag_only`** — How an attack works, MITRE techniques, and mitigation steps.
3. **`hybrid`** — Queries logs first, then uses the discovered `attack_cat` values to enrich the MITRE vector search before synthesizing the final response.

---

## Key Engineering Highlights

- **Hybrid SQL → RAG Enrichment:** In `hybrid` mode, attack categories returned by SQL automatically refine the semantic search query, connecting observed network behavior directly to relevant MITRE techniques and mitigations.
- **Guarded Read-Only Text-to-SQL:** Every LLM-generated query passes strict validation before hitting Postgres — strips Markdown fences, restricts execution to `SELECT`/`WITH`, blocks write/DDL keywords (`DROP`, `DELETE`, `INSERT`, `ALTER`, `UPDATE`, `TRUNCATE`, `CREATE`, `GRANT`, `REVOKE`, `COPY`, `EXECUTE`), disallows multi-statement queries, enforces a `LIMIT 20` fallback, and sets a 5-second `statement_timeout`.
- **Unified Database Stack:** Uses `pgvector` inside PostgreSQL (`all-MiniLM-L6-v2` 384-dim embeddings + HNSW cosine index) so structured logs and vector search share one container — no separate vector DB required.
- **Chunked ETL Pipeline:** Streams UNSW-NB15 shards in 100k-row chunks via PostgreSQL `COPY`, normalizes attack categories, assigns severity tiers (`None` → `Critical`), parses Unix timestamps in SQL, and upserts active MITRE entries (skipping revoked/deprecated items).

---

## Example Usage (Illustrative)

**Request — `POST /ask`**
```json
{
  "question": "Which top source IPs generated the most DoS attacks, and how do we mitigate DoS?"
}
```

**Response** *(example shape)*
```json
{
  "route": "hybrid",
  "answer": "Grounded summary citing the top source IPs from SQL results alongside relevant MITRE ATT&CK techniques/mitigations (e.g., T1498, M1037)...",
  "sql_used": "SELECT srcip, COUNT(*) AS cnt FROM attack_logs WHERE attack_cat = 'dos' GROUP BY srcip ORDER BY cnt DESC LIMIT 5",
  "sql_error": "",
  "rows": [
    { "srcip": "175.45.176.1", "cnt": 1234 }
  ],
  "mitre_source": [
    {
      "mitre_id": "T1498",
      "name": "Network Denial of Service",
      "doc_type": "technique",
      "similarity": 0.742
    }
  ]
}
```

---

## Tech Stack

| Category | Tools |
| :--- | :--- |
| **API** | FastAPI, Uvicorn, Pydantic |
| **Agent / LLM** | LangGraph, LangChain Core, Groq (`openai/gpt-oss-120b`, `temperature=0`) |
| **Embeddings & RAG** | `sentence-transformers` (`all-MiniLM-L6-v2`), `pgvector` (HNSW cosine) |
| **Database & ETL** | PostgreSQL 17, `psycopg` v3, `pandas`, `python-dotenv` |
| **Infrastructure** | Docker Compose |

---

## API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check (`{"status": "ok"}`) |
| `POST` | `/ask` | Accepts `{"question": "..."}` and returns `route`, `answer`, `sql_used`, `sql_error`, `rows`, and `mitre_source` |

Interactive docs are available at `http://127.0.0.1:8000/docs` once the server is running.

---

## Project Structure

```text
Secops-Copilot/
├── app.py               # FastAPI endpoints (/health, /ask)
├── graph.py             # LangGraph state, router, SQL, RAG, and synthesis nodes
├── sql_tool.py          # Schema context, SQL safety validation, and query execution
├── rag_tool.py          # Embedding model and pgvector similarity search
├── ingest.py            # Offline ETL for UNSW-NB15 CSVs and MITRE ATT&CK JSON
├── init.sql             # Database tables and indexes (B-tree + HNSW)
├── docker-compose.yml   # Local PostgreSQL 17 + pgvector setup
└── requirements.txt     # Python dependencies
```

*(Raw datasets under `Data/` and secrets in `.env` are excluded via `.gitignore`.)*

---

## Notes

- **Planned / Future improvements:** Expose `sttl`, `dttl`, `stime`, and `ltime` in `SCHEMA_CONTEXT`, load `DB_URL` from `.env` in `ingest.py`, pin versions in `requirements.txt`, and add a lightweight frontend dashboard.

---

## How to Run (Step-by-Step)

### Step 1: Clone the repository
```bash
git clone https://github.com/Vansh936/SecOps_Copilot.git
cd SecOps_Copilot
```

### Step 2: Download the datasets into `Data/`
Create a `Data/` folder in the project root and place these files inside it:

1. **UNSW-NB15 CSVs** (`NUSW-NB15_features.csv`, `UNSW-NB15_1.csv`, `UNSW-NB15_2.csv`, `UNSW-NB15_3.csv`, `UNSW-NB15_4.csv`):
   - Official page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
   - Mirror: https://www.kaggle.com/datasets/harshwardhanbhangale/unsw-nb15-complete-dataset *(or search `UNSW-NB15` on Kaggle for the 4-shard CSV set)*
2. **MITRE ATT&CK Enterprise JSON** (`enterprise-attack.json`):
   - Official repo (`enterprise-attack/enterprise-attack.json`): https://github.com/mitre-attack/attack-stix-data

*(On Linux/macOS, name the folder `data/` instead of `Data/`, or update the paths in `ingest.py`.)*

### Step 3: Start PostgreSQL + pgvector
Make sure Docker Desktop is running and port `5432` is free, then run:
```bash
docker compose up -d
```

### Step 4: Set up Python environment & install dependencies
Requires Python 3.12+.
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1   # CMD: venv\Scripts\activate.bat | Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
```

### Step 5: Create the `.env` file
Create `.env` in the project root with your Groq API key:
```env
DB_URL=postgresql://secops:secops_password@localhost:5432/secops_db
GROQ_API_KEY=your_groq_api_key_here
```

### Step 6: Ingest the data (one-time)
```bash
python ingest.py
```

### Step 7: Start the API server
```bash
uvicorn app:app --reload
```
Open `http://127.0.0.1:8000/docs` in your browser to test `GET /health` and `POST /ask`.
