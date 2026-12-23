import os
import psycopg
from dotenv import load_dotenv
from sentence_transformers import SentenceTransformer
from langchain_groq import ChatGroq

load_dotenv()
DB_URL= os.getenv("DB_URL", "postgresql://secops:secops_password@localhost:5432/secops_db")

_embedder= SentenceTransformer("all-MiniLM-L6-v2")

def search_mitre(query:str, top_k: int=4)-> list[dict]:
    vec=_embedder.encode(query, normalize_embeddings=True).tolist()
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT mitre_id, doc_type, name, tactics, description,
                       1 - (embedding <=> %s::vector) AS similarity
                FROM mitre_docs
                ORDER BY embedding <=> %s::vector
                LIMIT %s;
                """,
                (vec, vec, top_k)
            )
            rows = cur.fetchall()
    return [
        {
            "mitre_id":r[0],
            "doc_type":r[1],
            "name":r[2],
            "tactics":r[3],
            "description":r[4],
            "similarity":round(float(r[5]),3),
        }
        for r in rows
    ]

 