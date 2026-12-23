from fastapi import FastAPI
from pydantic import BaseModel

from graph import copilot_graph

app= FastAPI(title="SecOps Copilot API", version="1.0.0")

class AskRequest(BaseModel):
    question:str

@app.get("/health")
def health():
    return {"status":"ok"}

@app.post("/ask")
def ask(req: AskRequest):
    result= copilot_graph.invoke({"question":req.question})
    return{
        "route": result.get("route"),
        "answer":result.get("answer"),
        "sql_used":result.get("sql_query"),
        "sql_error":result.get("sql_error"),
        "rows":result.get("sql_rows", []),
        "mitre_source":[
            {"mitre_id": d["mitre_id"], "name": d["name"], "doc_type": d["doc_type"], "similarity": d["similarity"]}
            for d in result.get("rag_docs", [])
        ]
    }