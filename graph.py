import os
from typing import Literal, TypedDict
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langgraph.graph import END, START, StateGraph

from rag_tool import search_mitre
from sql_tool import SCHEMA_CONTEXT, run_sql_query

llm= ChatGroq(model="openai/gpt-oss-120b", temperature=0)

class CopilotState(TypedDict, total=False):
    question: str
    route: Literal["sql_only", "rag_only", "hybrid"]
    sql_query: str
    sql_rows: list[dict]
    sql_error: str
    rag_docs: list[dict]
    answer: str

def router_node(state: CopilotState) -> dict:
    prompt = (
        "Classify the user's security question into EXACTLY one label:\n"
        "- sql_only: asks for counts, top IPs, ports, protocols, traffic stats, or log lookups.\n"
        "- rag_only: asks how the attack works, MITRE techniques, or mitigation/defense playbooks.\n"
        "-hybrid: asks BOTH for log data/stats AND explanations or mitigation steps.\n\n"
        f"Question: {state["question"]}\n"
        "Respond with ONLY one word: sql_only, rag_only, or hybrid"
    )
    label= llm.invoke(prompt).content.strip().lower()
    if label not in ("sql_only", "rag_only", "hybrid"):
        label= "hybrid"
    return {"route": label} 

def sql_node(state: CopilotState)-> dict:
    prompt=(
        "Write a single PostgreSQL SELECT query to answer the users question the schema. \n"
        "Return ONLY raw SQL (no markdown fences, no explanation).\n"
        "Remember: attack_cat values are lowercase (e.g., 'dos', 'exploits', 'reconnaissance', 'normal').\n\n"
        f"{SCHEMA_CONTEXT}"
        f"Question: {state["question"]}"
    )
    raw_sql=llm.invoke(prompt).content.strip()

    try:
        safe_sql, rows= run_sql_query(raw_sql)
        return {"sql_query":raw_sql, "sql_rows":rows, "sql_error": ""}
    
    except Exception as e:
        return {"sql_query":raw_sql, "sql_rows":[], "sql_error":str(e)}

def rag_node(state: CopilotState):
    # For hybrid query, enrich the vector search with any attack Categories found by SQL
    extra_terms=[]
    for row in state.get("sql_rows", [])[:5]:
        if "attack_cat" in row and row['attack_cat'] not in ("normal", None):
            extra_terms.append(str(row["attack_cat"]))
    query = state["question"]
    if extra_terms:
        query = f"{query} {' '.join(sorted(set(extra_terms)))}"
    docs = search_mitre(query, top_k=4)
    return {"rag_docs": docs}

def synthesize_node(state: CopilotState)-> dict:
        
    sql_context= (
        f"SQL Query: {state.get('sql_query', 'N/A')}\n"
        f'Rows: {state.get("sql_rows", [])[:15]}\n'
        f"SQL Error: {state.get('sql_error','')}"
        if state.get("route") in ("sql_only", "hybrid")
        else "No SQL query is executed."
    )

    rag_context= (
        "\n\n".join(
            f"[{d['mitre_id']} | {d["doc_type"]}] {d['name']}:{d['description'][:600]}"
            for d in state.get("rag_docs", [])
        )
        if state.get('route') in ("rag_only", "hybrid")
        else "No MITRE docs retrieved."
    )
    prompt= (
        "You are an SecOps Copilot incident investigation assistant.\n"
        "Answer ONLY using provided SQL results and MITRE ATT&CK refrences.\n"
        "If citing a MITRE item include its ID (e.g., T1498 or M1037). Never invent numbers.\n\n"
        f"User Question: {state['question']}\n\n"
        f"---SQL EVEDENCE---\n{sql_context}\n\n"
        f"---MITRE ATT&CK REFRENCES---\n{rag_context}\n"            
    )
    answer=llm.invoke(prompt).content.strip()
    return {"answer": answer}

def choose_first_step(state: CopilotState)-> str:
    return 'rag' if state["route"]=="rag_only" else "sql"

def after_sql_step(state: CopilotState)-> str:
    return "rag" if state["route"]=='hybrid' else 'synthesize'

builder= StateGraph(CopilotState)
builder.add_node("router", router_node)
builder.add_node("sql",sql_node)
builder.add_node("rag",rag_node)
builder.add_node("synthesize",synthesize_node)

builder.add_edge(START,"router")
builder.add_conditional_edges("router", choose_first_step,{"sql":"sql","rag":"rag"})
builder.add_conditional_edges("sql", after_sql_step,{"rag":"rag","synthesize":"synthesize"})
builder.add_edge("rag","synthesize")
builder.add_edge("synthesize",END)

copilot_graph= builder.compile()