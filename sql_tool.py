import os
import re
import psycopg
from dotenv import load_dotenv

load_dotenv()
DB_URL=os.getenv("DB_URL","postgresql://secops:secops_password@localhost:5432/secops_db")

SCHEMA_CONTEXT="""
Table: attack_logs
Columns:
- id(BIGINT)
- srcip (TEXT): source IP address
- sport (TEXT): source port
- dstip (TEXT): destination IP address
- dsport (TEXT): destination port
- proto (TEXT): protocol (e.g. tcp, udp, unas, arp)
- state (TEXT): connection state
- service (TEXT): network service (e.g. http, dns, ftp,ssh, unknown)
- dur (REAL): flow duration
- sbytes (BIGINT): source-to-destination bytes
- dbytes (BIGINT): destination-to-source bytes
- spkts (INTEGER): source packets
- dpkts (INTEGER): destination packets
- event_time (TIMESTAMPZ): flow timestamp
- attack_cat (TEXT): lowercase catogery ('normal', 'generic', 'exploits', 'fuzzers', 'dos', 'reconnaissance', 'analysis', 'backdoor', 'shellcode', 'worms')
- label (INTEGER): 0 = normal, 1 = attack
- severity (TEXT): 'None', 'Low', 'Medium', 'High', 'Critical'
"""

FORBIDDEN = re.compile(
    r"\b(DROP|DELETE|INSERT|ALTER|UPDATE|TRUNCATE|CREATE|GRANT|REVOKE|COPY|EXECUTE)\b",
    re.IGNORECASE
)

def validate_sql(sql:str)->str:
    cleaned=sql.strip().rstrip(";").strip()
    if cleaned.startswith("```"):
        cleaned= re.sub(r"^```(?:sql)?\s*|\s*```$", "", cleaned, flags= re.IGNORECASE).strip()

    if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
        raise ValueError("Only SELECT/WITH read-only queries are allowed.")
    if FORBIDDEN.search(cleaned):
        raise ValueError("Query contains forbidden write/DDL keywords.")
    if ";" in cleaned:
        raise ValueError("Multiple SQL statements are not allowed.")
    if not re.search(r"\bLIMIT\b", cleaned, re.IGNORECASE):
        cleaned += " LIMIT 20"
    return cleaned

def run_sql_query(raw_sql: str) -> tuple[str, list[dict]]:
    safe_sql=validate_sql(raw_sql)
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SET statement_timeout= 5000;")
            cur.execute(safe_sql)
            cols= [desc.name for desc in cur.description]
            rows= [dict(zip(cols, row)) for row in cur.fetchall()]
    return safe_sql, rows