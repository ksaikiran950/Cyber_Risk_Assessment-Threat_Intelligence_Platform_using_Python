from fastapi import FastAPI, HTTPException
from backend.database import init_db, get_connection
from datetime import datetime
import subprocess
import xmltodict
import random
from typing import Dict, Any, List

app = FastAPI(title="CRATIP Backend API")


@app.on_event("startup")
def startup():
    init_db()


# Simple in-memory audit log (no auth required)
AUDIT_LOG: List[Dict[str, Any]] = []


@app.post("/audit/log")
def audit_log(entry: Dict[str, Any]):
    AUDIT_LOG.append({"time": datetime.utcnow().isoformat(), **entry})
    return {"status": "ok"}


@app.get("/scan/metadata")
def scan_metadata(scan_type: str = "Normal"):
    return {"scan_type": scan_type, "timestamp": datetime.utcnow().isoformat(), "engine": "CRATIP Dynamic Scanner"}


def _simulate_nmap(target: str, ports: str | None = None):
    hosts = []
    sample_hosts = ["scanme.nmap.org", "192.168.1.10", "192.168.1.20"]
    for i, h in enumerate(sample_hosts):
        hosts.append({"host": h, "port": 80 + i, "service": "http"})
    return hosts


@app.post("/scan/start")
def scan_start(payload: Dict[str, Any]):
    stype = payload.get("type", "nmap")
    target = payload.get("target")
    ports = payload.get("ports")
    scan_type = payload.get("scan_type", "Normal")

    if stype == "nmap":
        results = _simulate_nmap(target or "scanme.nmap.org", ports)
        return {"type": "nmap", "results": results}
    else:
        count = {"Quick": 1, "Normal": 3, "High": 6}.get(scan_type, 3)
        severities = ["Low", "Medium", "High", "Critical"]
        vulns = [{"host": f"192.168.1.{i+1}", "severity": random.choice(severities), "cvss": round(random.uniform(4, 9), 1)} for i in range(count)]
        return {"type": "openvas", "results": vulns}


@app.get("/nmap/results")
def nmap_results():
    return _simulate_nmap("scanme.nmap.org")


@app.get("/openvas/vulnerabilities")
def openvas(scan_type: str = "Normal"):
    count = {"Quick": 1, "Normal": 3, "High": 6}.get(scan_type, 3)
    severities = ["Low", "Medium", "High", "Critical"]
    return [{"host": f"192.168.1.{i+1}", "severity": random.choice(severities), "cvss": round(random.uniform(4, 9), 1)} for i in range(count)]


@app.get("/risk/summary")
def risk_summary():
    vulns = random.randint(5, 20)
    critical = random.randint(0, 3)
    ports = random.randint(5, 15)
    score = min((critical * 5 + vulns * 2 + ports) * 2, 100)
    level = "HIGH" if score > 70 else "MEDIUM" if score > 40 else "LOW"
    return {"risk_score": int(score), "risk_level": level}


@app.get("/threat/intel")
def threat_intel():
    return [{"ip": "8.8.8.8", "source": "Shodan", "risk": "Low"}, {"ip": "1.1.1.1", "source": "VirusTotal", "risk": "Medium"}]


@app.get("/compliance/report")
def compliance():
    return {"ISO27001": "FAIL", "NIST": "PARTIAL", "SOC2": "FAIL"}


@app.get("/scan/history")
def scan_history(scan_type: str = "Normal"):
    return []


