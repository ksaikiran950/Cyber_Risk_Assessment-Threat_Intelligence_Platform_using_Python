from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any
from pathlib import Path
import sys
from datetime import datetime

# =================================================
# PATH SETUP – ACCESS LAYER 1
# =================================================
BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.append(str(BASE_DIR))

# =================================================
# INTERNAL IMPORTS
# =================================================
from layer1_scanning_engine.scanner import run_nmap_scan
from database import (
    init_db,
    save_scan,
    get_latest_scan,
    get_scan_metadata,
    log_audit
)

# =================================================
# FASTAPI APP
# =================================================
app = FastAPI(title="CRATIP Backend API")

# =================================================
# STARTUP
# =================================================
# @app.on_event("startup")
# def startup():
#     init_db()
@app.on_event("startup")
def startup():
    try:
        init_db()
    except Exception as e:
        print("DB init failed:", e)


# =================================================
# REQUEST MODELS
# =================================================
class ScanRequest(BaseModel):
    targets: List[str]
    ports: str | None = None
    scan_profile: str = "Normal"

# =================================================
# HEALTH CHECK
# =================================================
@app.get("/health")
def health():
    return {"status": "ok"}

# =================================================
# SCAN METADATA (USED BY DASHBOARD HEADER)
# =================================================
@app.get("/scan/metadata")
def scan_metadata():
    meta = get_scan_metadata()
    return {
        "scan_type": meta.get("scan_type", "Nmap"),
        "timestamp": meta.get("created_at"),
        "engine": "CRATIP Nmap Scanner"
    }

# =================================================
# 1️⃣ START SCAN – REAL LAYER 1 EXECUTION
# =================================================
@app.post("/scan/start")
def scan_start(payload: ScanRequest):
    if not payload.targets:
        raise HTTPException(status_code=400, detail="No targets provided")

    # Run Layer 1 scan
    results = run_nmap_scan(
        targets=payload.targets,
        ports=payload.ports,
        scan_profile=payload.scan_profile
    )

    # Persist results
    for item in results:
        save_scan(
            scan_type="nmap",
            target=item.get("target"),
            ports=payload.ports,
            results=item
        )

    # Audit log
    log_audit({
        "timestamp": datetime.utcnow().isoformat(),
        "username": "dashboard-user",
        "action": "SCAN_EXECUTED",
        "details": {
            "targets": payload.targets,
            "profile": payload.scan_profile
        }
    })

    return {
        "status": "completed",
        "targets_scanned": len(results)
    }

# =================================================
# 2️⃣ FETCH RAW SCAN RESULTS (NMAP TAB)
# =================================================
def flatten_nmap_results(results):
    rows = []
    for scan in results:
        target = scan.get("target")
        for ip, host in scan.get("data", {}).items():
            for svc in host.get("services", []):
                rows.append({
                    "target": target,
                    "host": ip,
                    "port": svc.get("port"),
                    "service": svc.get("service"),
                    "state": svc.get("state"),
                    "product": svc.get("product"),
                })
    return rows

@app.get("/nmap/results")
def nmap_results():
    """
    Alias for dashboard compatibility
    """
    return flatten_nmap_results(get_latest_scan())


@app.get("/scan/results")
def scan_results() -> List[Dict[str, Any]]:
    return get_latest_scan()


# =================================================
# 3️⃣ RISK SUMMARY (LAYER 3 VIEW)
# =================================================
@app.get("/risk/summary")
def risk_summary():
    results = get_latest_scan()

    summary = {
        "total_assets": len(results),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for result in results:
        for _, host in result.get("data", {}).items():
            for svc in host.get("services", []):
                port = svc.get("port")
                if port in (22, 3389):
                    summary["high"] += 1
                elif port in (80, 443):
                    summary["medium"] += 1
                else:
                    summary["low"] += 1

    return summary

# =================================================
# 4️⃣ THREAT INTELLIGENCE (LAYER 2 VIEW)
# =================================================
@app.get("/threat/intel")
def threat_intel():
    results = get_latest_scan()
    intel = []

    for result in results:
        for ip, host in result.get("data", {}).items():
            for svc in host.get("services", []):
                intel.append({
                    "ip": ip,
                    "port": svc.get("port"),
                    "service": svc.get("service"),
                    "threat_level": "High" if svc.get("port") in (22, 3389) else "Medium",
                    "source": "Threat Intel API"
                })

    return intel

# =================================================
# 5️⃣ AUDIT-READY REPORT (REPORTS TAB)
# =================================================
@app.get("/reports/latest")
def reports_latest():
    meta = get_scan_metadata()
    risk = risk_summary()

    return {
        "scan_id": meta.get("id"),
        "scan_type": meta.get("scan_type"),
        "scan_time": meta.get("created_at"),
        "summary": risk,
        "recommendations": [
            "Restrict SSH and RDP access",
            "Close unused ports",
            "Apply latest security patches"
        ]
    }
