
from fastapi import FastAPI

app = FastAPI(title="CRATIP Backend API")

@app.get("/nmap/results")
def nmap_results():
    return [
        {"host": "192.168.1.1", "port": 80, "service": "http", "version": "Apache 2.4"},
        {"host": "192.168.1.1", "port": 22, "service": "ssh", "version": "OpenSSH 7.4"}
    ]

@app.get("/openvas/vulnerabilities")
def openvas_vulns():
    return [
        {"host": "192.168.1.1", "vulnerability": "Apache Privilege Escalation",
         "severity": "HIGH", "cvss": 7.8}
    ]

@app.get("/risk/summary")
def risk_summary():
    return [
        {"host": "192.168.1.1", "total_vulns": 1, "risk_score": 78, "risk_level": "HIGH"}
    ]

@app.get("/threat/intel")
def threat_intel():
    return [
        {"ip": "192.168.1.1", "source": "Shodan", "threat_score": 65}
    ]
