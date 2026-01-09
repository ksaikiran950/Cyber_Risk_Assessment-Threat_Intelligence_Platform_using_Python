import subprocess
import xml.etree.ElementTree as ET
from typing import List, Dict

from .utils import log, NMAP_ARGUMENTS


# =================================================
# EXISTING FUNCTION (UNCHANGED)
# =================================================
def scan_target(target: str) -> dict:
    """
    Runs Nmap scan for a single target and returns parsed results.
    EXISTING LOGIC – DO NOT MODIFY.
    """
    log(f"Starting Nmap scan for {target}", "INFO")

    command = [
        "nmap",
        "-sV",
        "--script", "vuln",
        "-oX", "-",
        target
    ]

    try:
        xml_output = subprocess.check_output(
            command,
            stderr=subprocess.DEVNULL,
            text=True
        )
    except Exception as e:
        log(f"Nmap execution failed: {e}", "ERROR")
        raise RuntimeError("Nmap scan failed")

    return _parse_nmap_xml(xml_output)


# =================================================
# EXISTING PARSER (UNCHANGED)
# =================================================
def _parse_nmap_xml(xml_data: str) -> dict:
    """
    Parses Nmap XML output.
    EXISTING LOGIC – DO NOT MODIFY.
    """
    root = ET.fromstring(xml_data)
    hosts = {}

    for host in root.findall("host"):
        address = host.find("address").attrib.get("addr")
        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.attrib.get("name") if hostname_el is not None else ""

        services = []

        for port in host.findall(".//port"):
            state = port.find("state").attrib.get("state")
            service_el = port.find("service")

            service_data = {
                "port": int(port.attrib["portid"]),
                "protocol": port.attrib["protocol"],
                "state": state,
                "service": service_el.attrib.get("name", "") if service_el is not None else "",
                "product": service_el.attrib.get("product", "") if service_el is not None else "",
                "version": service_el.attrib.get("version", "") if service_el is not None else "",
                "vulnerabilities": []
            }

            for script in port.findall("script"):
                if "vuln" in script.attrib.get("id", ""):
                    service_data["vulnerabilities"].append({
                        "script": script.attrib.get("id"),
                        "output": script.attrib.get("output", "")
                    })

            services.append(service_data)

        hosts[address] = {
            "hostname": hostname,
            "state": "up",
            "services": services
        }

    return hosts


# =================================================
# NEW WRAPPER FUNCTION (ADDED – SAFE)
# =================================================
def run_nmap_scan(
    targets: List[str],
    ports: str | None = None,
    scan_profile: str = "Normal"
) -> List[Dict]:
    """
    Wrapper function for backend orchestration.

    - Accepts multiple targets
    - Calls existing scan_target() internally
    - Aggregates results
    - DOES NOT change existing scan logic
    """

    log(
        f"Running Nmap scan | Profile={scan_profile} | Ports={ports}",
        "INFO"
    )

    all_results = []

    for target in targets:
        try:
            result = scan_target(target)
            all_results.append({
                "target": target,
                "scan_profile": scan_profile,
                "data": result
            })
        except Exception as e:
            log(f"Scan failed for {target}: {e}", "ERROR")
            all_results.append({
                "target": target,
                "error": str(e)
            })

    return all_results
