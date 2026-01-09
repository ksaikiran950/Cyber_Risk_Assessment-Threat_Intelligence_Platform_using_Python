import requests
import pandas as pd
import streamlit as st
from typing import Any, Dict, List, Optional

# =================================================
# BACKEND API BASE URL
# =================================================
API = "http://127.0.0.1:8000"


# =================================================
# GENERIC JSON FETCHER
# =================================================
def fetch_json(endpoint: str) -> Optional[Any]:
    """
    Fetch raw JSON data from backend.
    Used by all dashboard pages.
    """
    try:
        r = requests.get(f"{API}{endpoint}", timeout=10)
        if r.ok:
            return r.json()
    except Exception as e:
        st.error(f"API error ({endpoint}): {e}")
    return None


# =================================================
# GENERIC DATAFRAME FETCHER
# =================================================
def fetch_df(endpoint: str) -> pd.DataFrame:
    """
    Fetch backend endpoint and return as DataFrame.
    """
    data = fetch_json(endpoint)

    if isinstance(data, list):
        return pd.DataFrame(data)

    if isinstance(data, dict):
        # common API pattern: {"data": [...]}
        if "data" in data and isinstance(data["data"], list):
            return pd.DataFrame(data["data"])
        return pd.DataFrame([data])

    return pd.DataFrame()


# =================================================
# SCAN METADATA (USED BY HEADER / SUMMARY)
# =================================================
@st.cache_data(show_spinner=False)
def load_scan_metadata(endpoint: str = "/scan/metadata") -> Dict[str, Any]:
    """
    Load scan metadata (JSON only).
    """
    data = fetch_json(endpoint)
    return data if isinstance(data, dict) else {}


# =================================================
# MAIN UI LOADER (ALWAYS RETURNS DATAFRAME)
# =================================================
def load(endpoint: str = "/nmap/results") -> pd.DataFrame:
    """
    UI-safe loader.
    ALWAYS returns a Pandas DataFrame.
    """
    return fetch_df(endpoint)


# =================================================
# CONVENIENCE LOADERS (OPTIONAL)
# =================================================
def load_scan_results() -> pd.DataFrame:
    """
    Fetch latest raw scan results as DataFrame.
    """
    return fetch_df("/scan/results")


def load_risk_summary() -> Dict[str, Any]:
    """
    Fetch aggregated risk summary (JSON).
    """
    data = fetch_json("/risk/summary")
    return data if isinstance(data, dict) else {}


def load_threat_intel() -> pd.DataFrame:
    """
    Fetch threat intelligence data as DataFrame.
    """
    return fetch_df("/threat/intel")


def load_latest_report() -> Dict[str, Any]:
    """
    Fetch latest audit-ready report.
    """
    data = fetch_json("/reports/latest")
    return data if isinstance(data, dict) else {}
