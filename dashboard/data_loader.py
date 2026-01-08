import streamlit as st
import requests
import pandas as pd

API = "http://localhost:8000"

def auth_headers():
    token = st.session_state.get("token")
    if token:
        return {"Authorization": f"Bearer {token}"}
    return {}

@st.cache_data(show_spinner=False)
def load(endpoint, scan_type="Normal"):
    try:
        # allow using in-memory last scan results if available (from Streamlit session)
        if endpoint == "/nmap/results" and "last_scan_results" in st.session_state:
            data = st.session_state.get("last_scan_results", [])
            if isinstance(data, list):
                return pd.DataFrame(data)
            return pd.DataFrame([data])

        r = requests.get(
            API + endpoint,
            params={"scan_type": scan_type},
            headers=auth_headers(),
            timeout=10,
        )
        r.raise_for_status()
        data = r.json()

        if isinstance(data, list):
            return pd.DataFrame(data)
        return pd.DataFrame([data])

    except Exception as e:
        st.error(f"API error: {e}")
        return pd.DataFrame()

@st.cache_data(ttl=60)
def load_scan_metadata(scan_type="Normal"):
    try:
        r = requests.get(
            API + "/scan/metadata",
            params={"scan_type": scan_type},
            headers=auth_headers(),
            timeout=5,
        )
        return r.json()
    except Exception:
        return {"scan_type": scan_type}
