import streamlit as st
import requests
import pandas as pd

API = "http://localhost:8000"

@st.cache_data(ttl=120)
def load(endpoint):
    r = requests.get(API + endpoint, timeout=10)
    r.raise_for_status()
    return pd.DataFrame(r.json())

@st.cache_data(ttl=60)
def load_scan_metadata():
    try:
        r = requests.get(API + "/scan/metadata")
        return r.json()
    except Exception:
        return {"scan_type": "Normal"}
