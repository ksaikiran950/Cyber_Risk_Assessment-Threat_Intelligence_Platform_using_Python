import sys
from pathlib import Path
import json
import requests
from io import BytesIO
from datetime import datetime
import ipaddress

import pandas as pd
import streamlit as st

# ================================
# Session State Initialization
# ================================
if "scan_filter" not in st.session_state:
    st.session_state.scan_filter = "All"

if "scan_results" not in st.session_state:
    st.session_state.scan_results = []

if "selected_host" not in st.session_state:
    st.session_state.selected_host = None

if "theme_mode" not in st.session_state:
    st.session_state.theme_mode = "Dark"


# =================================================
# PROJECT PATH SETUP
# =================================================
project_root = Path(__file__).resolve().parents[1]
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

# =================================================
# INTERNAL IMPORTS
# =================================================
from dashboard.data_loader import load_scan_metadata
from dashboard._pages import (
    home,
    nmap,
    vulnerability_insights,
    threat_summary,
    threat_intel,
    risk_analysis,
    ai_analyst,
)


API = "http://127.0.0.1:8000"


# =================================================
# PAGE CONFIG
# =================================================
st.set_page_config(
    page_title="Cyber Risk Assessment Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# =================================================
# BACKEND HEALTH CHECK
# =================================================
@st.cache_data(ttl=30)
def backend_health():
    try:
        return requests.get(f"{API}/scan/metadata", timeout=3).ok
    except Exception:
        return False

if not backend_health():
    st.sidebar.error("🚫 Backend API not reachable")

# =================================================
# SHODAN SEARCH UTILS
# =================================================
def search_shodan(data, ip=None, port=None, cidr=None, asn=None, org=None):
    results = data or []

    if ip:
        results = [r for r in results if r.get("ip") == ip]

    if port:
        try:
            p = int(port)
            results = [r for r in results if p in r.get("ports", [])]
        except ValueError:
            return []

    if cidr:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            results = [
                r for r in results
                if "ip" in r and ipaddress.ip_address(r["ip"]) in net
            ]
        except ValueError:
            pass

    if asn:
        results = [r for r in results if asn.lower() in str(r.get("asn", "")).lower()]

    if org:
        results = [r for r in results if org.lower() in str(r.get("org", "")).lower()]

    return results

# =================================================
# THEME MANAGEMENT (FROM FILE 2)
# =================================================
with st.sidebar:
    st.markdown("## 🌗 Mode")
    theme_mode = st.radio(
        label="Theme Mode", 
        options=["🌙 Dark", "☀️ Light"], 
        index=0)

st.session_state.theme_mode = theme_mode
is_dark = "Dark" in theme_mode

if is_dark:
    bg_color = "#000000"
    panel_bg = "#0f0f0f"
    card_bg = "#121212"
    text_color = "#e0e0e0"
    accent_color = "#00f2ff"
    chart_theme = "plotly_dark"
    secondary_text = "#a0a0a0"
else:
    bg_color = "#f0f2f6"
    panel_bg = "#fafafa"
    card_bg = "#ffffff"
    text_color = "#1f1f1f"
    accent_color = "#0068c9"
    chart_theme = "plotly_white"
    secondary_text = "#555555"

st.session_state.plotly_template = chart_theme

st.markdown(f"""
<style>
.stApp {{
    background-color: {bg_color};
    color: {text_color};
}}
section[data-testid="stSidebar"] {{
    background-color: {panel_bg};
    border-right: 1px solid {'#333' if 'Dark' in theme_mode else '#ddd'};
}}
div.stContainer {{
    background-color: {card_bg};
    border-radius: 12px;
    padding: 18px;
    border: 1px solid {'#333' if 'Dark' in theme_mode else '#ddd'};
}}
h1, h2, h3 {{
    color: {accent_color} !important;
}}
p, span, label {{
    color: {text_color};
}}
div[data-testid="stMetricValue"] {{
    color: {accent_color} !important;
    font-size: 32px !important;
    font-weight: 700 !important;
}}
div[data-testid="stMetricLabel"] {{
    color: {secondary_text} !important;
}}
button[data-baseweb="tab"] div p {{
    color: {secondary_text} !important;
    font-size: 16px;
    font-weight: 600;
}}
button[data-baseweb="tab"][aria-selected="true"] div p {{
    color: {accent_color} !important;
}}
button[data-baseweb="tab"][aria-selected="true"] {{
    border-bottom: 3px solid {accent_color} !important;
}}
div.stButton > button {{
    background-color: {card_bg};
    color: {accent_color};
    border: 1px solid {accent_color};
    border-radius: 8px;
    font-weight: bold;
}}
div.stButton > button:hover {{
    background-color: {accent_color};
    color: {'#000' if 'Dark' in theme_mode else '#fff'};
}}
</style>
""", unsafe_allow_html=True)

# =================================================
# SIDEBAR — FULLY WORKING SCAN INPUTS
# =================================================
st.sidebar.markdown("## 🧪 Scan Inputs")

# -------- Core Inputs --------
target_input = st.sidebar.text_area(
    "Target (IP / Host / CIDR)",
    placeholder="192.168.1.1\nexample.com\n10.0.0.0/24"
)

ports_input = st.sidebar.text_input(
    "Ports (comma or range)",
    placeholder="22,80,443 or 1-1000"
)

# -------- File Upload --------
uploaded_file = st.sidebar.file_uploader(
    "Upload targets file (optional)",
    type=["txt"]
)

targets = []

if target_input:
    targets.extend([t.strip() for t in target_input.splitlines() if t.strip()])

if uploaded_file:
    file_targets = uploaded_file.read().decode("utf-8").splitlines()
    targets.extend([t.strip() for t in file_targets if t.strip()])

# -------- Advanced Filters --------
st.sidebar.markdown("### Advanced Filters")

cidr_query = st.sidebar.text_input(
    "CIDR (e.g. 192.168.1.0/24)"
)
asn_query = st.sidebar.text_input(
    "ASN (e.g. AS15169)"
)
org_query = st.sidebar.text_input(
    "Organization (e.g. Google)"
)

# -------- Scan Profile --------
st.sidebar.markdown("### 🎯 Scan Profile")

scan_profile = st.sidebar.selectbox(
    "Scan Profile",
    ["Quick", "Normal", "High"],
    index=1
)

# =================================================
# RUN SCAN (FULL AUTOMATION TRIGGER)
# =================================================
if st.sidebar.button("🚀 Run Scan"):
    if not targets:
        st.sidebar.error("Please provide at least one target")
    else:
        payload = {
            "targets": targets,
            "ports": ports_input or None,
            "scan_profile": scan_profile,
            "scan_type": nmap,
            # "filters": {
            #     "cidr": cidr_query,
            #     "asn": asn_query,
            #     "organization": org_query
            }
    

        try:
            r = requests.post(
                f"{API}/scan/start",
                json=payload,
                timeout=120
            )

            if r.ok:
                st.sidebar.success("✅ Scan started successfully")
            else:
                st.sidebar.error(f"❌ Scan failed ({r.status_code})")

        except Exception as e:
            st.sidebar.error(f"Backend error: {e}")

# =================================================
# SCAN METADATA STATE
# =================================================
if "scan_type" not in st.session_state:
    meta = load_scan_metadata()
    st.session_state.scan_type = meta.get("scan_type", "Normal")

# =================================================
# HEADER
# =================================================
st.markdown("## 🛡 Cyber Risk Assessment Dashboard")
st.markdown(
    f"**Scan Profile:** `{st.session_state.scan_filter}` &nbsp;&nbsp; "
    f"🕒 {datetime.now().strftime('%H:%M:%S')}"
)

# =================================================
# MAIN TABS
# =================================================
tabs = [
    "🏠 Overview",
    "🛰️ Nmap",
    "🐞 Vulnerability Insights",
    "⚠️ Threat Summary",
    "🌍 Threat Intel",
    "📊 Risk Analysis",
    "🧠 AI Analyst",
    "📜 Reports",
]

tab_objs = st.tabs(tabs)

# =================================================
# TAB IMPLEMENTATIONS
# =================================================
with tab_objs[0]:
    home.run()

with tab_objs[1]:
    nmap.run()

with tab_objs[2]:
    vulnerability_insights.run()

with tab_objs[3]:
    threat_summary.run()

with tab_objs[4]:
    threat_intel.run()

with tab_objs[5]:
    risk_analysis.run()

with tab_objs[6]:
    ai_analyst.run()

with tab_objs[7]:
    try:
        r = requests.get(f"{API}/reports/latest", timeout=5)
        if r.ok:
            st.dataframe(pd.DataFrame(r.json()))
        else:
            st.info("No reports available")
    except Exception:
        st.info("Report service unavailable")