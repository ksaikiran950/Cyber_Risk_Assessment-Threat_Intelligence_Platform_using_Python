import sys
from pathlib import Path
import pandas as pd
import json
# import numpy as np

# -------------------------------------------------
# Ensure project root is on sys.path FIRST
# -------------------------------------------------
project_root = Path(__file__).resolve().parents[1]
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

# -------------------------------------------------
# Imports AFTER sys.path fix
# -------------------------------------------------
import streamlit as st
from dashboard._pages import (
    home,
    threat_summary,
    vulnerability_insights,
    risk_analysis,
    threat_intel,
)
from dashboard.data_loader import (load_scan_metadata,get_shodan_data)

# -------------------------------------------------
# Page config (STATIC – cannot change at runtime)
# -------------------------------------------------
st.set_page_config(
    page_title="Cyber Risk Assessment Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# =================================================
# THEME STATE
# =================================================
if "theme" not in st.session_state:
    st.session_state.theme = "dark"

# =================================================
# THEME STYLES
# =================================================
def apply_theme(theme):
    if theme == "dark":
        st.markdown(
            """
            <style>
            .stApp {
                background-color: #0f1720;
                color: #e6eef6;
            }
            h1, h2, h3, h4, h5 {
                color: #ffffff;
            }
            .section-title {
                font-size: 20px;
                font-weight: 600;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <style>
            .stApp {
                background-color: #f8f9fa;
                color: #1f2937;
            }
            h1, h2, h3, h4, h5 {
                color: #111827;
            }
            .section-title {
                font-size: 20px;
                font-weight: 600;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )

# Apply theme
apply_theme(st.session_state.theme)

# =================================================
# SIDEBAR – APPEARANCE
# =================================================
st.sidebar.header("Appearance")

if st.sidebar.toggle("🌗 Dark / Light Mode", value=(st.session_state.theme == "light")):
    st.session_state.theme = "light"
else:
    st.session_state.theme = "dark"

st.sidebar.markdown("---")

# =================================================
# SCAN TYPE BADGE (TOP)
# =================================================

# =================================================
# SCAN TYPE STATE (GLOBAL)
# =================================================
if "scan_type" not in st.session_state:
    meta = load_scan_metadata()
    st.session_state.scan_type = meta.get("scan_type", "Normal")


# =================================================
# SCAN TYPE BADGE (DYNAMIC)
# =================================================
scan_type = st.session_state.scan_type

badge_color = {
    "Quick": "#3498db",    # Blue
    "Normal": "#f1c40f",   # Yellow
    "Deep": "#e74c3c",     # Red
}.get(scan_type, "#95a5a6")

st.markdown(
    f"""
    <div style="margin-bottom:12px">
      <span style="
        background:{badge_color};
        color:#000;
        padding:6px 16px;
        border-radius:16px;
        font-weight:600;
        font-size:14px;">
        Scan Type: {scan_type}
      </span>
    </div>
    """,
    unsafe_allow_html=True,
)











# meta = load_scan_metadata()
# scan_type = meta.get("scan_type", "Normal")

# badge_color = {
#     "Quick": "#3498db",
#     "Normal": "#f1c40f",
#     "Deep": "#e74c3c",
# }.get(scan_type, "#95a5a6")

# st.markdown(
#     f"""
#     <div style="margin-bottom:10px">
#       <span style="
#         background:{badge_color};
#         color:#000;
#         padding:6px 14px;
#         border-radius:14px;
#         font-weight:600">
#         Scan Type: {scan_type}
#       </span>
#     </div>
#     """,
#     unsafe_allow_html=True,
# )

# =================================================
# TITLE
# =================================================
st.markdown(
    "<h2 style='margin-bottom:10px'>Cyber Risk Assessment Dashboard</h2>",
    unsafe_allow_html=True,
)

# =================================================
# SIDEBAR – NAVIGATION
# =================================================
st.sidebar.header("Navigation")

NAV_PAGES = {
    "🏠 Overview": "Overview",
    "📊 Threat Summary": "Threat Summary",
    "🛡 Vulnerability Insights": "Vulnerability Insights",
    "📈 Risk Analysis": "Risk Analysis",
    "🌍 Threat Intelligence": "Threat Intelligence",
}

page_label = st.sidebar.radio(
    "Go to",
    list(NAV_PAGES.keys()),
    index=0,
)

page = NAV_PAGES[page_label]

st.sidebar.markdown("---")
#===================================================================================
# --- TOP INPUT / SEARCH SECTION ---
st.markdown("### 🔎 Quick Search")

# Cache shodan data once for searches and tables
shodan_master = get_shodan_data()

if shodan_master:
    st.success(f"Loaded {len(shodan_master)} Shodan records")
ip_query = st.text_input("IP Address (e.g. 192.0.2.1)")
port_query = st.text_input("Port Number (e.g. 22)")
uploaded = st.file_uploader("Upload JSON file to search (optional)", type=['json'])

def search_shodan(data, ip=None, port=None):
    if not data:
        return []

    results = data

    if ip:
        results = [r for r in results if r.get("ip") == ip]

    if port:
        try:
            p = int(port)
            results = [r for r in results if p in r.get("ports", [])]
        except ValueError:
            return []

    return results





# def search_shodan(data, ip=None, port=None):
#     if not data:
#         return []
#     results = data
#     if ip:
#         results = [r for r in results if r.get('ip') == ip]
#     if port:
#         try:
#             p = int(port)
#             results = [r for r in results if r.get('port') == p]
#         except ValueError:
#             results = []
#     return results

search_clicked = st.button("Search")

if search_clicked:
    # Search uploaded file (if present) for simple matches
    uploaded_matches = None
    if uploaded is not None:
        try:
            uploaded_json = json.load(uploaded)
            uploaded_text = json.dumps(uploaded_json)
            uploaded_matches = []
            if ip_query and ip_query in uploaded_text:
                uploaded_matches.append(f"IP {ip_query} found in uploaded file")
            if port_query and port_query in uploaded_text:
                uploaded_matches.append(f"Port {port_query} found in uploaded file")
        except Exception as e:
            st.warning(f"Uploaded file could not be parsed: {e}")

    filtered = search_shodan(shodan_master, ip=ip_query.strip() or None, port=port_query.strip() or None)
    st.subheader("Search Results")
    if filtered:
        st.dataframe(pd.DataFrame(filtered), use_container_width=True)
    else:
        st.info("No matches found in Shodan dataset for that query.")

    if uploaded is not None:
        if uploaded_matches:
            for m in uploaded_matches:
                st.success(m)
        else:
            st.info("No matches found in uploaded file.")
# ===============================================================================
# =================================================
# SIDEBAR – SCAN CONFIGURATION
# =================================================
st.sidebar.header("Scan Configuration")

scan_options = ["Quick", "Normal", "Deep"]

selected_scan = st.sidebar.radio(
    "Scan Type",
    options=scan_options,
    index=scan_options.index(st.session_state.scan_type)
)

# Update session state
st.session_state.scan_type = selected_scan

st.sidebar.markdown("---")



# =================================================
# SIDEBAR – FILTERS
# =================================================
st.sidebar.header("Filters")

with st.sidebar.form("filter_form"):

    date_range = st.date_input(
        "Date range",
        value=[]
    )

    severity = st.multiselect(
        "Severity",
        options=["Critical", "High", "Medium", "Low"],
        default=[]
    )

    host = st.text_input("Host (optional)")

    st.form_submit_button("Apply")

st.sidebar.markdown("---")

if st.sidebar.button("🔄 Reset Filters"):
    st.session_state.clear()
    st.rerun()

filters = {
    "date_range": date_range,
    "severity": severity,
    "host": host,
    "scan_type":st.session_state.scan_type,
}

# =================================================
# PAGE ROUTER
# =================================================
if page == "Home":
    home.run(filters)
elif page == "Threat Summary":
    threat_summary.run(filters)
elif page == "Vulnerability Insights":
    vulnerability_insights.run(filters)
elif page == "Risk Analysis":
    risk_analysis.run(filters)
elif page == "Threat Intelligence":
    threat_intel.run(filters)
