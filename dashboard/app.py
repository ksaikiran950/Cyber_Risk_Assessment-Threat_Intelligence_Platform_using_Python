import sys
from pathlib import Path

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
from dashboard.data_loader import load_scan_metadata

# -------------------------------------------------
# Page config
# -------------------------------------------------
st.set_page_config(
    page_title="Cyber Risk Assessment Dashboard",
    layout="wide",
)

# -------------------------------------------------
# 🔒 Hide Streamlit default UI (menu, header, footer)
# -------------------------------------------------
st.markdown("""
<style>
#MainMenu {visibility: hidden;}     /* three dots */
footer {visibility: hidden;}        /* footer */
header {visibility: hidden;}        /* top bar */
</style>
""", unsafe_allow_html=True)

# -------------------------------------------------
# Scan Type Badge (TOP)
# -------------------------------------------------
meta = load_scan_metadata()
scan_type = meta.get("scan_type", "Normal")

badge_color = {
    "Quick": "#3498db",
    "Normal": "#f1c40f",
    "Deep": "#e74c3c",
}.get(scan_type, "#95a5a6")

st.markdown(
    f"""
    <div style="margin-bottom:10px">
      <span style="
        background:{badge_color};
        color:#000;
        padding:6px 14px;
        border-radius:14px;
        font-weight:600">
        Scan Type: {scan_type}
      </span>
    </div>
    """,
    unsafe_allow_html=True,
)

# -------------------------------------------------
# Global Styles + Title
# -------------------------------------------------
st.markdown(
    """
    <style>
    .stApp { background:#0f1720; color:#e6eef6; }
    .section-title { font-size:20px; font-weight:600; margin-bottom:8px; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    "<h2 style='color:#fff;margin-bottom:10px'>Cyber Risk Assessment Dashboard</h2>",
    unsafe_allow_html=True,
)

# =================================================
# SIDEBAR
# =================================================

# ---------------- Navigation ----------------
st.sidebar.header("Navigation")

NAV_PAGES = {
    "🏠 Overview": "Home",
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

# ---------------- Filters ----------------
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
}

# =================================================
# PAGE ROUTER (LAST)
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
