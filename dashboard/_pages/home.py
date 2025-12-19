import streamlit as st
import plotly.express as px
import pandas as pd
from dashboard.data_loader import load
from dashboard.utils.pdf_export import generate_executive_pdf
import tempfile
import os

# =================================================
# 🎨 GLOBAL STYLES (LABEL + BUTTON)
# =================================================
st.markdown("""
<style>
/* Input label color */
label[data-testid="stWidgetLabel"] > div {
    color: #ffffff !important;
    font-weight: 600;
}

/* Button style */
div.stButton > button {
    background-color: #2563eb;
    color: white;
    font-weight: 600;
    padding: 0.6rem 1.4rem;
    border-radius: 8px;
    border: none;
}
div.stButton > button:hover {
    background-color: #1d4ed8;
    color: white;
}
</style>
""", unsafe_allow_html=True)


def run(filters=None):
    filters = filters or {}

    # =================================================
    # PAGE TITLE
    # =================================================
    st.markdown("<div class='section-title'>Home</div>", unsafe_allow_html=True)

    # =================================================
    # 🔹 USER INPUT (TARGET IP)
    # =================================================
    target_ip = st.text_input(
        "Enter Target IP Address",
        placeholder="e.g. 8.8.8.8 or 192.168.1.1"
    )

    scan_clicked = st.button("🚀 Start Scan")

    if not scan_clicked:
        st.info("Enter an IP address and click **Start Scan** to begin analysis.")
        return

    if not target_ip:
        st.error("Please enter a valid IP address.")
        return

    st.success(f"Analyzing target: {target_ip}")

    # =================================================
    # 🔹 LOAD DATA FROM BACKEND (IP → BACKEND)
    # =================================================
    try:
        nmap = load(f"/nmap/results?ip={target_ip}")
        vulns = load(f"/openvas/vulnerabilities?ip={target_ip}")
        risk = load(f"/risk/summary?ip={target_ip}")
    except Exception:
        st.warning("Backend service not available. Showing empty/sample data.")
        nmap = vulns = risk = None

    # =================================================
    # 🔹 DEFAULT VALUES
    # =================================================
    total_hosts = 0
    total_vulns = 0
    threat_score = 0
    risk_level = "Unknown"

    # =================================================
    # 🔹 COMPUTE METRICS
    # =================================================
    if nmap is not None and not nmap.empty:
        if "host" in nmap.columns:
            total_hosts = int(nmap["host"].nunique())
        else:
            total_hosts = len(nmap)

    if vulns is not None and not vulns.empty:
        total_vulns = len(vulns)

    if risk is not None and not risk.empty:
        if "risk_score" in risk.columns:
            threat_score = int(risk["risk_score"].iloc[0])
        if "risk_level" in risk.columns:
            risk_level = str(risk["risk_level"].iloc[0])

    # =================================================
    # 🔹 KPI CARDS
    # =================================================
    c1, c2, c3 = st.columns(3)
    c1.metric("Total Hosts", total_hosts)
    c2.metric("Total Vulnerabilities", total_vulns)
    c3.metric("Threat Score", threat_score)

    st.markdown("---")

    # =================================================
    # 🔹 SEVERITY DISTRIBUTION
    # =================================================
    if vulns is not None and not vulns.empty and "severity" in vulns.columns:
        sev = (
            vulns["severity"]
            .astype(str)
            .str.title()
            .value_counts()
            .reindex(["Critical", "High", "Medium", "Low"])
            .fillna(0)
        )

        fig = px.pie(
            values=sev.values,
            names=sev.index,
            hole=0.4,
            title="Vulnerability Severity Distribution",
            template="plotly_dark",
        )

        st.plotly_chart(fig, width="stretch")
    else:
        st.info("No vulnerability data available for this IP")

    st.markdown("---")

    # =================================================
    # 🔹 EXECUTIVE PDF EXPORT
    # =================================================
    st.markdown("### 📄 Executive Report")

    if st.button("Download Executive PDF"):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp:
            generate_executive_pdf(
                summary={
                    "scan_type": filters.get("scan_type", "Normal"),
                    "target_ip": target_ip,
                    "hosts": total_hosts,
                    "vulns": total_vulns,
                    "risk_level": risk_level,
                    "threat_score": threat_score,
                },
                path=tmp.name,
            )

            with open(tmp.name, "rb") as f:
                st.download_button(
                    label="Download PDF",
                    data=f,
                    file_name="cyber_risk_executive_report.pdf",
                    mime="application/pdf",
                )

            os.unlink(tmp.name)

    # =================================================
    # FOOTER
    # =================================================
    st.caption(
        "Enter a target IP address and trigger analysis to fetch cyber risk data from backend services."
    )
