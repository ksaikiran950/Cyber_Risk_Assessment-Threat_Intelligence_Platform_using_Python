import streamlit as st
import plotly.express as px
import pandas as pd
from dashboard.data_loader import load_scan_metadata,load
from dashboard.utils.pdf_export import generate_executive_pdf
import tempfile
import os


def run(filters=None):
    filters = filters or {}

    st.markdown("<div class='section-title'>Home</div>", unsafe_allow_html=True)

    # ---------------- Load Data ----------------
    nmap = load("/nmap/results")
    vulns = load("/nmap/results")
    risk = load("/risk/summary")

    # ---------------- Defaults ----------------
    total_hosts = 0
    total_vulns = 0
    threat_score = 0
    risk_level = "Unknown"

    # ---------------- Compute Metrics ----------------

    # compute metrics safely (handle None / empty data)
    if nmap is not None and not getattr(nmap, "empty", False):
        total_hosts = nmap["host"].nunique() if "host" in nmap.columns else len(nmap)

    if vulns is not None and not getattr(vulns, "empty", False):
        total_vulns = len(vulns)

    if risk is not None and not (hasattr(risk, "empty") and risk.empty):
        # risk may be a dict-like (from load) or a DataFrame
        try:
            if hasattr(risk, "columns") and "risk_score" in risk.columns:
                threat_score = int(risk["risk_score"].iloc[0])
            else:
                threat_score = int(risk.get("risk_score", [0])[0])
        except Exception:
            pass

        try:
            if hasattr(risk, "columns") and "risk_level" in risk.columns:
                risk_level = str(risk["risk_level"].iloc[0])
            else:
                risk_level = str(risk.get("risk_level", ["Unknown"])[0])
        except Exception:
            pass






    # if nmap is not None and not nmap.empty:
    #     if "host" in nmap.columns:
    #         total_hosts = int(nmap["host"].nunique())
    #     else:
    #         total_hosts = len(nmap)

    # if vulns is not None and not vulns.empty:
    #     total_vulns = len(vulns)

    # if risk is not None and not risk.empty:
    #     if "risk_score" in risk.columns:
    #         threat_score = int(risk["risk_score"].iloc[0])
    #     if "risk_level" in risk.columns:
    #         risk_level = str(risk["risk_level"].iloc[0])

    # ---------------- KPI Cards ----------------
    c1, c2, c3 = st.columns(3)
    c1.metric("Total Hosts", total_hosts)
    c2.metric("Total Vulnerabilities", total_vulns)
    c3.metric("Threat Score", threat_score)

    st.markdown("---")

    # ---------------- Severity Chart ----------------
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
            template=st.session_state.get("plotly_template", "plotly_dark"),
        )

        st.plotly_chart(fig, width="stretch")
    else:
        st.info("No vulnerability data available")

    st.markdown("---")

    # ---------------- Executive PDF Export ----------------
    st.markdown("### 📄 Executive Report")

    if st.button("Download Executive PDF"):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp:
            generate_executive_pdf(
                summary={
                    "scan_type": filters.get("scan_type", "Normal"),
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

    st.markdown("---")

    # ---------------- Footer ----------------
    st.caption(
        "Use the sidebar to navigate across modules, apply filters, and explore risks in detail."
    )
