import streamlit as st
import pandas as pd
import plotly.express as px
from dashboard.data_loader import load


def _summarize_nmap(df: pd.DataFrame):
    """
    Summarize Nmap scan results:
    - unique hosts
    - number of open ports
    - top detected services
    """
    df = df.copy()
    df.columns = [c.lower() for c in df.columns]

    # Count unique hosts
    hosts = int(df["host"].nunique()) if "host" in df.columns else len(df)

    # Count open ports
    open_ports = (
        int((df["state"].astype(str).str.lower() == "open").sum())
        if "state" in df.columns
        else 0
    )

    # Top services
    top_services = (
        df["service"].astype(str).value_counts().head(5).to_dict()
        if "service" in df.columns
        else {}
    )

    return hosts, open_ports, top_services


def run(filters=None):
    """
    AI Analyst page
    Uses heuristic (rule-based) analysis on Nmap scan data.
    """
    filters = filters or {}

    st.header("🤖 AI Analyst — Scan Insights")

    # ---------------- Prompt Area ----------------
    prompt = st.text_area(
        "Ask the AI Analyst (example: 'Summarize critical findings')",
        value="Summarize scan highlights and suggest next steps.",
    )

    # ---------------- Load Nmap Data ----------------
    nmap_df = load("/nmap/results")

    # ---------------- Empty State ----------------
    if nmap_df is None or nmap_df.empty:
        st.info(
            "No Nmap scan data available for analysis. "
            "Run a scan to view insights."
        )
        return

    # ---------------- Quick KPIs ----------------
    cols = st.columns(3)
    hosts, open_ports, top_services = _summarize_nmap(nmap_df)

    cols[0].metric("Hosts Seen", hosts)
    cols[1].metric("Open Ports", open_ports)
    cols[2].metric(
        "Top Service",
        list(top_services.keys())[0] if top_services else "-",
    )

    st.markdown("---")

    # ---------------- AI-Style Heuristic Analysis ----------------
    # NOTE: This is rule-based analysis, not a real LLM
    analysis = []

    analysis.append(
        f"Nmap scanned {hosts} host(s) and detected {open_ports} open port(s)."
    )

    if top_services:
        svc_lines = ", ".join(
            [f"{s}({c})" for s, c in top_services.items()]
        )
        analysis.append(f"Most exposed services: {svc_lines}.")

    analysis.append(
        "Recommended next steps: "
        "restrict unnecessary open ports, harden exposed services, "
        "and prioritize security reviews for critical hosts."
    )

    with st.expander("🧠 AI Analyst Summary"):
        st.write("\n".join(analysis))

    # ---------------- Visualizations ----------------
    plotly_template = st.session_state.get(
        "plotly_template", "plotly_dark"
    )

    # Service distribution chart
    if "service" in [c.lower() for c in nmap_df.columns]:
        svc = nmap_df["service"].astype(str).value_counts().head(10)
        fig = px.bar(
            svc.reset_index().rename(
                columns={"index": "service", "service": "count"}
            ),
            x="service",
            y="count",
            title="Top Nmap Services",
            template=plotly_template,
        )
        st.plotly_chart(fig, width="stretch")

    # Port state distribution
    if "state" in [c.lower() for c in nmap_df.columns]:
        states = nmap_df["state"].astype(str).value_counts()
        fig2 = px.pie(
            values=states.values,
            names=states.index,
            title="Port State Distribution",
            template=plotly_template,
        )
        st.plotly_chart(fig2, width="stretch")

    st.markdown("---")

    # ---------------- Raw Data ----------------
    st.subheader("📄 Raw Nmap Data")
    st.dataframe(nmap_df, width="stretch")
