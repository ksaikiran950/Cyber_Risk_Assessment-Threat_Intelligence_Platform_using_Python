import streamlit as st
import pandas as pd
import plotly.express as px
from dashboard.data_loader import load


def _summarize_nmap(df):
    df = df.copy()
    df.columns = [c.lower() for c in df.columns]
    hosts = int(df['host'].nunique()) if 'host' in df.columns else len(df)
    open_ports = int((df['state'].astype(str).str.lower() == 'open').sum()) if 'state' in df.columns else 0
    top_services = (
        df['service'].astype(str).value_counts().head(5).to_dict()
        if 'service' in df.columns
        else {}
    )
    return hosts, open_ports, top_services


def run(filters=None):
    filters = filters or {}
    st.header("AI Analyst — Scan Insights")

    # prompt area
    prompt = st.text_area("Ask the AI Analyst (example: 'Summarize critical findings')", value="Summarize scan highlights and suggest next steps.")

    nmap_df = load("/nmap/results")
    openvas_df = load("/openvas/vulnerabilities", st.session_state.get('scan_filter'))

    if (nmap_df is None or nmap_df.empty) and (openvas_df is None or openvas_df.empty):
        st.info("No scan data available for analysis. Run a scan or upload results.")
        return

    # quick KPIs
    cols = st.columns(3)
    if nmap_df is not None and not nmap_df.empty:
        hosts, open_ports, top_services = _summarize_nmap(nmap_df)
        cols[0].metric("Hosts Seen", hosts)
        cols[1].metric("Open Ports", open_ports)
        cols[2].metric("Top Service", list(top_services.keys())[0] if top_services else "-")
    elif openvas_df is not None and not openvas_df.empty:
        vulns = len(openvas_df)
        cols[0].metric("Vulnerabilities", vulns)
        cols[1].metric("Top Severity", openvas_df['severity'].mode().iat[0] if 'severity' in openvas_df.columns else "-")
        cols[2].metric("Top Plugin", openvas_df['plugin_name'].mode().iat[0] if 'plugin_name' in openvas_df.columns else "-")

    st.markdown("---")

    # Generate a basic analysis (heuristic) based on data and prompt
    analysis = []
    if nmap_df is not None and not nmap_df.empty:
        analysis.append(f"Nmap scanned {hosts} host(s) with {open_ports} open port(s).")
        if top_services:
            svc_lines = ", ".join([f"{s}({c})" for s, c in top_services.items()])
            analysis.append(f"Top services: {svc_lines}.")

    if openvas_df is not None and not openvas_df.empty:
        vuln_counts = openvas_df['severity'].value_counts().to_dict() if 'severity' in openvas_df.columns else {}
        analysis.append(f"Found {len(openvas_df)} OpenVAS vulnerabilities by severity: {vuln_counts}.")

    analysis.append("Recommended next steps: prioritize high-severity vulnerabilities, isolate critical hosts, and validate open services.")

    with st.expander("AI Analyst Summary"):
        st.write("\n".join(analysis))

    # Visualizations
    plotly_template = st.session_state.get("plotly_template", "plotly_dark")

    if nmap_df is not None and not nmap_df.empty and 'service' in [c.lower() for c in nmap_df.columns]:
        svc = nmap_df['service'].astype(str).value_counts().head(10)
        fig = px.bar(svc.reset_index().rename(columns={'index': 'service', 'service': 'count'}), x='service', y='count', title='Top Nmap Services', template=plotly_template)
        st.plotly_chart(fig, width='stretch')

    if openvas_df is not None and not openvas_df.empty and 'severity' in [c.lower() for c in openvas_df.columns]:
        sev = openvas_df['severity'].astype(str).value_counts()
        fig2 = px.pie(values=sev.values, names=sev.index, title='Vulnerabilities by Severity', template=plotly_template)
        st.plotly_chart(fig2, width='stretch')

    st.markdown("---")

    st.subheader("Raw Data")
    if nmap_df is not None and not nmap_df.empty:
        st.markdown("**Nmap Results**")
        st.dataframe(nmap_df, width='stretch')

    if openvas_df is not None and not openvas_df.empty:
        st.markdown("**OpenVAS Vulnerabilities**")
        st.dataframe(openvas_df, width='stretch')
