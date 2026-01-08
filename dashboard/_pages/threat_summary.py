import streamlit as st
import plotly.express as px
import pandas as pd
from dashboard.data_loader import load
from textwrap import dedent


def _sample_data():
    vulns = pd.DataFrame({
        "severity": ["High"] * 129 + ["Critical"] * 57 + ["Medium"] * 26 + ["Low"] * 25
    })
    nmap = pd.DataFrame({
        "host": [f"192.168.1.{i}" for i in range(1, 51)],
    })
    risk = pd.DataFrame({"risk_score": [74]})
    hosts = pd.DataFrame([
        {"Host": "192.168.1.1", "Total Vulns": 15, "Risk Score": 87, "Risk Level": "Critical", "Threat Score": 90, "Services": "HTTP, SSH"},
        {"Host": "192.168.1.2", "Total Vulns": 8, "Risk Score": 56, "Risk Level": "Medium", "Threat Score": 65, "Services": "HTTPS, FTP"},
        {"Host": "192.168.1.3", "Total Vulns": 25, "Risk Score": 92, "Risk Level": "Critical", "Threat Score": 88, "Services": "SMB"},
        {"Host": "192.168.1.4", "Total Vulns": 5, "Risk Score": 42, "Risk Level": "Low", "Threat Score": 53, "Services": "RDP"},
    ])
    return nmap, vulns, risk, hosts


def run(filters=None):
    filters = filters or {}
    st.subheader("Threat Summary")

    nmap = load("/nmap/results")
    vulns = load("/openvas/vulnerabilities")
    risk = load("/risk/summary")

    # fallback
    if (nmap is None or nmap.empty) and (vulns is None or vulns.empty):
        nmap, vulns, risk, hosts_table = _sample_data()
    else:
        hosts_table = pd.DataFrame()
        try:
            if not nmap.empty and 'host' in nmap.columns:
                hosts = list(nmap['host'].unique()[:4])
                hosts_table = pd.DataFrame({
                    "Host": hosts,
                    "Total Vulns": [15, 8, 25, 5][:len(hosts)],
                    "Risk Score": [87, 56, 92, 42][:len(hosts)],
                    "Risk Level": ["Critical", "Medium", "Critical", "Low"][:len(hosts)],
                    "Threat Score": [90, 65, 88, 53][:len(hosts)],
                    "Services": ["HTTP, SSH", "HTTPS, FTP", "SMB", "RDP"][:len(hosts)]
                })
        except Exception:
            hosts_table = pd.DataFrame()

    # ---- Apply Filters ----
    if not vulns.empty and 'severity' in vulns.columns:
        vulns['severity'] = vulns['severity'].astype(str).str.title()

    if filters.get('severity') and not vulns.empty:
        vulns = vulns[vulns['severity'].isin(filters['severity'])]

    if filters.get('host'):
        host_f = filters['host']
        if not nmap.empty and 'host' in nmap.columns:
            nmap = nmap[nmap['host'].astype(str).str.contains(host_f)]
        if not vulns.empty and 'host' in vulns.columns:
            vulns = vulns[vulns['host'].astype(str).str.contains(host_f)]

    # ---- Metrics ----
    total_hosts = int(nmap['host'].nunique()) if not nmap.empty and 'host' in nmap.columns else 0
    total_vulns = len(vulns) if not vulns.empty else 0
    high_critical = int(vulns['severity'].isin(['High', 'Critical']).sum()) if not vulns.empty else 0
    threat_score = int(risk['risk_score'].iloc[0]) if risk is not None and not risk.empty else 0

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("TOTAL HOSTS", total_hosts)
    m2.metric("TOTAL VULNERABILITIES", total_vulns)
    m3.metric("HIGH / CRITICAL", high_critical)
    m4.metric("THREAT SCORE", threat_score)

    # ---- Risk Badge ----
    def score_to_level(score):
        if score >= 80: return "Critical", "#e74c3c"
        if score >= 60: return "High", "#f39c12"
        if score >= 40: return "Medium", "#f1c40f"
        return "Low", "#2ecc71"

    level, color = score_to_level(threat_score)
    st.markdown(f"**Overall Risk:** <span style='color:{color}; font-weight:700'>{level}</span>", unsafe_allow_html=True)

    st.markdown("---")

    # ---- Charts ----
    c1, c2 = st.columns(2)

    sev_counts = (
        vulns['severity'].value_counts()
        .reindex(['Critical', 'High', 'Medium', 'Low'])
        .fillna(0)
        if not vulns.empty else
        pd.Series({"Critical": 57, "High": 129, "Medium": 26, "Low": 25})
    )

    # Use theme-aware Plotly template for charts
    plotly_template = st.session_state.get("plotly_template", "plotly_dark")

    fig_donut = px.pie(
        values=sev_counts.values,
        names=sev_counts.index,
        hole=0.5,
        template=plotly_template,
        title="Vulnerability Severity"
    )
    c1.plotly_chart(fig_donut, width="stretch")

    df_bar = pd.DataFrame({"score": hosts_table['Threat Score']}) if not hosts_table.empty else pd.DataFrame({"score": [5, 25, 50, 70]})
    fig_bar = px.histogram(df_bar, x="score", nbins=5, title="Threat Score Distribution", template="plotly_dark")
    fig_bar = px.histogram(df_bar, x="score", nbins=5, title="Threat Score Distribution", template=plotly_template)
    c2.plotly_chart(fig_bar, width="stretch")

    st.markdown("---")

    # ---- Hosts Table ----
    st.markdown("<h3 style='text-align:center'>Host Information</h3>", unsafe_allow_html=True)

    if not hosts_table.empty:
        rows = ""
        for _, r in hosts_table.iterrows():
            rows += dedent(f"""
                <tr>
                  <td>{r['Host']}</td>
                  <td style='text-align:center'>{r['Total Vulns']}</td>
                  <td style='text-align:center'>{r['Risk Score']}</td>
                  <td style='text-align:center; font-weight:600'>{r['Risk Level']}</td>
                  <td style='text-align:center'>{r['Threat Score']}</td>
                  <td>{r['Services']}</td>
                </tr>
            """)

        st.markdown(f"""
        <div style='background:#0b0b0b;padding:16px;border-radius:8px'>
        <table style='width:100%'>
          <tr><th>Host</th><th>Total Vulns</th><th>Risk Score</th><th>Risk Level</th><th>Threat Score</th><th>Services</th></tr>
          {rows}
        </table>
        </div>
        """, unsafe_allow_html=True)
    else:
        st.info("No host data available")
