  
import io
import streamlit as st
import plotly.express as px
import pandas as pd
import numpy as np
from dashboard.data_loader import load


# ---------------- Sample Data ----------------
def _sample_data():
    dates = pd.date_range(end=pd.Timestamp.today(), periods=7, freq="D")
    hosts = ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"]
    rows = []

    for d in dates:
        for i, h in enumerate(hosts):
            rows.append({
                "date": d,
                "host": h,
                "risk_score": max(20, 90 - i * 7 - (dates.get_loc(d) * 3)),
                "risk_level": ["Critical", "High", "Medium", "Low"][i % 4],
                "service": ["HTTP", "SSH", "SMB", "RDP"][i % 4],
            })

    return pd.DataFrame(rows)


# ---------------- Main ----------------
def run(filters=None):
    filters = filters or {}

    st.markdown("<div class='section-title'>Risk Analysis</div>", unsafe_allow_html=True)

    # -------- Load Data --------
    df = load("/risk/summary")
    if df is None or df.empty:
        df = _sample_data()

    df.columns = [c.lower() for c in df.columns]
    df["risk_level"] = df["risk_level"].astype(str).str.title()
    df["date"] = pd.to_datetime(df["date"], errors="coerce")

    # -------- Filters --------
    f1, f2, f3 = st.columns([1, 1, 2])

    selected_hosts = f1.multiselect("Host", sorted(df["host"].unique()))
    selected_levels = f2.multiselect("Risk Level", ["Critical", "High", "Medium", "Low"])

    date_range = f3.date_input(
        "Date Range",
        (df["date"].min(), df["date"].max())
    )

    view = df.copy()

    if selected_hosts:
        view = view[view["host"].isin(selected_hosts)]

    if selected_levels:
        view = view[view["risk_level"].isin(selected_levels)]

    if len(date_range) == 2:
        view = view[
            (view["date"] >= pd.to_datetime(date_range[0])) &
            (view["date"] <= pd.to_datetime(date_range[1]))
        ]

    # -------- KPIs --------
    k1, k2, k3 = st.columns(3)

    k1.metric("Unique Hosts", view["host"].nunique())
    k2.metric("Average Risk", f"{view['risk_score'].mean():.1f}")
    k3.metric(
        "High / Critical",
        int(view["risk_level"].isin(["Critical", "High"]).sum())
    )

    st.markdown("---")

    # -------- Charts --------
    c1, c2 = st.columns([2, 1])

    host_avg = (
        view.groupby("host")["risk_score"]
        .mean()
        .sort_values(ascending=False)
        .reset_index()
    )

    c1.plotly_chart(
        px.bar(
            host_avg,
            x="host",
            y="risk_score",
            title="Top Hosts by Average Risk",
            template="plotly_dark"
        ),
        use_container_width=True
    )

    sev_counts = (
        view["risk_level"]
        .value_counts()
        .reindex(["Critical", "High", "Medium", "Low"])
        .fillna(0)
    )

    c2.plotly_chart(
        px.pie(
            values=sev_counts.values,
            names=sev_counts.index,
            hole=0.4,
            title="Risk Level Distribution",
            template="plotly_dark"
        ),
        use_container_width=True
    )

    ts = view.groupby("date")["risk_score"].mean().reset_index()
    st.plotly_chart(
        px.line(
            ts,
            x="date",
            y="risk_score",
            title="Average Risk Over Time",
            template="plotly_dark"
        ),
        use_container_width=True
    )

    st.markdown("---")

    # -------- Risk Modeling --------
    st.markdown("### 🔬 Risk Modeling")

    w1, w2 = st.columns(2)
    exposure_weight = w1.slider("Exposure Weight", 0.0, 2.0, 1.0, 0.1)
    vuln_weight = w2.slider("Vulnerability Weight", 0.0, 2.0, 0.5, 0.1)

    view = view.copy()

    rng = (view["risk_score"].max() - view["risk_score"].min()) or 1
    view["exposure"] = ((view["risk_score"] - view["risk_score"].min()) / rng) * 100

    view["adjusted_risk"] = (
        view["risk_score"]
        * (1 + exposure_weight * (view["exposure"] / 100))
        * (1 + vuln_weight)
    ).clip(0, 100)

    st.plotly_chart(
        px.scatter(
            view,
            x="exposure",
            y="adjusted_risk",
            color="risk_level",
            hover_data=["host"],
            title="Exposure vs Adjusted Risk",
            template="plotly_dark"
        ),
        use_container_width=True
    )

    # -------- Automated Insight --------
    st.markdown("### 🧠 Automated Insights")

    if not view.empty:
        top_host = view.groupby("host")["adjusted_risk"].mean().idxmax()
        max_risk = view.groupby("host")["adjusted_risk"].mean().max()

        st.info(
            f"Host **{top_host}** has the highest adjusted risk "
            f"({max_risk:.1f}). Immediate investigation recommended."
        )
    else:
        st.info("No data available.")

    # -------- Export --------
    buf = io.StringIO()
    view.to_csv(buf, index=False)

    st.download_button(
        "⬇ Download Risk CSV",
        buf.getvalue(),
        file_name="risk_analysis.csv",
        mime="text/csv"
    )

    if st.button("📄 Export Risk Summary PDF"):
        from dashboard.utils.pdf_export import generate_executive_pdf

        generate_executive_pdf(
            summary={
                "module": "Risk Analysis",
                "hosts": int(view["host"].nunique()),
                "avg_risk": float(view["risk_score"].mean()),
                "high_risk_hosts": int(
                    view["risk_level"].isin(["Critical", "High"]).sum()
                )
            }
        )
