import io
import streamlit as st
import plotly.express as px
import pandas as pd
import numpy as np
from dashboard.data_loader import load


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


def run(filters=None):
    filters = filters or {}

    st.markdown("<div class='section-title'>Risk Analysis</div>", unsafe_allow_html=True)

    # ---------------- Load Data ----------------
    df = load("/risk/summary")
    if df is None or getattr(df, "empty", True):
        df = _sample_data()

    # ---------------- Normalize ----------------
    df.columns = [c.lower() for c in df.columns]

    if "risk_level" in df.columns:
        df["risk_level"] = df["risk_level"].astype(str).str.title()

    if "date" in df.columns:
        df["date"] = pd.to_datetime(df["date"], errors="coerce")

    # ---------------- Filters ----------------
    f1, f2, f3 = st.columns([1, 1, 2])

    # Host filter
    host_opts = sorted(df["host"].unique()) if "host" in df.columns else []
    selected_hosts = f1.multiselect(
        "Host",
        options=host_opts,
        default=[filters.get("host")] if filters.get("host") else [],
    )

    # 🔥 Risk Level — DEFAULT EMPTY
    sev_opts = ["Critical", "High", "Medium", "Low"]
    selected_levels = f2.multiselect(
        "Risk Level",
        options=sev_opts,
        default=[],
    )

    # Date range
    selected_range = None
    if "date" in df.columns:
        selected_range = f3.date_input(
            "Date range",
            value=filters.get(
                "date_range",
                (df["date"].min(), df["date"].max()),
            ),
        )

    # ---------------- Apply Filters ----------------
    view = df.copy()

    if selected_hosts:
        view = view[view["host"].isin(selected_hosts)]

    if selected_levels:
        view = view[view["risk_level"].isin(selected_levels)]

    if selected_range and len(selected_range) == 2 and "date" in view.columns:
        start, end = pd.to_datetime(selected_range[0]), pd.to_datetime(selected_range[1])
        view = view[(view["date"] >= start) & (view["date"] <= end)]

    # ---------------- KPIs ----------------
    k1, k2, k3 = st.columns(3)
    k1.metric("Unique Hosts", view["host"].nunique() if "host" in view.columns else 0)
    k2.metric(
        "Average Risk",
        f"{view['risk_score'].mean():.1f}" if "risk_score" in view.columns else "0.0",
    )
    k3.metric(
        "High / Critical",
        int(view["risk_level"].isin(["Critical", "High"]).sum())
        if "risk_level" in view.columns
        else 0,
    )

    st.markdown("---")

    st.markdown("""
**Risk Level Legend**
- 🔴 Critical (80–100)
- 🟠 High (60–79)
- 🟡 Medium (40–59)
- 🟢 Low (<40)
""")


    # ---------------- Charts ----------------
    c1, c2 = st.columns([2, 1])

    if "risk_score" in view.columns and "host" in view.columns:
        host_avg = (
            view.groupby("host")["risk_score"]
            .mean()
            .sort_values(ascending=False)
            .reset_index()
        )
        fig_bar = px.bar(
            host_avg.head(10),
            x="host",
            y="risk_score",
            title="Top Hosts by Average Risk",
            template="plotly_dark",
        )
        c1.plotly_chart(fig_bar, width="stretch")

    if "risk_level" in view.columns:
        sev_counts = (
            view["risk_level"]
            .value_counts()
            .reindex(["Critical", "High", "Medium", "Low"])
            .fillna(0)
        )
        fig_pie = px.pie(
            values=sev_counts.values,
            names=sev_counts.index,
            hole=0.4,
            title="Risk Level Distribution",
            template="plotly_dark",
        )
        c2.plotly_chart(fig_pie, width="stretch")

    if "date" in view.columns and "risk_score" in view.columns:
        ts = view.groupby("date")["risk_score"].mean().reset_index()
        fig_ts = px.line(
            ts,
            x="date",
            y="risk_score",
            title="Average Risk Over Time",
            template="plotly_dark",
        )
        st.plotly_chart(fig_ts, width="stretch")

    st.markdown("---")

    st.markdown("### 🧠 Automated Insights")

if not view.empty:
    top_host = (
        view.groupby("host")["adjusted_risk"]
        .mean()
        .idxmax()
    )
    max_risk = view.groupby("host")["adjusted_risk"].mean().max()

    st.info(
        f"Host **{top_host}** shows the highest average adjusted risk "
        f"({max_risk:.1f}). Immediate investigation recommended."
    )
else:
    st.info("No insights available for selected filters.")


    # ---------------- Risk Modeling ----------------
    st.markdown("**Risk Modeling**")
    w1, w2 = st.columns(2)
    exposure_weight = w1.slider("Exposure weight", 0.0, 2.0, 1.0, 0.1)
    vuln_weight = w2.slider("Vulnerability weight", 0.0, 2.0, 0.5, 0.1)

    view = view.copy()

    if "exposure" not in view.columns and "risk_score" in view.columns:
        rng = (view["risk_score"].max() - view["risk_score"].min()) or 1
        view["exposure"] = ((view["risk_score"] - view["risk_score"].min()) / rng) * 100

    view["adjusted_risk"] = (
        view["risk_score"]
        * (1 + exposure_weight * (view["exposure"] / 100))
        * (1 + vuln_weight)
    ).clip(0, 100)

    fig_scatter = px.scatter(
        view,
        x="exposure",
        y="adjusted_risk",
        color="risk_level",
        hover_data=["host"],
        title="Exposure vs Adjusted Risk",
        template="plotly_dark",
    )
    st.plotly_chart(fig_scatter, width="stretch")

    st.markdown("---")

    # ---------------- High Risk Hosts ----------------
    st.markdown("**High-Risk Hosts**")
    high_hosts = (
        view.groupby("host")["adjusted_risk"]
        .mean()
        .sort_values(ascending=False)
        .reset_index()
    )
    st.dataframe(high_hosts, width="stretch")

    # ---------------- Export ----------------
    st.markdown("**Export**")
    buf = io.StringIO()
    view.to_csv(buf, index=False)
    st.download_button(
        "Download Risk CSV",
        buf.getvalue(),
        file_name="risk_analysis.csv",
        mime="text/csv",
    )
    if st.button("📄 Export Risk Summary PDF"):
    from dashboard.utils.pdf_export import generate_executive_pdf
    generate_executive_pdf(
        summary={
            "module": "Risk Analysis",
            "hosts": view["host"].nunique(),
            "avg_risk": float(view["risk_score"].mean()),
            "high_risk_hosts": int(
                view["risk_level"].isin(["Critical", "High"]).sum()
            )
        }
    )

