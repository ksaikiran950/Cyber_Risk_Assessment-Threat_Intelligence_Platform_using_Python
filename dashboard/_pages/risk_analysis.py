import io
import streamlit as st
import plotly.express as px
import pandas as pd
from dashboard.data_loader import load
from dashboard.utils.pdf_export import generate_executive_pdf


def _sample_data():
    """
    Fallback sample data when backend returns no data.
    Used only for UI continuity.
    """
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
    # Load risk summary from backend (expected as DataFrame)
    df = load("/risk/summary")

    # Fallback to sample data if backend returns empty / invalid data
    if df is None or getattr(df, "empty", True):
        df = _sample_data()

    # ---------------- Normalize ----------------
    # Normalize column names for consistency
    df.columns = [c.lower() for c in df.columns]

    # Normalize risk_level values
    if "risk_level" in df.columns:
        df["risk_level"] = df["risk_level"].astype(str).str.title()

    # Ensure date column is datetime
    if "date" in df.columns:
        df["date"] = pd.to_datetime(df["date"], errors="coerce")

    # ---------------- Filters ----------------
    f1, f2, f3 = st.columns([1, 1, 2])

    host_opts = sorted(df["host"].unique()) if "host" in df.columns else []
    selected_hosts = f1.multiselect("Host", host_opts, default=[])

    selected_levels = f2.multiselect(
        "Risk Level",
        ["Critical", "High", "Medium", "Low"],
        default=[],
    )

    selected_range = None
    if "date" in df.columns:
        selected_range = f3.date_input(
            "Date range",
            value=(df["date"].min(), df["date"].max()),
        )

    # ---------------- Apply Filters ----------------
    view = df.copy()

    if selected_hosts and "host" in view.columns:
        view = view[view["host"].isin(selected_hosts)]

    if selected_levels and "risk_level" in view.columns:
        view = view[view["risk_level"].isin(selected_levels)]

    if selected_range and len(selected_range) == 2 and "date" in view.columns:
        start, end = pd.to_datetime(selected_range[0]), pd.to_datetime(selected_range[1])
        view = view[(view["date"] >= start) & (view["date"] <= end)]

    # ---------------- KPIs ----------------
    k1, k2, k3 = st.columns(3)

    # Unique hosts KPI
    if "host" in view.columns:
        k1.metric("Unique Hosts", view["host"].nunique())
    else:
        k1.metric("Unique Hosts", "N/A")

    # ✅ SAFE: Average Risk KPI (prevents KeyError)
    if "risk_score" in view.columns and not view["risk_score"].empty:
        avg_risk = view["risk_score"].mean()
    else:
        avg_risk = 0

    k2.metric("Average Risk", f"{avg_risk:.1f}")

    # High / Critical count KPI
    if "risk_level" in view.columns:
        high_count = int(view["risk_level"].isin(["Critical", "High"]).sum())
    else:
        high_count = 0

    k3.metric("High / Critical", high_count)

    st.markdown("---")

    st.markdown("""
**Risk Level Legend**
- 🔴 Critical (80–100)
- 🟠 High (60–79)
- 🟡 Medium (40–59)
- 🟢 Low (<40)
""")

    # ---------------- Risk Modeling ----------------
    st.markdown("**Risk Modeling**")
    w1, w2 = st.columns(2)
    exposure_weight = w1.slider("Exposure weight", 0.0, 2.0, 1.0, 0.1)
    vuln_weight = w2.slider("Vulnerability weight", 0.0, 2.0, 0.5, 0.1)

    view = view.copy()

    # ✅ SAFE: exposure calculation only if risk_score exists
    if "risk_score" in view.columns:
        rng = (view["risk_score"].max() - view["risk_score"].min()) or 1
        view["exposure"] = ((view["risk_score"] - view["risk_score"].min()) / rng) * 100
    else:
        view["exposure"] = 0

    # Adjusted risk calculation (logic unchanged)
    view["adjusted_risk"] = (
        view.get("risk_score", 0)
        * (1 + exposure_weight * (view["exposure"] / 100))
        * (1 + vuln_weight)
    ).clip(0, 100)

    # ---------------- Automated Insights ----------------
    st.markdown("### 🧠 Automated Insights")

    if not view.empty and "host" in view.columns:
        try:
            host_risk = (
                view.groupby("host")["adjusted_risk"]
                .mean()
                .sort_values(ascending=False)
            )
            if not host_risk.empty:
                top_host = host_risk.index[0]
                top_score = host_risk.iloc[0]
                st.info(
                    f"Host **{top_host}** has the highest adjusted risk "
                    f"(**{top_score:.1f}**). Immediate investigation recommended."
                )
            else:
                st.info("No host-based insights available")
        except Exception:
            st.info("No host-based insights available")
    else:
        st.info("No insights available for selected filters.")

    st.markdown("---")

    # ---------------- Charts ----------------
    c1, c2 = st.columns([2, 1])

    if "host" in view.columns and "risk_score" in view.columns:
        host_avg = (
            view.groupby("host")["risk_score"]
            .mean()
            .sort_values(ascending=False)
            .reset_index()
        )
    else:
        host_avg = pd.DataFrame({"host": [], "risk_score": []})

    fig_bar = px.bar(
        host_avg.head(10),
        x="host",
        y="risk_score",
        title="Top Hosts by Average Risk",
        template=st.session_state.get("plotly_template", "plotly_dark"),
    )
    c1.plotly_chart(fig_bar, width="stretch")

    if "risk_level" in view.columns:
        sev_counts = (
            view["risk_level"]
            .value_counts()
            .reindex(["Critical", "High", "Medium", "Low"])
            .fillna(0)
        )
    else:
        sev_counts = pd.Series([0, 0, 0, 0], index=["Critical", "High", "Medium", "Low"])

    fig_pie = px.pie(
        values=sev_counts.values,
        names=sev_counts.index,
        hole=0.4,
        title="Risk Level Distribution",
        template=st.session_state.get("plotly_template", "plotly_dark"),
    )
    c2.plotly_chart(fig_pie, width="stretch")

    if "date" in view.columns and "risk_score" in view.columns:
        ts = view.groupby("date")["risk_score"].mean().reset_index()
        fig_ts = px.line(
            ts,
            x="date",
            y="risk_score",
            title="Average Risk Over Time",
            template=st.session_state.get("plotly_template", "plotly_dark"),
        )
        st.plotly_chart(fig_ts, width="stretch")

    st.markdown("---")

    # ---------------- High Risk Hosts ----------------
    st.markdown("**High-Risk Hosts**")
    if "host" in view.columns:
        high_hosts = (
            view.groupby("host")["adjusted_risk"]
            .mean()
            .sort_values(ascending=False)
            .reset_index()
        )
        st.dataframe(high_hosts, width="stretch")
    else:
        st.info("No host-level risk data available")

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
        generate_executive_pdf(
            summary={
                "module": "Risk Analysis",
                "hosts": view["host"].nunique() if "host" in view.columns else 0,
                "avg_risk": float(avg_risk),
                "high_risk_hosts": high_count,
            }
        )
