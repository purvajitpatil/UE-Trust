"""UE trust dashboard. Reads everything from the NWDAF's API."""

import json
import os
import re
from pathlib import Path

import httpx
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

NWDAF = os.environ.get("UETRUST_NWDAF_URL", "http://127.0.0.1:8090").rstrip("/")
TOKEN = os.environ.get("UETRUST_TOKEN", "")
METRICS = Path(os.environ.get("UETRUST_METRICS", "artifacts/metrics.json"))

INK, MUTED, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
LEVELS = {"untrusted": "⛔ Untrusted", "suspicious": "⚠️ Suspicious", "trusted": "✅ Trusted"}
VERDICTS = {"normal": "Normal", "spoofing": "Spoofing", "brute_force": "Brute force",
            "unknown_anomaly": "Unknown anomaly", "signalling_storm": "Signalling storm",
            "data_flood": "Data flood"}

st.set_page_config(page_title="UE trust", page_icon="📶", layout="wide")


def get(path, **params):
    headers = {"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}
    r = httpx.get(NWDAF + path, params=params, headers=headers, timeout=10)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()


def style(fig, height=280, legend=False):
    fig.update_layout(
        height=height, margin=dict(l=8, r=8, t=30, b=8), plot_bgcolor="#ffffff",
        paper_bgcolor="#ffffff", font=dict(color=MUTED, size=13), showlegend=legend,
        legend=dict(orientation="h", y=1.12, x=0), hovermode="x unified", bargap=0.35)
    fig.update_xaxes(gridcolor=GRID, linecolor=AXIS, zeroline=False, showgrid=False)
    fig.update_yaxes(gridcolor=GRID, linecolor=AXIS, zeroline=False)
    return fig


def show(fig, key):
    st.plotly_chart(fig, key=key, config={"displayModeBar": False})


def frame(rows):
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["ts"], unit="s", utc=True).dt.tz_convert(
        st.context.timezone or "UTC")
    return df


@st.fragment(run_every=5)
def fleet():
    try:
        rows = get("/trust/v1/ues")["ues"]
    except httpx.HTTPError as e:
        st.error(f"Cannot reach the NWDAF at {NWDAF}: {e}")
        return
    if not rows:
        st.info("No telemetry yet. Try `python scripts/sim_brute_force.py`.")
        return
    df = frame(rows)
    if (df["source"] == "synthetic").any():
        st.warning(f"{(df['source'] == 'synthetic').sum()} of {len(df)} UEs are synthetic, "
                   "not captured from a network.")
    cols = st.columns(4)
    cols[0].metric("UEs seen", len(df))
    for c, (level, text) in zip(cols[1:], LEVELS.items()):
        c.metric(text, int((df["level"] == level).sum()))
    only = st.segmented_control("Show", list(LEVELS), format_func=LEVELS.get, key="only")
    view = df[df["level"] == only] if only else df
    st.dataframe(
        pd.DataFrame({
            "UE": view["supi"], "Trust": view["trust"], "Level": view["level"].map(LEVELS),
            "Behaviour": view["verdict"].map(VERDICTS), "Recommended action": view["action"],
            "Strongest evidence": [next((x["text"] for x in r if x["contribution"] > 0), "")
                                   if v not in ("normal", "unknown_anomaly") else ""
                                   for r, v in zip(view["reasons"], view["verdict"])],
            "Last seen": view["time"], "Source": view["source"]}),
        hide_index=True, width="stretch",
        column_config={
            "Trust": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%.0f"),
            "Last seen": st.column_config.DatetimeColumn(format="D MMM, HH:mm:ss")})


@st.fragment(run_every=5)
def detail(supi):
    try:
        data = get(f"/trust/v1/ues/{supi}", limit=180)
    except httpx.HTTPError as e:
        st.error(f"Cannot reach the NWDAF at {NWDAF}: {e}")
        return
    if data is None:
        st.info("This UE has no recent telemetry.")
        return
    df = frame(data["history"])
    now = data["history"][-1]
    a, b, c, d = st.columns(4)
    a.metric("Trust", f"{now['trust']:.0f} / 100")
    b.metric("Level", LEVELS[now["level"]])
    c.metric("Behaviour", VERDICTS[now["verdict"]])
    d.metric("Recommended action", now["action"].capitalize())

    st.subheader("Trust over time")
    fig = go.Figure(go.Scatter(x=df["time"], y=df["trust"], mode="lines", line=dict(color=BLUE, width=2),
                               customdata=df["verdict"].map(VERDICTS),
                               hovertemplate="Trust %{y:.0f}, %{customdata}<extra></extra>"))
    for y, text in ((70, "Trusted above 70"), (40, "Untrusted below 40")):
        fig.add_hline(y=y, line=dict(color=AXIS, width=1, dash="dot"), annotation_text=text,
                      annotation_position="bottom left", annotation_font_color=MUTED)
    fig.update_yaxes(range=[0, 102])
    show(style(fig), "trust")

    left, right = st.columns(2)
    with left:
        st.subheader("Why")
        hot = df.loc[df["risk"].idxmax()]
        pick = st.radio("Explain", ["Latest window", "Riskiest window"], horizontal=True,
                        label_visibility="collapsed")
        row = df.iloc[-1] if pick == "Latest window" else hot
        reasons = row["reasons"][::-1]
        name = VERDICTS[row["explained_class"]].lower()
        st.caption(f"{row['time']:%H:%M:%S}. SHAP evidence for (right) or against (left) {name}. "
                   + ("The alarm itself came from the Isolation Forest, which SHAP does not explain here."
                      if row["verdict"] == "unknown_anomaly" else ""))
        fig = go.Figure(go.Bar(
            x=[r["contribution"] for r in reasons], y=[r["text"] for r in reasons], orientation="h",
            marker_color=[ORANGE if r["contribution"] > 0 else BLUE for r in reasons],
            customdata=[r["value"] for r in reasons],
            hovertemplate="value %{customdata:.3g}, contribution %{x:.3f}<extra></extra>"))
        fig.add_vline(x=0, line=dict(color=AXIS, width=1))
        style(fig)
        fig.update_layout(hovermode="closest")
        fig.update_yaxes(automargin=True, tickfont=dict(color=INK))
        show(fig, "why")
    with right:
        st.subheader("Signalling")
        w = frame([{"ts": x["ts"], **x["counters"]} for x in data["windows"]])
        w["failures"] = w["auth_sync_failures"] + w["auth_mac_failures"] + w["auth_res_failures"]
        st.caption("Events per 10 second window")
        fig = go.Figure()
        for col, text, color in (("reg_requests", "Registration attempts", BLUE),
                                 ("failures", "Failed authentications", ORANGE),
                                 ("implicit_deregs", "Displaced sessions", AQUA)):
            fig.add_scatter(x=w["time"], y=w[col], name=text, mode="lines",
                            line=dict(color=color, width=2, shape="hv"))
        show(style(fig, legend=True), "signalling")
    with st.expander("All windows as a table"):
        st.dataframe(w.drop(columns=["ts", "failures"]).iloc[::-1], hide_index=True)


def models():
    if not METRICS.exists():
        st.info("No evaluation yet. Run `python -m uetrust.train`.")
        return
    m = json.loads(METRICS.read_text())
    if m["warning"]:
        st.warning("These numbers come from synthetic data. They show that the pipeline works, "
                   "not how it would perform on a 5G network.")
    names = {"random_forest": "Random Forest", "xgboost": "XGBoost", "threshold_rules": "Two hand-written rules"}
    st.subheader("Classifiers on UEs held out of training")
    st.dataframe(pd.DataFrame([{
        "Model": names[k] + (" (in use)" if k == m["primary_model"] else ""),
        "Macro F1": r["macro_f1"], "95% interval": "{:.3f} to {:.3f}".format(*r["macro_f1_ci95"]),
        **{f"{VERDICTS[c]} {s}": r["per_class"][c][s]
           for c in ("spoofing", "brute_force") for s in ("precision", "recall")}}
        for k, r in m["test"].items()]).style.format(precision=3), hide_index=True)

    st.subheader("Attacks caught by the trust score")
    rows = [{"Attack": VERDICTS[k], "Seen in training": "yes", **v} for k, v in m["trust_test"].items() if k != "benign"]
    rows += [{"Attack": VERDICTS[k], "Seen in training": "no", **v} for k, v in m.get("unseen_attacks", {}).items()]
    st.dataframe(pd.DataFrame([{
        "Attack": r["Attack"], "Seen in training": r["Seen in training"], "Episodes": r["episodes"],
        "Flagged": r["flagged"], "Reached untrusted": r["reached_untrusted"],
        "Median seconds to flag": r["median_seconds_to_flag"]} for r in rows]), hide_index=True)
    b = m["trust_test"]["benign"]
    st.caption(f"Normal UEs spent {b['share_windows_below_trusted']:.1%} of windows below trusted "
               f"and {b['share_windows_untrusted']:.2%} untrusted.")

    st.subheader("What the model looks at")
    cls = st.segmented_control("Class", ["spoofing", "brute_force", "normal"], default="spoofing",
                               format_func=VERDICTS.get) or "spoofing"
    top = m["shap_importance"][cls][:10][::-1]
    fig = go.Figure(go.Bar(x=[t["mean_abs_shap"] for t in top], y=[t["text"] for t in top],
                           orientation="h", marker_color=BLUE,
                           hovertemplate="%{x:.3f}<extra></extra>"))
    style(fig, 380)
    fig.update_layout(hovermode="closest")
    fig.update_xaxes(title="Mean absolute SHAP value", showgrid=True)
    fig.update_yaxes(automargin=True, tickfont=dict(color=INK))
    show(fig, "importance")


st.title("UE trust")
tab_fleet, tab_ue, tab_models = st.tabs(["All UEs", "One UE", "Model quality"])
with tab_fleet:
    fleet()
with tab_ue:
    try:
        known = [u["supi"] for u in get("/trust/v1/ues")["ues"]]
    except httpx.HTTPError:
        known = []
    chosen = st.selectbox("UE, least trusted first", known) if known else None
    if chosen and re.fullmatch(r"[A-Za-z0-9-]+", chosen):
        detail(chosen)
with tab_models:
    models()
