"""5G Trust Monitor. Reads everything from the NWDAF's API."""

import json
import os
import sys
import time
from pathlib import Path

import httpx
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from uetrust.schema import CLASSES, NORMAL, UNSEEN      # noqa: E402
from uetrust.topology import Topology                   # noqa: E402
from uetrust.trust import MALICIOUS, TRUSTED            # noqa: E402

NWDAF = os.environ.get("UETRUST_NWDAF_URL", "http://127.0.0.1:8090").rstrip("/")
ML = os.environ.get("UETRUST_ML_URL", "http://127.0.0.1:8091").rstrip("/")
PROMETHEUS = os.environ.get("UETRUST_PROMETHEUS_URL", "http://127.0.0.1:9090").rstrip("/")
TOKEN = os.environ.get("UETRUST_TOKEN", "")
METRICS = Path(os.environ.get("UETRUST_METRICS", "artifacts/metrics.json"))
LIVE_S = 60             # a UE or gNB heard from this recently counts as live

SURFACE, INK, MUTED, GRID, AXIS = "#0b1020", "#efefef", "#a3a9b8", "#232b42", "#47506b"
BLUE, ORANGE, AQUA = "#338ced", "#e76624", "#00a888"
LEVELS = {"malicious": "⛔ Malicious", "uncertain": "⚠️ Uncertain", "trusted": "✅ Trusted"}
COLORS = {"malicious": "#dc3c3d", "uncertain": "#fbb315", "trusted": "#0aac23"}
SYMBOLS = {"malicious": "diamond", "uncertain": "square", "trusted": "circle"}
NAMES = {NORMAL: "Normal", "reg_flood": "Registration flood", "brute_force": "Brute-force authentication",
         "impossible_travel": "Impossible travel", "ping_pong": "Ping-pong",
         "spoofing": "SIM spoofing / cloning", "imsi_catching": "IMSI catching",
         "unknown_anomaly": "Unknown anomaly"}
LOOKS_LIKE = {
    "reg_flood": "One UE registers and deregisters over and over",
    "brute_force": "Authentication keeps failing for one subscriber",
    "impossible_travel": "A UE turns up in distant cells faster than anyone could move",
    "ping_pong": "Constant handovers back and forth between two cells",
    "spoofing": "One identity is active in two places at once",
    "imsi_catching": "The connection drops and returns constantly without any movement",
}

st.set_page_config(page_title="5G Trust Monitor", page_icon="📡", layout="wide")
# The default size cuts off words such as "Malicious" in narrow columns.
st.html("<style>[data-testid='stMetricValue'] {font-size: 1.6rem}</style>")


# -- data -------------------------------------------------------------------
def get(path, **params):
    headers = {"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}
    r = httpx.get(NWDAF + path, params=params, headers=headers, timeout=10)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()


def fleet() -> pd.DataFrame | None:
    """Newest assessment of every UE, or None after telling the reader why not."""
    try:
        rows = get("/trust/v1/ues")["ues"]
    except httpx.HTTPError as e:
        st.error(f"Cannot reach the NWDAF at {NWDAF}: {e}")
        return None
    if not rows:
        st.info("No telemetry yet. Try `make demo`.")
        return None
    df = frame(rows)
    df["live"] = df["ts"] > time.time() - LIVE_S
    made_up = int((df["source"] == "synthetic").sum())
    if made_up:
        st.warning(f"{made_up} of {len(df)} UEs are synthetic, not captured from a network.")
    return df


def frame(rows):
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["ts"], unit="s", utc=True).dt.tz_convert(st.context.timezone or "UTC")
    return df


@st.cache_data(ttl=4, show_spinner=False)
def answers(url):
    try:
        return httpx.get(url, timeout=2).is_success
    except httpx.HTTPError:
        return False


def evaluation():
    return json.loads(METRICS.read_text()) if METRICS.exists() else None


# -- drawing ----------------------------------------------------------------
def style(fig, height=280, legend=False, hover="x unified"):
    fig.update_layout(
        height=height, margin=dict(l=8, r=8, t=45 if legend else 30, b=8), plot_bgcolor=SURFACE, paper_bgcolor=SURFACE,
        font=dict(color=MUTED, size=13), showlegend=legend, hovermode=hover, bargap=0.35,
        legend=dict(orientation="h", y=1.02, yanchor="bottom", x=0))
    fig.update_xaxes(gridcolor=GRID, linecolor=AXIS, zeroline=False, showgrid=False)
    fig.update_yaxes(gridcolor=GRID, linecolor=AXIS, zeroline=False)
    return fig


def show(fig, key):
    st.plotly_chart(fig, key=key, config={"displayModeBar": False})


def bars(items, key, height=280):
    """Horizontal SHAP bars: (text, value, tooltip) with the largest on top."""
    items = items[::-1]
    fig = go.Figure(go.Bar(
        x=[v for _, v, _ in items], y=[t for t, _, _ in items], orientation="h",
        marker_color=[ORANGE if v > 0 else BLUE for _, v, _ in items],
        customdata=[h for _, _, h in items], hovertemplate="%{customdata}<extra></extra>"))
    fig.add_vline(x=0, line=dict(color=AXIS, width=1))
    style(fig, height, hover="closest")
    fig.update_yaxes(automargin=True, tickfont=dict(color=INK))
    show(fig, key)


def topology(df):
    topo = Topology.load()
    fig = go.Figure()
    for c in topo.cells.values():
        fig.add_scatter3d(x=[c["x"]] * 2, y=[c["y"]] * 2, z=[0, 100], mode="lines+text",
                          line=dict(color=BLUE, width=6), text=["", f"{c['gnb']}<br>TAC {c['tac']}"],
                          textfont=dict(color=INK, size=12), textposition="top center",
                          hoverinfo="skip", showlegend=False)
    placed = df[df["cell"].isin(topo.ids)].sort_values("supi")
    at = {}
    for cell, g in placed.groupby("cell"):
        c = topo.cells[cell]
        turn = np.linspace(0, 2 * np.pi, len(g), endpoint=False)
        at.update({u: (c["x"] + 26 * np.cos(a), c["y"] + 26 * np.sin(a)) for u, a in zip(g["supi"], turn)})
    for level, text in LEVELS.items():
        g = placed[placed["level"] == level]
        if len(g):
            fig.add_scatter3d(
                x=[at[u][0] for u in g["supi"]], y=[at[u][1] for u in g["supi"]], z=g["trust"],
                mode="markers", name=text.split(" ", 1)[1],
                marker=dict(size=6, color=COLORS[level], symbol=SYMBOLS[level], line=dict(color=SURFACE, width=1)),
                customdata=np.stack([g["supi"], g["verdict"].map(NAMES)], 1),
                hovertemplate="%{customdata[0]}<br>trust %{z:.0f}, %{customdata[1]}<extra></extra>")
    axis = dict(backgroundcolor=SURFACE, gridcolor=GRID, color=MUTED, showspikes=False)
    style(fig, 470, legend=True, hover="closest")
    fig.update_layout(margin=dict(l=0, r=0, t=0, b=0), legend=dict(y=1, yanchor="top", x=0), scene=dict(
        xaxis=dict(title="x (m)", range=[-40, 215], **axis), yaxis=dict(title="y (m)", range=[-40, 215], **axis),
        zaxis=dict(title="Trust", range=[0, 125], tickvals=[0, 40, 70, 100], **axis),
        aspectratio=dict(x=1.1, y=1.1, z=.75), camera=dict(eye=dict(x=1.5, y=-1.65, z=.8), center=dict(x=0, y=0, z=-.15))))
    show(fig, "topology")
    st.caption("Height is the trust score. Each UE is drawn around its serving cell; its exact position is not known.")


def refreshing(draw):
    """Redraw on the interval chosen in the sidebar."""
    every = st.session_state.get("interval", 5) if st.session_state.get("auto", True) else None
    st.fragment(run_every=every)(draw)()


# -- pages ------------------------------------------------------------------
def overview():
    st.title("5G Trust Monitor: Overview")
    refreshing(_overview)


def _overview():
    df = fleet()
    if df is None:
        health(None)
        return
    live = df[df["live"]]
    try:
        events = sum(float(line.rsplit(" ", 1)[1]) for line in httpx.get(NWDAF + "/metrics", timeout=5).text.splitlines()
                     if line.startswith("uetrust_events_total{"))
    except httpx.HTTPError:
        events = float("nan")
    cols = st.columns(6)
    cols[0].metric("Live UEs", len(live), help=f"Assessed in the last {LIVE_S} seconds")
    for c, level in zip(cols[1:4], ("trusted", "uncertain", "malicious")):
        c.metric(LEVELS[level], int((live["level"] == level).sum()))
    cells = set(live["cell"]) & set(Topology.load().ids)
    cols[4].metric("Active gNBs", len(cells))
    cols[5].metric("Events", f"{events:,.0f}", help="Received since the NWDAF started")

    alarms = live[(live["level"] != "trusted") & (live["verdict"] != NORMAL)]
    if len(alarms):
        found = alarms["verdict"].map(NAMES).value_counts()
        st.error(f"**{len(found)} attack type{'s' * (len(found) > 1)} detected.** "
                 + ", ".join(f"{k} ({n} UE{'s' * (n > 1)})" for k, n in found.items()))
    elif len(live):
        st.success("No attack in progress.")

    left, right = st.columns([2, 1], gap="large")
    with left:
        st.subheader("Network topology")
        topology(live)
    with right:
        health(live)
    st.subheader("UEs, least trusted first")
    st.dataframe(pd.DataFrame({
        "UE": df["supi"], "Trust": df["trust"], "Level": df["level"].map(LEVELS),
        "Behaviour": df["verdict"].map(NAMES), "Recommended action": df["action"].str.capitalize(),
        "Cell": df["cell"], "Last seen": df["time"], "Source": df["source"]}),
        hide_index=True, width="stretch", column_config={
            "Trust": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%.0f"),
            "Last seen": st.column_config.DatetimeColumn(format="D MMM, HH:mm:ss")})


def health(live):
    st.subheader("System health")
    try:
        status = get("/status")
    except httpx.HTTPError:
        status = None
    core = (status or {}).get("core")
    rows = [("NWDAF", "Active" if status else None), ("Scoring service", "Active" if answers(ML + "/healthz") else None),
            ("Prometheus", "Active" if answers(PROMETHEUS + "/-/healthy") else None)]
    for key, name, good in (("amf", "AMF events", "Subscribed"), ("smf", "SMF events", "Subscribed"),
                            ("nrf", "NRF", "Registered")):
        if core and key in core:
            rows.append((name, good if core[key] else None))
        else:
            rows.append((name, "Not configured"))
    marks = {None: "🔴", "Not configured": "⚪"}
    st.markdown("  \n".join(f"{marks.get(s, '🟢')} **{n}**: {s or 'not answering'}" for n, s in rows))
    st.subheader("gNodeB status")
    seen = set(live["cell"]) if live is not None else set()
    st.markdown("  \n".join(
        f"{'🟢' if k in seen else '⚪'} **{c['gnb']}** ({c['ip']}, TAC {c['tac']}): {'Active' if k in seen else 'Idle'}"
        for k, c in Topology.load().cells.items()))


def scenarios():
    st.title("Attack Scenarios")
    refreshing(_scenarios)
    quality()


def _scenarios():
    df = fleet()
    live = df[df["live"] & (df["level"] != "trusted")] if df is not None else pd.DataFrame({"verdict": [], "supi": []})
    kinds = [*CLASSES[1:], "unknown_anomaly"]
    st.dataframe(pd.DataFrame([{
        "Attack": NAMES[k], "What it looks like": LOOKS_LIKE.get(k, "Unusual, but like none of the known attacks"),
        "UEs now": int((live["verdict"] == k).sum()),
        "Which": ", ".join(s[-6:] for s in live.loc[live["verdict"] == k, "supi"]),
        "Try it": f"scripts/simulate.py {k if k in CLASSES else UNSEEN[0]}"} for k in kinds]),
        hide_index=True, width="stretch")


def quality():
    m = evaluation()
    st.header("How well the model recognises them")
    if m is None:
        st.info("No evaluation yet. Run `make train`.")
        return
    if m["warning"]:
        st.warning("These numbers come from synthetic data. They show that the pipeline works, "
                   "not how it would perform on a 5G network.")
    best = m["test"][m["primary_model"]]["per_class"]
    caught = {**m["trust_test"], **m.get("unseen_attacks", {})}
    st.dataframe(pd.DataFrame([{
        "Attack": NAMES[k] + ("" if k in CLASSES else " (never trained on)"),
        "Precision": best.get(k, {}).get("precision"), "Recall": best.get(k, {}).get("recall"),
        "Attacks": v["episodes"], "Flagged": v["flagged"], "Reached malicious": v["reached_malicious"],
        "Median seconds to flag": v["median_seconds_to_flag"]} for k, v in caught.items() if k != "benign"]),
        hide_index=True, width="stretch", column_config={
            c: st.column_config.NumberColumn(format="%.2f") for c in ("Precision", "Recall")})
    b = m["trust_test"]["benign"]
    st.caption(f"On UEs held out of training. Normal UEs spent {b['share_windows_below_trusted']:.1%} of windows "
               f"below trusted and {b['share_windows_malicious']:.1%} malicious.")
    left, right = st.columns(2, gap="large")
    with left:
        st.subheader("Classifiers compared")
        names = {"random_forest": "Random Forest", "xgboost": "XGBoost", "threshold_rules": "Hand-written rules"}
        st.dataframe(pd.DataFrame([{
            "Model": names[k] + (" (in use)" if k == m["primary_model"] else ""), "Macro F1": r["macro_f1"],
            "95% interval": "{:.2f} to {:.2f}".format(*r["macro_f1_ci95"])} for k, r in m["test"].items()]),
            hide_index=True, width="stretch",
            column_config={"Macro F1": st.column_config.NumberColumn(format="%.2f")})
    with right:
        st.subheader("What the model looks at")
        cls = st.selectbox("Class", CLASSES[1:], format_func=NAMES.get)
        bars([(t["text"], t["mean_abs_shap"], f"mean absolute SHAP {t['mean_abs_shap']:.3f}")
              for t in m["shap_importance"][cls][:8]], "importance", 320)


def inspector():
    st.title("UE Inspector")
    try:
        known = [u["supi"] for u in get("/trust/v1/ues")["ues"]]
    except httpx.HTTPError as e:
        st.error(f"Cannot reach the NWDAF at {NWDAF}: {e}")
        return
    if not known:
        st.info("No telemetry yet. Try `make demo`.")
        return
    asked = st.query_params.get("ue")
    supi = st.selectbox("UE, least trusted first", known, index=known.index(asked) if asked in known else 0)
    refreshing(lambda: _inspector(supi))


def _inspector(supi):
    try:
        data = get(f"/trust/v1/ues/{supi}", limit=240)
    except httpx.HTTPError as e:
        st.error(f"Cannot reach the NWDAF at {NWDAF}: {e}")
        return
    if data is None:
        st.info("This UE has no recent telemetry.")
        return
    df, now = frame(data["history"]), data["history"][-1]
    if now["source"] == "synthetic":
        st.warning("This UE is synthetic, not captured from a network.")
    cols = st.columns([1, 1.3, 2.4, 1.8, 1.3])
    cols[0].metric("Trust", f"{now['trust']:.0f} / 100")
    cols[1].metric("Level", LEVELS[now["level"]])
    cols[2].metric("Behaviour", NAMES[now["verdict"]])
    cols[3].metric("Recommended action", now["action"].capitalize())
    cols[4].metric("Cell", now["cell"] or "unknown")

    st.subheader("Trust over time")
    fig = go.Figure(go.Scatter(x=df["time"], y=df["trust"], mode="lines", line=dict(color=BLUE, width=2),
                               customdata=df["verdict"].map(NAMES),
                               hovertemplate="Trust %{y:.0f}, %{customdata}<extra></extra>"))
    for y, text in ((TRUSTED, f"Trusted from {TRUSTED:.0f}"), (MALICIOUS, f"Malicious below {MALICIOUS:.0f}")):
        fig.add_hline(y=y, line=dict(color=AXIS, width=1, dash="dot"), annotation_text=text,
                      annotation_position="top right", annotation_font_color=MUTED)
    fig.update_yaxes(range=[0, 102])
    show(style(fig), "trust")

    left, right = st.columns(2, gap="large")
    with left:
        st.subheader("Why")
        pick = st.radio("Explain", ["Latest window", "Riskiest window"], horizontal=True, label_visibility="collapsed")
        row = df.iloc[-1] if pick == "Latest window" else df.loc[df["risk"].idxmax()]
        st.caption(f"{row['time']:%H:%M:%S}. SHAP evidence for (right) or against (left) "
                   f"{NAMES[row['explained_class']]}. "
                   + ("The alarm itself came from the Isolation Forest, which SHAP does not explain here."
                      if row["verdict"] == "unknown_anomaly" else ""))
        bars([(r["text"], r["contribution"], f"value {r['value']:.3g}, contribution {r['contribution']:.3f}")
              for r in row["reasons"]], "why")
    with right:
        st.subheader("Signalling")
        st.caption("Events per 5 second window")
        w = pd.json_normalize(df["counters"])
        fig = go.Figure()
        for col, text, color in (("reg_count_5s", "Registrations", BLUE),
                                 ("auth_fail_count_5s", "Failed auth.", ORANGE),
                                 ("moves", "Cell changes", AQUA)):
            y = w["handover_count_5s"] + w["cell_jumps_5s"] if col == "moves" else w[col]
            fig.add_scatter(x=df["time"], y=y, name=text, mode="lines", line=dict(color=color, width=2, shape="hv"))
        fig.update_yaxes(rangemode="tozero")
        show(style(fig, legend=True), "signalling")
    with st.expander("Events of the last 5 minutes"):
        if data["events"]:
            st.dataframe(frame(data["events"])[["time", "event", "cell"]].iloc[::-1], hide_index=True,
                         column_config={"time": st.column_config.DatetimeColumn(format="HH:mm:ss.SSS")})
        else:
            st.write("None.")


page = st.navigation([st.Page(overview, title="Overview", icon="🏠", default=True),
                      st.Page(scenarios, title="Attack Scenarios", icon="🔴"),
                      st.Page(inspector, title="UE Inspector", icon="🛡️")])
with st.sidebar:
    st.markdown("### 📡 5G Trust Monitor")
    st.caption("free5GC · UERANSIM · NWDAF")
    st.toggle("Auto-refresh", value=True, key="auto")
    st.slider("Refresh interval (s)", 2, 30, 5, key="interval")
page.run()
