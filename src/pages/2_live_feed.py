"""Simulated live feed: replays a saved CSV in batches. Not live packet capture."""
import pandas as pd
import streamlit as st

from detect import BASE_DIR, detect_flows

st.set_page_config(page_title="Simulated live feed", layout="wide",
                   initial_sidebar_state="collapsed")
st.markdown("""
    <style>
        [data-testid="stSidebar"], [data-testid="collapsedControl"], [data-testid="stExpandSidebarButton"] {display: none;}
    </style>
""", unsafe_allow_html=True)

# Top navigation bar (same as the main page)
dark = st.session_state.setdefault("dark_mode", st.get_option("theme.base") == "dark")
nav1, nav2, nav3, spacer, theme_col = st.columns([2, 2, 2, 3, 1])
nav1.page_link("app.py", label="Traffic Analysis", icon=":material/dashboard:")
nav2.page_link("pages/1_manual_entry.py", label="Manual Detection", icon=":material/edit_note:")
nav3.page_link("pages/2_live_feed.py", label="Live Feed", icon=":material/sensors:")
if theme_col.button(" ", icon=":material/light_mode:" if dark else ":material/dark_mode:",
                    help="Switch theme", width="stretch"):
    st.session_state.dark_mode = not dark
    st._config.set_option("theme.base", "light" if dark else "dark")
    st.rerun()
st.divider()

st.title("Simulated live feed")
model_name = st.session_state.get("model_name", "XGBoost")
st.caption(f"Replays the saved demo sample in batches using {model_name}. "
           "This is a simulation, not live network capture.")

results = detect_flows(pd.read_csv(BASE_DIR / "data/splits/demo_sample.csv"),
                       model_name=model_name)

st.session_state.setdefault("pos", 0)
left, middle, right = st.columns([2, 2, 1])
running = left.toggle("Start replay")
batch = middle.slider("Flows per second", 5, 50, 20, 5)
if right.button("Reset"):
    st.session_state.pos = 0


@st.fragment(run_every=1 if running else None)
def feed():
    if running:
        st.session_state.pos = min(st.session_state.pos + batch, len(results))
    seen = results.iloc[:st.session_state.pos]
    alerts = seen[seen["predicted_class"] != "Normal"]

    st.progress(len(seen) / len(results), text=f"{len(seen)} of {len(results)} flows")
    counts = seen["predicted_class"].value_counts()
    cols = st.columns(4)
    cols[0].metric("Flows processed", len(seen))
    for col, name in zip(cols[1:], ["Normal", "DDoS", "Brute-force"]):
        col.metric(name, int(counts.get(name, 0)))
    if seen.empty:
        st.info("Turn on Start replay to begin.")
        return

    st.subheader("Predicted flows over the replay")
    totals = pd.DataFrame({name: (seen["predicted_class"] == name).cumsum()
                           for name in ["DDoS", "Brute-force"]})
    totals.index = range(1, len(seen) + 1)
    st.line_chart(totals, x_label="Flows processed", y_label="Suspicious flows so far")

    st.subheader("Latest alerts")
    st.dataframe(alerts.iloc[::-1].head(10)[
        ["row_id", "predicted_class", "confidence", "Destination Port",
 "Flow Duration", "Flow Packets/s", "Flow Bytes/s", "alert_text"]],
        hide_index=True)
    if len(seen) == len(results):
        st.success("Replay finished. Press Reset to play it again.")


feed()
