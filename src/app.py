"""Streamlit dashboard for the Group 7 IDS. Run: streamlit run src/app.py"""
import pandas as pd
import streamlit as st

from detect import (BASE_DIR, MITIGATION_MAP, MODEL_FILES, MODELS_DIR,
                    detect_flows, summarize_results)

st.set_page_config(page_title="AI-Powered IDS", layout="wide",
                   initial_sidebar_state="collapsed")
st.markdown("""
    <style>
        [data-testid="stSidebar"], [data-testid="collapsedControl"], [data-testid="stExpandSidebarButton"] {display: none;}
    </style>
""", unsafe_allow_html=True)

DEMO = BASE_DIR / "data/splits/demo_sample.csv"

# Theme state
if "dark_mode" not in st.session_state:
    st.session_state.dark_mode = st.get_option("theme.base") == "dark"
dark = st.session_state.dark_mode
if dark:  # saved figures have white backgrounds
    st.html("<style>[data-testid='stImage'] img {filter: invert(.9) hue-rotate(180deg)}</style>")

# Top navigation bar
nav1, nav2, nav3, spacer, theme_col = st.columns([2, 2, 2, 3, 1])
with nav1:
    st.page_link("app.py", label="Traffic Analysis", icon=":material/dashboard:")
with nav2:
    st.page_link("pages/1_manual_entry.py", label="Manual Detection", icon=":material/edit_note:")
with nav3:
    st.page_link("pages/2_live_feed.py", label="Live Feed", icon=":material/sensors:")
with theme_col:
    if st.button(" ", icon=":material/light_mode:" if dark else ":material/dark_mode:",
                 help="Switch theme", width="stretch"):
        st.session_state.dark_mode = not dark
        st._config.set_option("theme.base", "dark" if st.session_state.dark_mode else "light")
        st.rerun()

st.divider()

st.title("AI-Powered Intrusion Detection System")
st.caption("Offline analysis of flow records. Predictions are not confirmed attacks.")

# Model choice: kept in "model_name" so other pages can read it
available = [n for n, (f, m) in MODEL_FILES.items()
             if (MODELS_DIR / f).exists() and (MODELS_DIR / m).exists()]
if not available:
    st.error("No saved model found in the models folder.")
    st.stop()
current = st.session_state.get("model_name")
model_name = st.radio("Detection model", available,
                      index=available.index(current) if current in available else 0,
                      key="model_choice", horizontal=True)
st.session_state.model_name = model_name

upload = st.file_uploader("Upload a flow CSV (no file: the demo sample is used)", type="csv")

try:
    data = pd.read_csv(upload if upload else DEMO)
    if data.empty:
        raise ValueError("The CSV has no data rows.")
    results = detect_flows(data, model_name=model_name)
except (ValueError, OSError) as exc:
    st.error(f"Could not analyse this file. {exc}")
    st.stop()

overview, alerts, mitigation, model = st.tabs(
    ["Traffic overview", "Alerts", "Mitigation", "Model and limitations"])

with overview:
    s = summarize_results(results)
    labels = ["Total flows", "Normal", "DDoS", "Brute-force", "Suspicious %"]
    for col, label, value in zip(st.columns(5), labels, s.values()):
        col.metric(label, value)
    st.subheader("Flows per predicted class")
    st.bar_chart(results["predicted_class"].value_counts())
    if results["Destination Port"].notna().any():
        st.subheader("Top destination ports of suspicious flows")
        ports = results.loc[results["predicted_class"] != "Normal", "Destination Port"].dropna()
        if ports.empty:
            st.write("No suspicious flows.")
        else:
            st.bar_chart(ports.astype(int).astype(str).value_counts().head(8))
    st.subheader("Packet rate spikes")
    rate = results["Flow Packets/s"].clip(lower=0)
    window = max(5, len(rate) // 100)
    st.line_chart(pd.DataFrame(
        {"Rolling median packets/s": rate.rolling(window, min_periods=1).median()}))
    st.caption("Plotted in file row order, not time: the data has no timestamps.")

with alerts:
    chosen = st.multiselect("Predicted class", ["DDoS", "Brute-force", "Normal"],
                            ["DDoS", "Brute-force"])
    min_conf = st.slider("Minimum confidence", 0.0, 1.0, 0.0, 0.01)
    view = results[results["predicted_class"].isin(chosen) & (results["confidence"] >= min_conf)]
    st.write(f"{len(view)} flows shown")
    st.dataframe(view, hide_index=True)
    st.download_button("Download shown alerts", view.to_csv(index=False), "alerts.csv", "text/csv")
    st.info("Flow data has no failed-login counts, so brute-force alerts rest on flow behaviour only.")

with mitigation:
    for name in ["DDoS", "Brute-force", "Normal"]:
        st.subheader(name)
        st.write(MITIGATION_MAP[name])
    st.warning("Verify an alert before blocking an IP address: blocking can cut off legitimate "
               "users. This system never blocks automatically.")

with model:
    st.subheader("Held-out test set (171,799 flows, 45 features)")
    st.table(pd.DataFrame(
        {"Macro F1": [0.9986, 0.9983, 0.9992], "MCC": [0.9993, 0.9993, 0.9996],
         "Brute-force recall": [0.9971, 0.9920, 0.9978], "Normal false positives": [14, 9, 6]},
        index=["Decision Tree", "Random Forest", "XGBoost (default)"]))
    for fig in ["fig7_test_confusion_matrices.png", "fig8_test_roc_curves.png"]:
        st.image(str(BASE_DIR / "figures" / fig))
    st.subheader("Method")
    st.write("CIC-IDS2017, stratified 70/15/15 split, seed 42, class weighting, no oversampling. "
             "Destination Port is shown in alerts but is not a model input.")
    st.subheader("Limitations")
    st.markdown("- Lab data from a few attack sessions; a random split can make scores optimistic.\n"
                "- No source IPs or timestamps, so no per-source counts or time-based testing.\n"
                "- Only DDoS, FTP-Patator and SSH-Patator attacks are covered. No live capture.")
