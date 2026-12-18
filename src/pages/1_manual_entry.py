
import altair as alt
import pandas as pd
import streamlit as st
import xgboost as xgb

from detect import BASE_DIR, MITIGATION_MAP, detect_flows, load_artifacts

st.set_page_config(
    page_title="Manual Detection",
    layout="wide"
)


st.html("""
<style>
.result-card {
    padding: 22px;
    border-radius: 12px;
    border: 1px solid;
    margin-bottom: 15px;
}

.result-title {
    font-size: 13px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 1px;
    opacity: 0.8;
}

.result-value {
    font-size: 30px;
    font-weight: 750;
    margin-top: 8px;
}

.result-normal {
    background: rgba(34, 197, 94, 0.10);
    border-color: #22c55e;
}

.result-ddos {
    background: rgba(239, 68, 68, 0.10);
    border-color: #ef4444;
}

.result-brute {
    background: rgba(249, 115, 22, 0.10);
    border-color: #f97316;
}

.confidence-card {
    background: rgba(59, 130, 246, 0.08);
    border: 1px solid #3b82f6;
    padding: 22px;
    border-radius: 12px;
    margin-bottom: 15px;
}

.section-card {
    border: 1px solid rgba(128, 128, 128, 0.35);
    border-radius: 12px;
    padding: 18px;
    margin: 15px 0;
}
</style>
""")
st.markdown("""
    <style>
        [data-testid="stSidebar"] {
            display: none;
        }

        [data-testid="collapsedControl"] {
            display: none;
        }
    </style>
""", unsafe_allow_html=True)


DEMO = BASE_DIR / "data/splits/demo_sample.csv"

st.set_page_config(page_title="Manual Detection", layout="wide")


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


st.title("Manual Flow Detection")
st.caption("Modify network flow features and classify them.")

model_obj, features, meta = load_artifacts()
names = meta["class_names"]

demo = pd.read_csv(DEMO)
demo_pred = detect_flows(demo)["predicted_class"]

preset = st.selectbox("Starting example", names)
row = demo[demo_pred.values == preset].iloc[0]

importance = pd.Series(model_obj.feature_importances_, index=features)
ordered = importance.sort_values(ascending=False).index.tolist()

values = {}

# Feature input section

values = row[features].to_dict()

st.subheader("Network Flow Features")

with st.form("manual_detection"):

    # Top 12 important features (always visible)
    st.markdown("**Most Important Features**")

    top_features = ordered[:12]

    for start in range(0, len(top_features), 3):
        cols = st.columns(3)

        for col, name in zip(cols, top_features[start:start + 3]):
            values[name] = col.number_input(
                name,
                value=float(row[name]),
                step=1.0,
                key=f"{preset}-{name}"
            )

    # Remaining features (collapsible)
    remaining_features = ordered[12:]

    with st.expander(f"Other {len(remaining_features)} Features"):
        for start in range(0, len(remaining_features), 3):
            cols = st.columns(3)

            for col, name in zip(cols, remaining_features[start:start + 3]):
                values[name] = col.number_input(
                    name,
                    value=float(row[name]),
                    step=1.0,
                    key=f"{preset}-{name}"
                )

    submitted = st.form_submit_button(
        "Classify Flow",
        type="primary",
        use_container_width=True
    )


# Results section: full width, below the button
if submitted:
    X = pd.DataFrame([values])[features]

    probs = model_obj.predict_proba(X)[0]
    best = int(probs.argmax())
    prediction = names[best]

    contrib = model_obj.get_booster().predict(
        xgb.DMatrix(X),
        pred_contribs=True
    )[0][best][:-1]

    why = pd.DataFrame({
        "Feature": features,
        "Effect": contrib
    })

    why = why.loc[
        why["Effect"].abs().sort_values(ascending=False).index[:8]
    ]

    st.divider()
    st.header("Detection Results")

    # Choose prediction color
    status_class = {
        "Normal": "result-normal",
        "DDoS": "result-ddos",
        "Brute-force": "result-brute"
    }.get(prediction, "result-card")

    # Prediction and confidence cards
    col1, col2 = st.columns([1.5, 1])

    with col1:
        st.html(f"""
        <div class="result-card {status_class}">
            <div class="result-title">Predicted Classification</div>
            <div class="result-value">{prediction}</div>
        </div>
        """)

    with col2:
        st.html(f"""
        <div class="confidence-card">
            <div class="result-title">Model Confidence</div>
            <div class="result-value">{probs[best]:.2%}</div>
        </div>
        """)

    # Class probabilities
    st.subheader("Class Probabilities")

    probability_cols = st.columns(len(names))

    for col, name, prob in zip(probability_cols, names, probs):
        with col:
            st.metric(name, f"{prob:.2%}")
            st.progress(float(prob))

    # Mitigation recommendation
    st.subheader("Recommended Mitigation")

    with st.container(border=True):
        if prediction == "Normal":
            st.success(MITIGATION_MAP[prediction])
        elif prediction == "DDoS":
            st.error(MITIGATION_MAP[prediction])
        else:
            st.warning(MITIGATION_MAP[prediction])

    # Feature contributions
    st.subheader("Why Did the Model Make This Prediction?")

    with st.container(border=True):
        st.caption(
            "Features pushing the prediction towards or away from "
            f"{prediction}. Positive values support the predicted class."
        )

        st.altair_chart(
            alt.Chart(why).mark_bar().encode(
                x=alt.X("Effect:Q", title="Contribution"),
                y=alt.Y(
                    "Feature:N",
                    sort=None,
                    title=None,
                    axis=alt.Axis(labelLimit=250)
                ),
                color=alt.condition(
                    alt.datum.Effect > 0,
                    alt.value("#ef4444"),
                    alt.value("#22c55e")
                ),
                tooltip=["Feature", "Effect"]
            ),
            width="stretch"
        )

    st.caption(
        "Predictions are estimates, not confirmed attacks. "
        "Always verify suspicious flows before taking action."
    )
