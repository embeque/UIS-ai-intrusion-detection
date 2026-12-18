# AI-Powered Intrusion Detection System (IDS)

Group 7, Information Security, BS Data Science, MNSUAM.
Detects DDoS and brute-force (FTP/SSH-Patator) activity in flow-level network records
from CIC-IDS2017, with a local Streamlit dashboard. It only detects, alerts and suggests
mitigations. It never blocks anything, and there is no live packet capture.

## Setup (Python 3.12 or newer)

```bash
git clone https://github.com/embeque/UIS-ai-intrusion-detection.git
cd UIS-ai-intrusion-detection
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

With uv instead: After moving in folder, `uv sync`, then prefix commands with `uv run` or source with the same command.

## Run the dashboard

```bash
streamlit run src/app.py
```

It loads the saved models in `models/` (XGBoost default, Random Forest optional), so no
dataset or retraining is needed. Without an upload it uses `data/splits/demo_sample.csv`.

## Command-line detection

```bash
python src/detect.py data/splits/demo_sample.csv
```

The CSV needs the 45 feature columns listed in `models/selected_features.json`
(`cols_sel_45`). Missing columns, text, NaN or infinite values are rejected.

## Project layout

- `src/` : `prepare_data.py`, `detect.py` (detection module), `app.py` and `pages/` (dashboard)
- `notebooks/` : 01 EDA, 02 first test, 03 split audit, 04 train and validate, 05 test evaluation
- `models/` : saved models, feature list, metadata
- `data/splits/` : split row IDs and demo files; `data/processed/` : cleaning logs
- `figures/` : report figures

## Reproducing from scratch

The raw CSVs and `ids_processed.csv` are too large for GitHub. Download the CIC-IDS2017
CSVs (Monday, Tuesday and Friday-Afternoon-DDoS) into `data/raw/`, run
`python src/prepare_data.py`, then run notebooks 01 to 05 in order. All random seeds are 42.

## Data and ethics

Only the public CIC-IDS2017 dataset is used. No real organisational logs and no attack
simulations on any network. AI tool use is disclosed in the report.
