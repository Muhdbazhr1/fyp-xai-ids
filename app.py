import streamlit as st
import pandas as pd
import numpy as np
import joblib
import shap
import os
import inspect
import requests
import ipaddress
import random
from datetime import datetime, timedelta
from dotenv import load_dotenv
from groq import Groq
import plotly.graph_objects as go

load_dotenv()
st.set_page_config(page_title="Sentinel XAI Dashboard", layout="wide", page_icon="🛡️")

# ============================================================
# SECRETS
# ============================================================
def get_secret(key):
    try:
        return st.secrets.get(key, None)
    except Exception:
        return None

GROQ_API_KEY = os.getenv("GROQ_API_KEY") or get_secret("GROQ_API_KEY")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY") or get_secret("ABUSEIPDB_KEY")
client = Groq(api_key=GROQ_API_KEY)

# ============================================================
# THEME
# ============================================================
DARK = dict(bg="#080F1E", sidebar="#0B1426", card="#111F35", card_alt="#172944",
            border="rgba(148,163,184,.14)", primary="#38BDF8", secondary="#2563EB",
            benign="#10B981", malicious="#EF4444", warning="#F59E0B", purple="#A855F7",
            text="#F8FAFC", text_muted="#94A3B8", text_faint="#64748B")
LIGHT = dict(bg="#F1F5F9", sidebar="#FFFFFF", card="#FFFFFF", card_alt="#F8FAFC",
             border="#E2E8F0", primary="#0284C7", secondary="#2563EB",
             benign="#16A34A", malicious="#DC2626", warning="#D97706", purple="#9333EA",
             text="#0F172A", text_muted="#64748B", text_faint="#94A3B8")

if "theme" not in st.session_state:
    st.session_state.theme = "Dark"

with st.sidebar:
    st.session_state.theme = st.radio("Appearance", ["Dark", "Light"],
                                       index=0 if st.session_state.theme == "Dark" else 1, horizontal=True)

C = DARK if st.session_state.theme == "Dark" else LIGHT

st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600;700&display=swap');
html, body, [class*="css"] {{ font-family:'Inter',sans-serif; }}
.stApp {{ background:{C['bg']}; color:{C['text']}; }}
section[data-testid="stSidebar"] {{ background:{C['sidebar']}; border-right:1px solid {C['border']}; }}
.mono {{ font-family:'JetBrains Mono',monospace; }}
.sn-header {{ background:linear-gradient(135deg,{C['primary']}22,{C['purple']}22); border:1px solid {C['border']};
  border-radius:16px; padding:20px 24px; margin-bottom:18px; }}
.sn-header h1 {{ margin:0; font-size:24px; font-weight:800; }}
.sn-header p {{ margin:4px 0 0; color:{C['text_muted']}; font-size:13px; }}
.kpi-card {{ background:{C['card']}; border:1px solid {C['border']}; border-radius:14px; padding:16px;
  transition:transform .15s ease, box-shadow .15s ease; }}
.kpi-card:hover {{ transform:translateY(-2px); box-shadow:0 8px 20px rgba(0,0,0,.25); }}
.kpi-label {{ font-size:12px; color:{C['text_muted']}; font-weight:600; text-transform:uppercase; letter-spacing:.04em; }}
.kpi-value {{ font-size:28px; font-weight:800; color:{C['text']}; margin-top:4px; }}
.meta-card {{ background:{C['card_alt']}; border:1px solid {C['border']}; border-radius:12px; padding:14px 18px; }}
.explanation-card {{ background:{C['card_alt']}; border:1px solid {C['border']}; border-radius:12px; padding:16px 18px;
  font-size:14px; line-height:1.6; }}
.engine-card {{ background:{C['card_alt']}; border:1px solid {C['border']}; border-radius:12px; padding:14px; }}
.badge {{ display:inline-block; padding:4px 12px; border-radius:8px; font-weight:700; font-size:13px; }}
.alert-row {{ background:{C['card_alt']}; border:1px solid {C['border']}; border-radius:10px; padding:10px 14px; margin-bottom:8px; }}
div[data-testid="stDataFrame"] {{ border-radius:12px; overflow:hidden; border:1px solid {C['border']}; }}
.stButton>button {{ border-radius:8px; font-weight:600; }}
</style>
""", unsafe_allow_html=True)

st.markdown(f"""
<div class="sn-header">
  <h1>🛡️ Sentinel XAI Dashboard</h1>
  <p>Random Forest &middot; SHAP &middot; LLM explanation pipeline &middot; <b style="color:{C['warning']}">XAI-Driven IDS FYP</b></p>
</div>
""", unsafe_allow_html=True)

# ============================================================
# RENAME_MAP — paste your full working dict from explore.ipynb.
# IMPORTANT: it must also map the cicflowmeter metadata columns
# (src_ip, dst_ip, protocol, timestamp) to "Source IP",
# "Destination IP", "Protocol", "Timestamp" — those are the ones
# that were showing as N/A for Real Attack Simulation uploads.
# ============================================================
RENAME_MAP = {
    'dst_port': 'Destination Port', 'flow_duration': 'Flow Duration',
    'tot_fwd_pkts': 'Total Fwd Packets', 'tot_bwd_pkts': 'Total Backward Packets',
    # metadata columns cicflowmeter actually outputs — add/adjust names if yours differ
    'src_ip': 'Source IP', 'dst_ip': 'Destination IP',
    'src_port': 'Source Port', 'protocol': 'Protocol', 'timestamp': 'Timestamp',
     'totlen_fwd_pkts': 'Total Length of Fwd Packets',
        'totlen_bwd_pkts': 'Total Length of Bwd Packets',
        'fwd_pkt_len_max': 'Fwd Packet Length Max',
        'fwd_pkt_len_min': 'Fwd Packet Length Min',
        'fwd_pkt_len_mean': 'Fwd Packet Length Mean',
        'fwd_pkt_len_std': 'Fwd Packet Length Std',
        'bwd_pkt_len_max': 'Bwd Packet Length Max',
        'bwd_pkt_len_min': 'Bwd Packet Length Min',
        'bwd_pkt_len_mean': 'Bwd Packet Length Mean',
        'bwd_pkt_len_std': 'Bwd Packet Length Std',
        'flow_byts_s': 'Flow Bytes/s',
        'flow_pkts_s': 'Flow Packets/s',
        'flow_iat_mean': 'Flow IAT Mean',
        'flow_iat_std': 'Flow IAT Std',
        'flow_iat_max': 'Flow IAT Max',
        'flow_iat_min': 'Flow IAT Min',
        'fwd_iat_tot': 'Fwd IAT Total',
        'fwd_iat_mean': 'Fwd IAT Mean',
        'fwd_iat_std': 'Fwd IAT Std',
        'fwd_iat_max': 'Fwd IAT Max',
        'fwd_iat_min': 'Fwd IAT Min',
        'bwd_iat_tot': 'Bwd IAT Total',
        'bwd_iat_mean': 'Bwd IAT Mean',
        'bwd_iat_std': 'Bwd IAT Std',
        'bwd_iat_max': 'Bwd IAT Max',
        'bwd_iat_min': 'Bwd IAT Min',
        'fwd_psh_flags': 'Fwd PSH Flags',
        'bwd_psh_flags': 'Bwd PSH Flags',
        'fwd_urg_flags': 'Fwd URG Flags',
        'bwd_urg_flags': 'Bwd URG Flags',
        'fwd_header_len': 'Fwd Header Length',
        'bwd_header_len': 'Bwd Header Length',
        'fwd_pkts_s': 'Fwd Packets/s',
        'bwd_pkts_s': 'Bwd Packets/s',
        'pkt_len_min': 'Min Packet Length',
        'pkt_len_max': 'Max Packet Length',
        'pkt_len_mean': 'Packet Length Mean',
        'pkt_len_std': 'Packet Length Std',
        'pkt_len_var': 'Packet Length Variance',
        'fin_flag_cnt': 'FIN Flag Count',
        'syn_flag_cnt': 'SYN Flag Count',
        'rst_flag_cnt': 'RST Flag Count',
        'psh_flag_cnt': 'PSH Flag Count',
        'ack_flag_cnt': 'ACK Flag Count',
        'urg_flag_cnt': 'URG Flag Count',
        'cwr_flag_count': 'CWE Flag Count',
        'ece_flag_cnt': 'ECE Flag Count',
        'down_up_ratio': 'Down/Up Ratio',
        'pkt_size_avg': 'Average Packet Size',
        'fwd_byts_b_avg': 'Fwd Avg Bytes/Bulk',
        'fwd_pkts_b_avg': 'Fwd Avg Packets/Bulk',
        'fwd_blk_rate_avg': 'Fwd Avg Bulk Rate',
        'bwd_byts_b_avg': 'Bwd Avg Bytes/Bulk',
        'bwd_pkts_b_avg': 'Bwd Avg Packets/Bulk',
        'bwd_blk_rate_avg': 'Bwd Avg Bulk Rate',
        'subflow_fwd_pkts': 'Subflow Fwd Packets',
        'subflow_fwd_byts': 'Subflow Fwd Bytes',
        'subflow_bwd_pkts': 'Subflow Bwd Packets',
        'subflow_bwd_byts': 'Subflow Bwd Bytes',
        'init_fwd_win_byts': 'Init_Win_bytes_forward',
        'init_bwd_win_byts': 'Init_Win_bytes_backward',
        'fwd_act_data_pkts': 'act_data_pkt_fwd',
        'fwd_seg_size_min': 'min_seg_size_forward',
        'active_mean': 'Active Mean',
        'active_std': 'Active Std',
        'active_max': 'Active Max',
        'active_min': 'Active Min',
        'idle_mean': 'Idle Mean',
        'idle_std': 'Idle Std',
        'idle_max': 'Idle Max',
        'idle_min': 'Idle Min',
    # >>> PASTE THE REST OF YOUR WORKING FEATURE rename_map FROM explore.ipynb HERE <<<
}

PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}
ALERT_LOG_PATH = "alert_history.csv"

def load_alert_log():
    if os.path.exists(ALERT_LOG_PATH):
        df = pd.read_csv(ALERT_LOG_PATH)
        if "investigated" not in df.columns:
            df["investigated"] = False
        return df
    return pd.DataFrame(columns=["timestamp", "src_ip", "dst_ip", "dst_port", "protocol",
                                  "predicted_class", "confidence", "investigated"])

def append_alert_log(row):
    df = load_alert_log()
    row["investigated"] = False
    df = pd.concat([df, pd.DataFrame([row])], ignore_index=True)
    df.to_csv(ALERT_LOG_PATH, index=False)

def save_alert_log(df):
    df.to_csv(ALERT_LOG_PATH, index=False)

import os
import requests

MODEL_PATH = "rf_model_v4.pkl"
MODEL_URL = "https://github.com/Muhdbazhr1/fyp-xai-ids/releases/download/v4-model/rf_model_v4.pkl"

@st.cache_resource
def load_model():
    if not os.path.exists(MODEL_PATH):
        with st.spinner("Downloading model (first run only)..."):
            r = requests.get(MODEL_URL, stream=True, timeout=60)
            r.raise_for_status()
            with open(MODEL_PATH, "wb") as f:
                for chunk in r.iter_content(chunk_size=8192):
                    f.write(chunk)
    return joblib.load(MODEL_PATH)

model = load_model()
explainer = shap.TreeExplainer(model)

def load_and_prep_realattack(raw_df, _model):
    df = raw_df.rename(columns=RENAME_MAP)
    if 'Fwd Packet Length Mean' in df.columns:
        df['Avg Fwd Segment Size'] = df['Fwd Packet Length Mean']
        df['Avg Bwd Segment Size'] = df['Bwd Packet Length Mean']
        df['Fwd Header Length.1'] = df['Fwd Header Length']
    if 'Protocol' in df.columns:
        df['Protocol'] = df['Protocol'].apply(lambda v: PROTO_MAP.get(v, v) if not isinstance(v, str) else v)
    meta_cols = [c for c in ["Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol", "Timestamp"] if c in df.columns]
    meta = df[meta_cols].copy() if meta_cols else pd.DataFrame(index=df.index)
    X = df[list(_model.feature_names_in_)].copy()
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    return meta.reset_index(drop=True), X.reset_index(drop=True)

def split_cicids_sample(raw_df, _model):
    """The public CICIDS2017 CSVs strip real Source IP / Protocol / Timestamp for
    privacy — only Destination Port survives (it's a model feature). We synthesize
    plausible demo values so the metadata card isn't blank, clearly labelled below."""
    rng = random.Random(42)
    n = len(raw_df)
    synth_src = [f"10.0.0.{rng.randint(2, 250)}" for _ in range(n)]
    base_time = datetime(2017, 7, 5, 9, 0, 0)
    synth_ts = [(base_time + timedelta(seconds=rng.randint(0, 86400))).strftime("%Y-%m-%d %H:%M:%S") for _ in range(n)]

    meta = pd.DataFrame(index=raw_df.index)
    meta["Source IP"] = synth_src
    meta["Destination IP"] = "192.168.10.50"
    if "Destination Port" in raw_df.columns:
        meta["Destination Port"] = raw_df["Destination Port"]
        meta["Protocol"] = raw_df["Destination Port"].apply(lambda p: "UDP" if p == 53 else "TCP")
    meta["Timestamp"] = synth_ts
    meta["_synthetic_meta"] = True

    X = raw_df[list(_model.feature_names_in_)].copy()
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    return meta.reset_index(drop=True), X.reset_index(drop=True)

@st.cache_data
def batch_classify(_model, X):
    preds = _model.predict(X)
    probas = _model.predict_proba(X)
    conf = probas.max(axis=1)
    return pd.DataFrame({"Predicted Class": preds, "Confidence": conf}, index=X.index)

def severity_badge(pred_class, confidence):
    is_benign = str(pred_class).upper() == "BENIGN"
    color = C["benign"] if is_benign else (C["warning"] if confidence < 0.7 else C["malicious"])
    label = "BENIGN" if is_benign else "MALICIOUS"
    st.markdown(f'<span class="badge" style="background:{color}22;color:{color};">{label} — {pred_class}</span>', unsafe_allow_html=True)
    return is_benign

def make_confidence_gauge(confidence, is_benign):
    color = C["benign"] if is_benign else C["malicious"]
    fig = go.Figure(go.Indicator(mode="gauge+number", value=confidence * 100,
                                  number={'suffix': "%", 'font': {'color': C['text']}},
                                  gauge={'axis': {'range': [0, 100], 'tickcolor': C['text_muted']},
                                         'bar': {'color': color, 'thickness': 0.3},
                                         'bgcolor': C['card_alt'], 'borderwidth': 0}))
    fig.update_layout(height=170, margin=dict(l=20, r=20, t=10, b=10), paper_bgcolor="rgba(0,0,0,0)",
                       font={'color': C['text']})
    return fig

@st.cache_data(ttl=3600)
def check_threat_intel(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private:
            return {"status": "skipped", "detail": "private/lab IP — not checked against AbuseIPDB"}
    except Exception:
        return {"status": "invalid", "detail": "not a valid IP"}
    if not ABUSEIPDB_KEY:
        return {"status": "no_key", "detail": "AbuseIPDB key not configured"}
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
                          headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                          params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=6)
        d = r.json().get("data", {})
        return {"status": "ok", "score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"),
                "country": d.get("countryCode")}
    except Exception as e:
        return {"status": "error", "detail": str(e)}

def check_repeat_offender(ip):
    log = load_alert_log()
    if log.empty or "src_ip" not in log.columns:
        return 0
    return int((log["src_ip"].astype(str) == str(ip)).sum())

def check_campaign(ip, X_all_meta):
    if "Source IP" not in X_all_meta.columns:
        return 0
    return int((X_all_meta["Source IP"].astype(str) == str(ip)).sum())

def run_random_forest(X_row, _model):
    """Classifies a single flow using the trained Random Forest (rf_model_v4)."""
    pred = _model.predict(X_row)[0]
    proba = _model.predict_proba(X_row)[0]
    conf = proba.max()
    return pred, conf

def run_shap(X_row, _explainer, _model):
    """Computes SHAP values for the flow using TreeExplainer and ranks top features."""
    shap_vals = _explainer.shap_values(X_row)
    pred_idx = list(_model.classes_).index(_model.predict(X_row)[0])
    if isinstance(shap_vals, list):
        vals = shap_vals[pred_idx][0]
    else:
        vals = shap_vals[0, :, pred_idx] if shap_vals.ndim == 3 else shap_vals[0]
    return pd.Series(vals, index=X_row.columns).sort_values(key=abs, ascending=False)

# ============================================================
# SIDEBAR — data source + navigation
# ============================================================
with st.sidebar:
    st.markdown("### Data Source")
    data_source = st.radio("Choose data", ["CICIDS2017 Sample", "Real Attack Simulation (VM Capture)",
                                            "CSE-CIC-IDS2018 (Coming Soon)"], index=0)
    if data_source == "CICIDS2017 Sample":
        if os.path.exists("sample_flows_meta.csv"):
            raw_df = pd.read_csv("sample_flows_meta.csv")
            meta, X_all = split_cicids_sample(raw_df, model)
        else:
            st.error("sample_flows_meta.csv not found — generate it in explore.ipynb first.")
            st.stop()
    elif data_source == "Real Attack Simulation (VM Capture)":
        uploaded_file = st.file_uploader("Upload cicflowmeter CSV", type=["csv"])
        if uploaded_file is None:
            st.info("Upload a captured flow CSV to continue.")
            st.stop()
        raw_df = pd.read_csv(uploaded_file)
        meta, X_all = load_and_prep_realattack(raw_df, model)
    else:
        st.warning("CSE-CIC-IDS2018 integration coming soon.")
        st.stop()

    st.markdown("### Selected Flow")
    row_idx = st.number_input("Row index", min_value=0, max_value=max(0, len(X_all) - 1), value=0, step=1)

    st.markdown("### Navigate")
    PAGES = ["Overview", "Batch Classification", "Traffic Analysis", "Random Forest",
             "SHAP Explainability", "LLM Explanation", "Security Alerts", "Reports"]
    page = st.radio("Section", PAGES, label_visibility="collapsed")

# shared pre-computation used across pages
batch_results = batch_classify(model, X_all)
full_batch = pd.concat([meta.reset_index(drop=True), batch_results.reset_index(drop=True)], axis=1)
mal_count = (batch_results["Predicted Class"].str.upper() != "BENIGN").sum()
ben_count = len(batch_results) - mal_count
detection_rate = mal_count / len(batch_results) if len(batch_results) else 0
is_synthetic_meta = "_synthetic_meta" in meta.columns

sample = X_all.iloc[[row_idx]]

def meta_val(col, default="N/A"):
    try:
        return meta.iloc[row_idx][col] if col in meta.columns else default
    except Exception:
        return default

src_ip = meta_val("Source IP")
dst_ip = meta_val("Destination IP")
dst_port = meta_val("Destination Port")
protocol = meta_val("Protocol")
timestamp = meta_val("Timestamp")

for key in ["rf_done", "shap_done", "llm_done"]:
    if key not in st.session_state:
        st.session_state[key] = False
if "last_row" not in st.session_state or st.session_state.last_row != row_idx or st.session_state.get("last_source") != data_source:
    st.session_state.rf_done = st.session_state.shap_done = st.session_state.llm_done = False
    st.session_state.last_row = row_idx
    st.session_state.last_source = data_source

def meta_banner():
    if is_synthetic_meta:
        st.caption("ℹ️ The public CICIDS2017 release strips real Source IP / Protocol / Timestamp. "
                   "Values below are synthesized for demo display only — Destination Port is the only real field.")
    st.markdown(f"""<div class="meta-card">
      <b>Source:</b> <span class="mono">{src_ip}</span> &nbsp;→&nbsp;
      <b>Destination:</b> <span class="mono">{dst_ip}:{dst_port}</span> &nbsp;|&nbsp;
      <b>Protocol:</b> {protocol} &nbsp;|&nbsp; <b>Timestamp:</b> <span class="mono">{timestamp}</span>
    </div>""", unsafe_allow_html=True)

# ============================================================
# PAGE: OVERVIEW
# ============================================================
if page == "Overview":
    k1, k2, k3, k4 = st.columns(4)
    for col, label, value, color in [
        (k1, "TOTAL FLOWS ANALYZED", f"{len(batch_results):,}", C["primary"]),
        (k2, "MALICIOUS DETECTED", f"{mal_count:,}", C["malicious"]),
        (k3, "BENIGN TRAFFIC", f"{ben_count:,}", C["benign"]),
        (k4, "DETECTION RATE", f"{detection_rate:.1%}", C["warning"]),
    ]:
        col.markdown(f"""<div class="kpi-card"><div class="kpi-label">{label}</div>
            <div class="kpi-value" style="color:{color}">{value}</div></div>""", unsafe_allow_html=True)

    st.write("")
    c1, c2 = st.columns([1, 1])
    with c1:
        st.subheader("🍩 Threat Distribution")
        donut = go.Figure(go.Pie(labels=["Benign", "Malicious"], values=[ben_count, mal_count], hole=0.68,
                                  marker_colors=[C["benign"], C["malicious"]], textinfo="percent"))
        donut.update_layout(height=280, margin=dict(l=10, r=10, t=10, b=10), showlegend=True,
                             paper_bgcolor="rgba(0,0,0,0)", font={'color': C['text']},
                             annotations=[dict(text=f"{len(batch_results)}<br>flows", showarrow=False,
                                               font=dict(size=14, color=C['text']))])
        st.plotly_chart(donut, width="stretch")
    with c2:
        st.subheader("📊 Attack Distribution")
        class_counts = batch_results["Predicted Class"].value_counts()
        bar = go.Figure(go.Bar(x=class_counts.index, y=class_counts.values,
                                marker_color=[C["benign"] if c.upper() == "BENIGN" else C["malicious"] for c in class_counts.index]))
        bar.update_layout(height=320, margin=dict(l=10, r=10, t=10, b=10), paper_bgcolor="rgba(0,0,0,0)",
                           plot_bgcolor="rgba(0,0,0,0)", font={'color': C['text']})
        st.plotly_chart(bar, width="stretch")

# ============================================================
# PAGE: BATCH CLASSIFICATION
# ============================================================
elif page == "Batch Classification":
    st.subheader("📋 Batch Classification")
    search = st.text_input("Filter by source IP", "")
    display_df = full_batch.copy()
    if search and "Source IP" in display_df.columns:
        display_df = display_df[display_df["Source IP"].astype(str).str.contains(search, na=False)]
    st.dataframe(display_df.drop(columns=["_synthetic_meta"], errors="ignore"), width="stretch", height=420)
    st.download_button("⬇️ Export batch results (.csv)", data=full_batch.to_csv(index=False).encode("utf-8"),
                        file_name=f"batch_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv", mime="text/csv")

# ============================================================
# PAGE: TRAFFIC ANALYSIS
# ============================================================
elif page == "Traffic Analysis":
    st.subheader("📈 Traffic Over Loaded Flows")
    st.caption("Cumulative benign vs. malicious count across the loaded dataset, in row order "
               "(a proxy for a time axis when real timestamps aren't available).")
    is_mal = (batch_results["Predicted Class"].str.upper() != "BENIGN").astype(int)
    cum_mal = is_mal.cumsum()
    cum_ben = (1 - is_mal).cumsum()
    fig = go.Figure()
    fig.add_trace(go.Scatter(y=cum_ben, mode="lines", name="Benign (cumulative)", line=dict(color=C["benign"])))
    fig.add_trace(go.Scatter(y=cum_mal, mode="lines", name="Malicious (cumulative)", line=dict(color=C["malicious"])))
    fig.update_layout(height=360, margin=dict(l=10, r=10, t=10, b=10), paper_bgcolor="rgba(0,0,0,0)",
                       plot_bgcolor="rgba(0,0,0,0)", font={'color': C['text']}, legend=dict(orientation="h"))
    st.plotly_chart(fig, width="stretch")

    st.subheader("📊 Attack Distribution")
    class_counts = batch_results["Predicted Class"].value_counts()
    bar = go.Figure(go.Bar(x=class_counts.index, y=class_counts.values,
                            marker_color=[C["benign"] if c.upper() == "BENIGN" else C["malicious"] for c in class_counts.index]))
    bar.update_layout(height=320, margin=dict(l=10, r=10, t=10, b=10), paper_bgcolor="rgba(0,0,0,0)",
                       plot_bgcolor="rgba(0,0,0,0)", font={'color': C['text']})
    st.plotly_chart(bar, width="stretch")

# ============================================================
# PAGE: RANDOM FOREST
# ============================================================
elif page == "Random Forest":
    st.subheader("🌲 Random Forest")
    meta_banner()
    st.write("")
    if st.button("▶ Run Random Forest", disabled=st.session_state.rf_done):
        st.session_state.pred_class, st.session_state.confidence = run_random_forest(sample, model)
        st.session_state.rf_done = True
        st.rerun()
    with st.expander("View function"):
        st.code(inspect.getsource(run_random_forest), language="python")

    if st.session_state.rf_done:
        c1, c2 = st.columns([1, 1])
        with c1:
            is_benign = severity_badge(st.session_state.pred_class, st.session_state.confidence)
            if not st.session_state.get("alert_logged_row") == (row_idx, data_source):
                append_alert_log({"timestamp": datetime.now().isoformat(timespec="seconds"), "src_ip": src_ip,
                                   "dst_ip": dst_ip, "dst_port": dst_port, "protocol": protocol,
                                   "predicted_class": st.session_state.pred_class,
                                   "confidence": st.session_state.confidence})
                st.session_state.alert_logged_row = (row_idx, data_source)
        with c2:
            st.plotly_chart(make_confidence_gauge(st.session_state.confidence, is_benign), width="stretch")

# ============================================================
# PAGE: SHAP EXPLAINABILITY
# ============================================================
elif page == "SHAP Explainability":
    st.subheader("🔍 SHAP Explainability")
    meta_banner()
    st.write("")
    if not st.session_state.rf_done:
        st.info("Run Random Forest first (see the Random Forest section).")
    else:
        if st.button("▶ Run SHAP", disabled=st.session_state.shap_done):
            st.session_state.shap_importance = run_shap(sample, explainer, model)
            st.session_state.shap_done = True
            st.rerun()
        with st.expander("View function"):
            st.code(inspect.getsource(run_shap), language="python")

        if st.session_state.shap_done:
            top_features = st.session_state.shap_importance.head(5)
            shap_df = pd.DataFrame({"Feature": top_features.index, "SHAP": top_features.values})
            shap_bar = go.Figure(go.Bar(x=shap_df["SHAP"], y=shap_df["Feature"], orientation="h",
                                         marker_color=[C["malicious"] if v > 0 else C["benign"] for v in shap_df["SHAP"]]))
            shap_bar.update_layout(height=260, margin=dict(l=10, r=10, t=10, b=10), paper_bgcolor="rgba(0,0,0,0)",
                                    plot_bgcolor="rgba(0,0,0,0)", font={'color': C['text']})
            st.plotly_chart(shap_bar, width="stretch")
            with st.expander("View raw feature values"):
                st.dataframe(shap_df.sort_values("SHAP", ascending=False).reset_index(drop=True), width="stretch")

# ============================================================
# PAGE: LLM EXPLANATION
# ============================================================
elif page == "LLM Explanation":
    st.subheader("💬 LLM Explanation")
    meta_banner()
    st.write("")
    if not st.session_state.shap_done:
        st.info("Run SHAP first (see the SHAP Explainability section).")
    else:
        top_features = st.session_state.shap_importance.head(5)
        facts = "\n".join(f"- {f}: SHAP={v:+.4f}" for f, v in top_features.items())

        run_llm_clicked = st.button("▶ Generate AI Report", disabled=st.session_state.llm_done)
        if run_llm_clicked:
            with st.spinner("Generating explanation..."):
                prompt = f"""You are a security analyst assistant. Predicted class: {st.session_state.pred_class}
Confidence: {st.session_state.confidence:.1%}
Top SHAP features:
{facts}

Explain in 3-4 sentences, plain English, why the model made this prediction, using ONLY the facts above."""
                resp = client.chat.completions.create(model="openai/gpt-oss-120b",
                                                       messages=[{"role": "user", "content": prompt}], temperature=0.2)
                st.session_state.explanation_text = resp.choices[0].message.content
                st.session_state.llm_done = True
                st.rerun()

        if st.session_state.llm_done:
            st.markdown(f'<div class="explanation-card"><b>LLM Explanation:</b><br>{st.session_state.explanation_text}</div>',
                        unsafe_allow_html=True)

            st.write("")
            st.subheader("🕵️ Security Analyst Q&A")
            repeat_count = check_repeat_offender(src_ip)
            campaign_count = check_campaign(src_ip, meta)
            intel = check_threat_intel(src_ip)
            facts_block = f"""
1. Repeat offender: source IP {src_ip} appears {repeat_count} time(s) in the local alert history.
2. Campaign scale: {campaign_count} flow(s) from this same source IP in the current dataset
   {"— consistent with a sustained campaign" if campaign_count > 3 else "— no large campaign pattern"}.
3. Threat intelligence (AbuseIPDB): status={intel.get("status")}, detail={intel.get("detail", intel)}
"""
            with st.spinner("Answering analyst questions..."):
                qa_prompt = f"""You are a security analyst assistant. Based ONLY on the facts given, answer the
THREE questions below separately, in short sentences (2-3 each).

Facts:
{facts_block}

Answer:
i. Has this source IP attacked before (repeat offender)?
ii. Is this part of a larger campaign?
iii. What does threat intelligence (AbuseIPDB) say?

Format:
**i. Repeat Offender:** ...
**ii. Campaign Scale:** ...
**iii. Threat Intelligence:** ...
"""
                qa_response = client.chat.completions.create(model="openai/gpt-oss-120b",
                                                               messages=[{"role": "user", "content": qa_prompt}],
                                                               temperature=0.2)
                qa_text = qa_response.choices[0].message.content
            st.markdown(f'<div class="explanation-card">{qa_text}</div>', unsafe_allow_html=True)
            st.session_state.qa_text = qa_text
            st.session_state.facts_block = facts

# ============================================================
# PAGE: SECURITY ALERTS
# ============================================================
elif page == "Security Alerts":
    st.subheader("🚨 Security Alerts")
    log = load_alert_log()
    if log.empty:
        st.info("No alerts logged yet — run Random Forest on a flow to log an alert.")
    else:
        def sev(row):
            if str(row["predicted_class"]).upper() == "BENIGN":
                return "LOW"
            if row["confidence"] >= 0.9:
                return "CRITICAL"
            if row["confidence"] >= 0.7:
                return "HIGH"
            return "MEDIUM"
        log["severity"] = log.apply(sev, axis=1)
        sev_colors = {"CRITICAL": C["malicious"], "HIGH": C["warning"], "MEDIUM": C["primary"], "LOW": C["text_faint"]}

        chosen = st.multiselect("Filter severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                                 default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        filtered = log[log["severity"].isin(chosen)].sort_values("timestamp", ascending=False)

        for i, row in filtered.iterrows():
            col = sev_colors[row["severity"]]
            c1, c2 = st.columns([5, 1])
            with c1:
                st.markdown(f"""<div class="alert-row">
                  <span class="badge" style="background:{col}22;color:{col};">{row['severity']}</span>
                  &nbsp; <b>{row['predicted_class']}</b>
                  &nbsp; <span class="mono" style="color:{C['text_muted']}">{row['src_ip']} → {row['dst_ip']}</span>
                  &nbsp; <span style="color:{C['text_faint']}">{row['timestamp']}</span>
                </div>""", unsafe_allow_html=True)
            with c2:
                label = "Investigated ✓" if row.get("investigated") else "Mark investigated"
                if st.button(label, key=f"inv_{i}"):
                    log.loc[i, "investigated"] = not bool(row.get("investigated"))
                    save_alert_log(log)
                    st.rerun()

# ============================================================
# PAGE: REPORTS
# ============================================================
elif page == "Reports":
    st.subheader("📄 Reports & Export")
    st.download_button("⬇️ Export batch results (.csv)", data=full_batch.to_csv(index=False).encode("utf-8"),
                        file_name="sentinel_batch_results.csv", mime="text/csv")

    log = load_alert_log()
    st.download_button("⬇️ Export alert history (.csv)", data=log.to_csv(index=False).encode("utf-8"),
                        file_name="sentinel_alert_history.csv", mime="text/csv")

    if st.session_state.shap_done:
        top_features = st.session_state.shap_importance.head(5)
        shap_csv = "feature,shap_value\n" + "\n".join(f"{f},{v}" for f, v in top_features.items())
        st.download_button("⬇️ Export SHAP values (.csv)", data=shap_csv.encode("utf-8"),
                            file_name="sentinel_shap_values.csv", mime="text/csv")

    if st.session_state.llm_done:
        report_text = f"""SENTINEL XAI — FLOW ANALYSIS REPORT
Generated: {datetime.now().isoformat(timespec="seconds")}

=== FLOW METADATA ===
Source IP: {src_ip}
Destination: {dst_ip}:{dst_port}
Protocol: {protocol}
Timestamp: {timestamp}

=== RANDOM FOREST RESULT ===
Predicted Class: {st.session_state.pred_class}
Confidence: {st.session_state.confidence:.1%}

=== TOP SHAP FEATURES ===
{st.session_state.get("facts_block", "")}

=== LLM EXPLANATION ===
{st.session_state.get("explanation_text", "")}

=== SECURITY ANALYST Q&A ===
{st.session_state.get("qa_text", "")}
"""
        st.download_button("⬇️ Export full flow report (.txt)", data=report_text.encode("utf-8"),
                            file_name=f"flow_report_{str(src_ip).replace('.', '_')}.txt", mime="text/plain")
    else:
        st.caption("Run the full Random Forest → SHAP → LLM pipeline on a flow to unlock its full report export.")

st.divider()
st.caption("Sentinel XAI Dashboard · Random Forest + SHAP + LLM pipeline · rf_model_v4.pkl · FYP demo")