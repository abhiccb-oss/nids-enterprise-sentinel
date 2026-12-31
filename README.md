# NIDS Enterprise Sentinel 🛡️

An executive-grade **Network Intrusion Detection & Deep Packet Inspection (DPI)** console powered by **Machine Learning (Random Forest)**, live packet sniffing (**Scapy**), and an interactive **Streamlit + Plotly** SOC dashboard.

## Architecture (3-Tier Hybrid Defense)

1. **Tier 1 — Kernel Packet Interception:** Live Layer 2–4 packet capture via `scapy` (with graceful fallback to simulation mode when Scapy/Npcap is unavailable).
2. **Tier 2 — Hybrid Intelligence Engine:** Pairs stateful Deep Packet Inspection (DPI) heuristics with a `RandomForestClassifier` trained on 41 network attributes from the benchmark **KDD Cup '99** dataset.
3. **Tier 3 — Automated Remediation & Reporting:** Auto-generates prescriptive `iptables` firewall rules and downloadable audit-ready JSON remediation reports.

## Key Features

- **Real-Time Live Network Sniffing:** Intercept live packets or run continuous monitoring with radar-pulse telemetry, confidence scoring, and threat vector injection demos (TCP SYN Flood, Stealth XMAS Scan, Mirai Botnet Probe).
- **Model Telemetry Sidebar:** Displays Accuracy, Precision, Recall, and a live color-coded **2×2 Confusion Matrix** (TN / FP / FN / TP).
- **Visual Analytics Dashboard:** Interactive Plotly charts including a Traffic Distribution Donut Chart and Protocol & Traffic Intensity breakdown.
- **AI Security & Network Performance Advisory:** Dynamic diagnostic banner with root-cause breakdown, prescriptive action checklist, one-click simulated firewall commitment, and JSON report export.
- **Enterprise Light Theme SOC UI:** Crisp slate canvas (`#F8FAFC`), elevated white cards, and enterprise blue accents (`#2563EB`) configured in `.streamlit/config.toml`.

## Tech Stack

- **Python 3**
- **Streamlit** (dashboard UI)
- **Scikit-learn** (`RandomForestClassifier`, `StandardScaler`, `LabelEncoder`, `fetch_kddcup99`)
- **Pandas & NumPy** (data processing)
- **Plotly** (interactive visual analytics)
- **Scapy** *(optional)* — live hardware packet capture

## Getting Started

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the Streamlit app
streamlit run app.py
```

> **Note:** On Windows, live packet sniffing requires **Npcap** and running the terminal with appropriate permissions. Without it, the app still runs cleanly with built-in threat simulation and batch log inspection.

## Author

Built by **Abhishek Singh**  
TY B.Sc Computer Science • GitHub: [@abhiccb-oss](https://github.com/abhiccb-oss)
