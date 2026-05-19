# ML-Based Intrusion Detection System (IDS/IPS)

A full-stack **Intrusion Detection (and optional Prevention) system** that captures live network traffic, applies **heuristic + ML-based detection**, stores findings, and visualizes everything in a modern dashboard.

> ⚠️ **Ethical / Legal Notice:** This project includes a traffic generator for testing. Use it **only on localhost or an isolated lab network you own and control.** Do not run against public IPs or networks without explicit authorization.

---

## What this project does

- **Live packet capture** (TCP/UDP/ICMP) using Scapy
- **Heuristic detection** (e.g., Nmap scan patterns like SYN/FIN/NULL/XMAS/ACK, port sweep)
- **ML detection (ensemble)** using pre-trained models in `backend/models/`
  - Random Forest (`.pkl`)
  - XGBoost (`.pkl`)
  - Deep Neural Network (`.h5`)
- **Alerting & persistence**
  - Stores alerts + captured packets/sessions via SQLAlchemy (SQLite by default for local)
- **Web dashboard (React)**
  - Dashboard charts (severity distribution, trends, top attack types)
  - Alerts list + details
  - Live Traffic Monitor (start/stop capture, session management, export)

---

## Tech Stack

**Backend**
- FastAPI + Uvicorn
- SQLAlchemy (SQLite by default)
- Scapy (packet capture)
- scikit-learn / XGBoost / TensorFlow (model inference)

**Frontend**
- React + Vite
- Material UI
- Recharts
- Axios

---

## Repo Structure

```
ML Based Intrustion Detection System/
├── backend/
│   ├── app/                    # FastAPI app (routes, services, models, schemas)
│   ├── models/                 # Trained ML artifacts (pkl/h5/scalers/encoder)
│   ├── ids_ips.db              # Local SQLite database (created/used locally)
│   ├── requirements.txt
│   └── .env                    # Local config (SQLite default)
├── frontend/
│   ├── src/                    # React pages/components
│   ├── vite.config.js          # Dev proxy (/api → backend)
│   ├── package.json
│   └── .env.example
├── test_malicious_traffic.py   # Controlled traffic generator for testing
├── start_backend_admin.*       # Windows helpers for admin-mode backend
├── RUN_DETECTION_TEST.md       # Practical detection test steps
├── QUICK_SETUP.md              # Quick setup (Windows-friendly)
├── NPCAP_FIX.md                # Windows Npcap troubleshooting
└── ADVANCED_CAPTURE_GUIDE.md   # Capture tips / deeper guidance
```

---

## Prerequisites

- **Python 3.10+** (recommended 3.11)
- **Node.js 18+**
- Packet capture requirements:
  - **Windows:** Install **Npcap** (WinPcap-compatible mode) and run backend **as Administrator**
  - **Linux/macOS:** Run backend with sufficient privileges (usually `sudo`), or grant capture capabilities

---

## Quick Start (Local Development)

### 1) Backend (FastAPI)

> Packet capture needs elevated privileges. On Windows, use the provided admin scripts.

```bash
cd backend

# (recommended) create a virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt

# Run the API
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**API**
- Health: `http://localhost:8000/health`
- Swagger docs: `http://localhost:8000/docs`

#### Windows (Admin mode)
Use one of these:
- `start_backend_admin.bat` (Right-click → **Run as Administrator**)
- `start_backend_admin.ps1` (Run PowerShell as Admin)

If capture shows **0 packets**, see `NPCAP_FIX.md`.

---

### 2) Frontend (React)

```bash
cd frontend
npm install
npm run dev
```

Open:
- `http://localhost:5173`

> The Vite dev server proxies `/api/*` to the backend (default `http://localhost:8000`).  
> You can set `VITE_API_URL` if you want a custom backend URL.

---

## Using the Live Traffic Monitor

1. Start backend + frontend
2. Open the UI → **Live Traffic Monitor**
3. Create a session (optional but recommended)
4. Click **Start Capture**
5. You should see packets appear (normal + threats)

**Interface selection**
- The backend can list interfaces via `/api/traffic/interfaces`.
- On Windows, interface naming depends on Npcap/WinPcap; use the UI list if available.

---

## Test the Detection (Safe, Local)

This repo includes `test_malicious_traffic.py` to generate controlled patterns (scans/floods) to validate detection.

### Example: Trigger a high-confidence scan alert (XMAS scan)
```bash
# Run in an elevated terminal if required for Scapy
python test_malicious_traffic.py -a xmas_scan -c 20
```

For a full walkthrough, see: **`RUN_DETECTION_TEST.md`**

> ⚠️ Run only against `127.0.0.1` (default) or an isolated lab machine you control.

---

## Key API Endpoints (Backend)

### Alerts
- `GET /api/alerts` — list alerts (filter/paginate)
- `GET /api/alerts/{id}` — alert details
- `GET /api/alerts/stats/summary?hours=24` — dashboard stats

### Live traffic & capture
- `GET /api/traffic/interfaces`
- `POST /api/traffic/capture/start`
- `POST /api/traffic/capture/stop`
- `GET /api/traffic/capture/status`
- `GET /api/traffic/live/stream?limit=1000&session_id=...`
- Session management:
  - `POST /api/traffic/sessions`
  - `GET /api/traffic/sessions`
  - `GET /api/traffic/sessions/{session_id}/packets`
  - Export:
    - `GET /api/traffic/sessions/{session_id}/export/csv`
    - `GET /api/traffic/sessions/{session_id}/export/json`

### Models (management + uploads)
- `GET /api/models`
- `POST /api/models/upload` — upload model files (`.pkl`, `.h5`, `.onnx`, etc.)
- `POST /api/models/datasets/upload` — upload datasets

> Note: Some “enterprise” endpoints/pages (RL/FL) are included for experimentation and UI completeness; not all are fully production-wired.

---

## ML Models

The backend loads models from: `backend/models/`

Expected files:
- `random_forest_model.pkl`
- `xgboost_model.pkl`
- `deep_nn_model.h5`
- `standard_scaler.pkl`
- `label_encoder.pkl`
- `feature_names.json`
- `performance_summary.json`

### About the metrics
`backend/models/performance_summary.json` contains offline evaluation metrics (trained on **NSL-KDD**). Live packet capture uses a **reduced feature approximation**, so real-world performance depends on the network environment and how well features map to the training distribution.

---

## Training (Optional)

If you want to re-train models:
1. Open `ML_IDS_Training_Advanced.ipynb` in Google Colab (recommended)
2. Run all cells
3. Export the generated models
4. Place them into `backend/models/`
5. Restart the backend

See: `backend/models/README.md`

---

## Configuration

### Backend (.env)
For local testing, backend already includes a SQLite config:

`backend/.env`
```env
DATABASE_URL=sqlite:///./ids_ips.db
DEBUG=true
LOG_LEVEL=DEBUG
ENVIRONMENT=local-test
```

### Frontend (.env)
Copy and edit if needed:

`frontend/.env.example`
```env
VITE_API_URL=http://localhost:8000
VITE_WS_URL=ws://localhost:8000/ws
```

---

## Troubleshooting

### “PermissionError / Operation not permitted” (packet capture)
- **Windows:** Run backend **as Administrator**
- **Linux/macOS:** run with `sudo` or grant capabilities to Python

### “Npcap installed but 0 packets captured” (Windows)
Read: `NPCAP_FIX.md`  
Common fix: reinstall Npcap with:
- ✅ WinPcap API-compatible mode
- ✅ Loopback support (127.0.0.1)
- ✅ Start driver at boot

### Frontend can’t reach backend
- Ensure backend is running on port `8000`
- Frontend uses Vite proxy; check `frontend/vite.config.js`
- If needed, set `VITE_API_URL`

---

## Security Notes (Production)

This repo is best suited for learning / local lab demos. If deploying in real environments:
- lock down CORS
- add authentication/authorization in front of sensitive endpoints
- store secrets in env vars / vault
- run capture sensors on isolated hosts
- follow your organization’s policies

See: `SECURITY.md` (hardening guidance)

---

## License

No license file is included by default. If you plan to open-source, add a `LICENSE` file (MIT/Apache-2.0/etc.) and update this section.

---

## Contributing

PRs and suggestions are welcome:
- bug fixes
- better feature extraction for ML inference
- improved capture reliability across OSes
- UI polish and dashboards
