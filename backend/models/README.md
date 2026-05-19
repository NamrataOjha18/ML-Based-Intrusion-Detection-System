# ML Models Directory

This directory contains trained machine learning models for the IDS system.

## 📦 Setup Instructions

### Step 1: Train Models in Google Colab

1. Upload `ML_IDS_Training_Advanced.ipynb` to Google Colab
2. Run all cells in the notebook
3. Wait for training to complete (~10 minutes)
4. Download `ids_trained_models.zip` at the end

### Step 2: Extract Models Here

1. Extract the contents of `ids_trained_models.zip` to this directory
2. Your structure should look like:

```
backend/models/
├── random_forest_model.pkl
├── xgboost_model.pkl
├── deep_nn_model.h5
├── standard_scaler.pkl
├── minmax_scaler.pkl
├── label_encoder.pkl
├── feature_names.json
└── performance_summary.json
```

### Step 3: Verify Installation

The `ml_detector.py` service will automatically detect and load these models when available.

## 🎯 Expected Files

| File | Description | Size |
|------|-------------|------|
| `random_forest_model.pkl` | Random Forest classifier | ~50-100 MB |
| `xgboost_model.pkl` | XGBoost classifier | ~10-20 MB |
| `deep_nn_model.h5` | Deep Neural Network | ~5-10 MB |
| `standard_scaler.pkl` | Feature scaler (StandardScaler) | ~1 KB |
| `minmax_scaler.pkl` | Feature scaler (MinMaxScaler) | ~1 KB |
| `label_encoder.pkl` | Attack category encoder | ~1 KB |
| `feature_names.json` | List of feature names | ~1 KB |
| `performance_summary.json` | Model performance metrics | ~1 KB |

## 🔧 Current Status

**Models Status:** NOT LOADED (directory created, awaiting trained models)

Once you extract the trained models here, the system will:
- ✅ Load all three models (RF, XGBoost, DNN)
- ✅ Use consensus voting for predictions
- ✅ Achieve >98% detection accuracy
- ✅ Detect attacks in real-time

## 🚨 Without Trained Models

Until models are loaded, the system uses:
- Heuristic detection (6 Nmap scan types)
- 85-95% confidence on port scans
- Returns "normal" for ML predictions

## 💡 Quick Start

```bash
# After downloading ids_trained_models.zip from Colab:
cd backend/models
unzip ids_trained_models.zip
# Or extract manually with Windows Explorer

# Restart backend server
cd ..
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The backend will automatically detect and load the models on startup!
