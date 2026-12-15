# EdgeSentinel ML

Binary Benign-vs-Attack flow classifier for the EdgeSentinel ESP32-S3 gateway,
trained on NF-ToN-IoT-v3 and deployed as an INT8 TensorFlow Lite Micro model.

## Layout
- `configs/` paths and experiment settings (paths are relative to this folder)
- `src/edgesentinel_ml/` reusable code (data, features, models, evaluation, export)
- `scripts/` command-line entry points
- `notebooks/` exploration only; reusable logic goes into `src/`
- `data/` raw / interim / processed datasets (never committed)
- `artifacts/` trained models and deploy files (never committed, except tagged releases)
- `reports/` validation, EDA and evaluation reports

## Setup (Windows, from the team folder)
    py -m pip install -e ML
    py ML\scripts\check_env.py
    py -m edgesentinel_ml.config