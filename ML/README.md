# IoT Network Intrusion Detection System — ML Module

## 1. Project Overview

This repository contains the Machine Learning (ML) component of our graduation project: an **ESP32-based IoT Network Intrusion Detection System (IDS)**.

The main objective is to develop a lightweight machine learning model capable of identifying malicious network traffic in IoT environments and deploying the trained model on an ESP32 microcontroller.

The system is designed to operate locally, with the long-term goal of performing intrusion detection without depending on cloud-based processing.

### Expected System Workflow

1. Capture network traffic using ESP32 Wi-Fi.
2. Extract the required network traffic features.
3. Pass the extracted features to the trained ML model.
4. Classify the traffic as benign or malicious, and potentially identify the attack type.
5. Generate an alert or trigger an appropriate response through the system's policy layer.

**Important:** The complete traffic-capture and feature-extraction pipeline is part of the planned system implementation. It is not yet considered complete.

---

## 2. Machine Learning Objectives

The ML component will focus on the following tasks:

- Dataset exploration and validation.
- Data preprocessing and feature engineering.
- Feature selection and dimensionality reduction.
- Binary classification: Benign vs. Malicious.
- Multiclass classification: Identifying different attack categories.
- Model evaluation and optimization.
- Model size reduction and quantization where appropriate.
- Preparing the final model for ESP32 deployment.

### Deployment Constraints

The final model must be evaluated not only by its classification performance, but also by its suitability for embedded deployment.

Key evaluation metrics include:

- Accuracy
- Precision
- Recall
- F1-score
- Confusion Matrix
- RAM usage
- Flash / model size
- Inference latency

---

## 3. Dataset

### Primary Dataset: NF-ToN-IoT-v2

The main dataset used in this project is **NF-ToN-IoT-v2**.

It contains NetFlow-based network traffic records collected for IoT intrusion detection research.

| Property | Value |
|---|---|
| Dataset | NF-ToN-IoT-v2 |
| Total records | 16,940,496 |
| Total columns | 45 |
| Input features | 43 |
| Target columns | 2 |
| Binary target | `Label` |
| Multiclass target | `Attack` |
| Original format | CSV |
| Working format | Parquet |

### Target Variables

**Binary Classification — `Label`**

- `0`: Benign
- `1`: Malicious

**Multiclass Classification — `Attack`**

The dataset contains 10 traffic categories:

1. Benign
2. Scanning
3. XSS
4. DDoS
5. Password
6. DoS
7. Injection
8. Backdoor
9. MITM
10. Ransomware

### Dataset Storage

The dataset is stored separately from the GitHub source code to avoid committing large data files.

Google Drive is used as the shared storage location for:

- Original dataset files.
- Processed Parquet files.
- Dataset metadata and feature descriptions.
- Experiment results and model artifacts.

Local dataset directory:

```text
data/
├── raw/
│   ├── NF-ToN-IoT-v2.csv
│   ├── NetFlow_v2_Features.csv
│   └── dataset metadata files
│
└── processed/
    └── NF-ToN-IoT-v2.parquet
```

**Note:** Dataset integrity and target-column checks have been performed on the working Parquet file. Exact row-by-row equivalence between the original CSV and Parquet has not yet been independently established.

---

## 4. Technology Stack

| Tool / Technology | Purpose |
|---|---|
| Python 3.13 | Main programming language |
| VS Code | Main development environment |
| JupyterLab | Data exploration and ML experiments |
| DuckDB | Large-scale dataset querying and processing |
| Parquet | Efficient data storage |
| Pandas | Data manipulation where appropriate |
| PyArrow | Parquet support |
| Git & GitHub | Version control and collaboration |
| Google Drive | Shared dataset and artifact storage |
| Pytest | Planned automated testing |
| MLflow | Planned experiment tracking |

Additional ML and embedded deployment libraries will be selected as the implementation progresses.

---

## 5. Project Structure

```text
ML/
│
├── .venv/
│
├── data/
│   ├── raw/
│   └── processed/
│
├── notebooks/
│   ├── 00_data_validation/
│   ├── 01_data_exploration/
│   ├── 02_data_preprocessing/
│   ├── 03_feature_engineering/
│   ├── 04_feature_selection/
│   ├── 05_binary_classification/
│   ├── 06_multiclass_classification/
│   ├── 07_model_optimization/
│   └── 08_esp32_deployment/
│
├── src/
│   └── Reusable Python modules
│
├── scripts/
│   └── Standalone execution scripts
│
├── configs/
│   └── Experiment and project configurations
│
├── experiments/
│   └── Experiment tracking and records
│
├── artifacts/
│   └── Generated model and processing artifacts
│
├── deployment/
│   └── Model deployment-related files
│
├── reports/
│   └── Analysis reports and visualizations
│
└── tests/
    └── Automated tests
```

This structure will evolve as the ML pipeline develops.

---

## 6. Development Environment Setup

### Requirements

- Windows 10/11
- Python 3.13
- Visual Studio Code
- Git
- Jupyter extension for VS Code

### Activate the Virtual Environment

From PowerShell:

```powershell
cd F:\Graduation_Project\ML

.\.venv\Scripts\Activate.ps1
```

### Install / Verify Core Packages

The current environment includes:

```text
jupyterlab
ipykernel
duckdb
pyarrow
pandas
```

To inspect installed packages:

```powershell
python -m pip list
```

### Register the Jupyter Kernel

```powershell
python -m ipykernel install --user `
    --name graduation-ml `
    --display-name "Python (Graduation ML)"
```

Select the following kernel when running project notebooks:

```text
Python (Graduation ML)
```

### Verify the Environment

Run:

```python
import sys
import duckdb
import pandas as pd
import pyarrow

print("Python:", sys.version)
print("Python executable:", sys.executable)
print("DuckDB:", duckdb.__version__)
print("Pandas:", pd.__version__)
print("PyArrow:", pyarrow.__version__)
```

---

## 7. Data Processing Guidelines

Because NF-ToN-IoT-v2 contains approximately 16.94 million records, memory-efficient processing is essential.

The following practices should be followed:

- Use DuckDB for querying and processing the full dataset.
- Use Parquet as the primary working format.
- Avoid loading the entire dataset into Pandas when it exceeds available memory.
- Use SQL queries for aggregation, filtering, and validation.
- Load only the required columns or manageable data portions when using Pandas.
- Keep the original dataset unchanged.

---

## 8. ML Development Pipeline

The planned development pipeline is:

```text
NF-ToN-IoT-v2 Dataset
        |
        v
Data Validation
        |
        v
Data Exploration
        |
        v
Data Preprocessing
        |
        v
Feature Engineering
        |
        v
Feature Selection
        |
        v
Binary & Multiclass Models
        |
        v
Model Evaluation
        |
        v
Model Optimization
        |
        v
Quantization / Conversion
        |
        v
ESP32 Deployment
```

Feature selection will consider both detection performance and practical availability during real-time feature extraction on the ESP32.

The initial investigation will examine the original 43 features and identify a suitable subset for embedded implementation.

---

## 9. Experiment Management

Each significant experiment should record:

- Experiment ID and name.
- Dataset version.
- Selected features.
- Target variable.
- Preprocessing steps.
- Model type and hyperparameters.
- Evaluation metrics.
- Model size and resource requirements, when available.
- Date and experiment status.

MLflow and an experiment registry will be introduced as the project progresses.

---

## 10. Collaboration Guidelines

The ML module is part of a unified team GitHub repository.

Team members should:

- Work on separate branches for individual tasks.
- Commit source code and notebooks to GitHub.
- Use pull requests for integrating changes.
- Avoid committing datasets and large generated artifacts.
- Store shared datasets and large experiment outputs on Google Drive.
- Document important changes and experiment results.
- Avoid committing virtual environments, temporary files, and local machine configurations.

---

## 11. Current Project Status

### Completed

- Initial ML project folder structure.
- Python virtual environment.
- VS Code and JupyterLab integration.
- DuckDB and Parquet setup.
- NF-ToN-IoT-v2 Parquet row count and schema validation.
- Binary and multiclass target validation.
- Google Drive dataset organization.
- Initial notebook directory structure.

### In Progress / Planned

- GitHub access and project connection.
- README and `.gitignore` integration into the unified repository.
- Notebook implementation.
- Reusable Python modules.
- Automated testing with Pytest.
- Experiment registry and MLflow.
- Binary and multiclass model development.
- Model optimization and ESP32 deployment.

---

## 12. Main Project Goal

The final goal is not simply to train a machine learning model on a prepared dataset.

It is to build a practical embedded intrusion detection solution that connects:

**Real Network Traffic → Feature Extraction → TinyML Inference → Detection Alert / Response**

The ML component must therefore be developed with both predictive performance and ESP32 deployment constraints in mind.