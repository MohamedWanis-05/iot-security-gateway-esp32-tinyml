# External test: NF-UNSW-NB15-v3

Float MLP trained on NF-ToN-IoT-v3, tested with no retraining or retuning
(2,365,424 flows, 5.4% attacks, Keras 3.16.0). Threshold: fpr_0.01.

| Metric | ToN-IoT validation | UNSW |
|---|---|---|
| Recall | 98.6% | 47.6% |
| False-positive rate | 1.0% | 9.7% |
| ROC-AUC | - | 0.645 |

Conclusion: the model does not generalize to this dataset.

## Data

- Dataset: NF-UNSW-NB15-v3 (University of Queensland)
- Official source: https://staff.itee.uq.edu.au/marius/NIDS_datasets/
- Copy used: Kaggle dataset ndayisabae/nf-unsw-nb15-v3
- File: NF-UNSW-NB15-v3.csv
- SHA-256: 4ebb97bd74412d566137d95a6fc3ffd8f374f1cf8cfe204d007848e7a668f9b5
- Flows: 2,365,424 (2,237,731 benign, 127,693 attack)
- Use: external test only, not used for training or tuning
- Preprocessing: feature_spec_v1 with ToN-IoT scaling; no rows removed or relabelled
