# Report Outline

## 1. Project Overview

Briefly describe the ML-based network anomaly detector and what problem it solves.

## 2. Architecture And Data Flow

Explain the flow:

```text
generate_data.py -> train.py -> model.joblib -> attack.py -> siem_alert.py
```

Describe how synthetic network flows become model predictions and alerts.

## 3. Dataset And Features

Owner: data role.

Include feature descriptions, class balance, seed/reproducibility, and any feature engineering.

## 4. Model Training And Evaluation

Owner: model role.

Compare at least two ML methods and include accuracy, precision, recall and F1.

## 5. Robustness And Security Analysis

Owner: attack/security role.

Explain the adversarial perturbation test, how much change was needed, and which features were easiest to manipulate.

## 6. SIEM/SOAR Integration

Owner: integration/demo role.

Describe how `siem_alert.py` formats alerts, what fields are included, and how the alert can be sent through syslog or webhook.

## 7. Demo And Limitations

Summarize what the live demo shows, what assumptions were made, and what would be improved in a production system.

## 8. Team Contributions

List meaningful commits and responsibilities for each team member.
