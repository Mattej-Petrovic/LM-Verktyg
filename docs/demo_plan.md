# Demo Plan

## Goal

Show that the project can train a network anomaly detector, evaluate it, run an adversarial evasion test, and send an alert to a SIEM/SOAR-style integration.

## Demo Flow

1. Train the model:

```bash
python train.py
```

Expected result: the model prints accuracy, precision, recall and F1, then saves `model.joblib`.

2. Run the adversarial attack demo:

```bash
python attack.py
```

Expected result: the script shows an attack flow, perturbs it, and explains whether the model flips to normal.

3. Run the SIEM/SOAR alert demo:

```bash
python siem_alert.py --sample --format json
```

Expected result: the script prints a structured alert that can be sent to syslog or a webhook.

4. Optional syslog demo:

```bash
python siem_alert.py --sample --syslog-host 127.0.0.1 --syslog-port 5514
```

Replace host and port with the real Wazuh/SIEM receiver when available.

## What Person D Needs From The Team

- From data: final feature names, what each feature means, and any changes to the synthetic dataset.
- From model: final model path, chosen algorithms, and evaluation metrics.
- From attack/security: final robustness result and explanation of the evasion strategy.

## Backup Plan

Record one clean run of:

```bash
python train.py
python attack.py
python siem_alert.py --sample --format json
```

Use the recording if the live demo environment fails.
