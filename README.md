# ML-baserad nätverksanomali-detektor

Grupprojekt av M4K Gang, Chas Academy 2026.

Projektet klassificerar syntetiska nätverksflöden som normal trafik eller
attack. Lösningen omfattar datagenerering, jämförelse av tre ML-modeller,
adversarial robusthetstest och vidarebefordran av attacker till SIEM/SOAR via
syslog eller webhook.

## Installation och körning

**Linux/macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python train.py
python attack.py
python siem_alert.py --predict-sample port_scan --format json
```

**Windows (PowerShell):**

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python train.py
python attack.py
python siem_alert.py --predict-sample port_scan --format json
```

`train.py` skapar den lokala modellfilen `model.joblib`. Modellfilen ignoreras
av Git och ska genereras lokalt, inte delas mellan användare.

## Arkitektur

```text
generate_data.py
        |
        v
train.py -> model.joblib + mätvärden + figurer
        |                 |
        v                 v
attack.py             siem_alert.py
robusthetstest        prediktion -> syslog/webhook
```

## Dataset

Datasetet består av 2 000 reproducerbara nätverksflöden:

| Trafiktyp | Antal |
|---|---:|
| Normal | 1 400 |
| Portskanning | 300 |
| DDoS | 180 |
| Lateral förflyttning | 120 |

Tio features används: `duration`, `src_bytes`, `dst_bytes`, `packet_count`,
`packet_rate`, `distinct_ports`, `failed_conn_ratio`, `proto`, `ttl_mean` och
`inter_arrival_time`. Seed `42` används för reproducerbarhet.

## Modellresultat

Modellerna utvärderas med stratifierad train/test-delning, femfaldig
cross-validation och hyperparameter-tuning.

| Modell | Accuracy | Precision attack | Recall attack | F1 attack |
|---|---:|---:|---:|---:|
| Random Forest | 0,9600 | 0,9815 | 0,8833 | 0,9298 |
| Gradient Boosting | 0,9450 | 0,9298 | 0,8833 | 0,9060 |
| Logistic Regression | 0,9150 | 0,9135 | 0,7917 | 0,8482 |

Random Forest väljs eftersom modellen har högst cross-validerad F1.

## Robusthet

`attack.py` testar adversarial evasion mot ett korrekt klassificerat
portskanningsflöde:

- den stegvisa demon flippar Random Forest till normal efter fem steg,
- ingen enskild feature flippar modellen inom testintervallet,
- kombinerad perturbation flippar Random Forest vid 47,5 % mot normalvärden,
- Logistic Regression flippar vid 40,0 % och Gradient Boosting vid 49,0 %.

Den fullständiga analysen finns i [SECURITY.md](SECURITY.md).

## SIEM/SOAR

Klassificera ett attackflöde och ett normalflöde:

```bash
python siem_alert.py --predict-sample port_scan --format json
python siem_alert.py --predict-sample normal --format json
```

Skicka en attackalert via UDP-syslog:

```bash
python siem_alert.py --predict-sample port_scan \
  --syslog-host 127.0.0.1 --syslog-port 5514
```

Skicka en attackalert via HTTP-webhook:

```bash
python siem_alert.py --predict-sample port_scan \
  --webhook-url http://127.0.0.1:8080/alert
```

Normal trafik genererar ingen alert. Båda transporterna verifieras med lokala
end-to-end-tester.

## Verifiering

```bash
python -m unittest discover -s tests -v
python -m py_compile generate_data.py train.py attack.py siem_alert.py
```

## Dokumentation

- [Teknisk rapport](docs/technical_report.md)
- [Säkerhetsanalys](SECURITY.md)
- [Teamets bidrag](docs/team_contributions.md)
- [Demoplan](docs/demo_plan.md)
- [Presentationsunderlag](docs/presentation_outline.md)
- [Kontrollista före inlämning](docs/submission_checklist.md)
- [Modellmätvärden](docs/results/model_metrics.json)
- [Robusthetsmätvärden](docs/results/robustness_metrics.json)

## Uppfyllda krav

- [x] Accuracy över 0,85 samt dokumenterad precision, recall och F1
- [x] Teknisk dokumentation av arkitektur, data och träningsprocess
- [x] Säkerhetsanalys av adversarial evasion, poisoning och modellmanipulering
- [x] Jämförelse av tre ML-metoder
- [x] Systematiskt adversarial robusthetstest
- [x] Modellkopplad SIEM/SOAR-integration
- [x] Reproducerbar kodbas med fast seed och relativa sökvägar
- [x] Automatiserade unit- och integrationstester
