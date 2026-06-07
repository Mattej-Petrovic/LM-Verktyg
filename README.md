# Nätverksanomali-detektor

Gruppprojekt: ML-baserad detektion av avvikande nätverksflöden.

Projektet genererar reproducerbar syntetisk nätverksdata, jämför tre
klassificeringsmodeller, testar adversarial evasion och skickar modellens
attackprediktioner vidare som SIEM/SOAR-alerts.

## Snabbstart

Kör från repo-roten i Bash:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python train.py
python attack.py
python siem_alert.py --predict-sample port_scan --format json
```

`train.py` sparar den valda modellen som `model.joblib`, mätvärden som JSON och
två figurer i `docs/results/`. `attack.py` sparar robusthetsresultat i samma
mapp. Modellfilen är lokal och ignoreras av Git.

## Systemflöde

```text
generate_data.py
        |
        v
train.py -> model.joblib + metrics + figures
        |                 |
        v                 v
attack.py             siem_alert.py
robusthetstest        prediction -> syslog/webhook
```

## Data

Datasetet innehåller 2 000 flöden:

- 1 400 normala
- 300 portskanningar
- 180 DDoS-flöden
- 120 flöden för lateral förflyttning

Modellen använder tio features: `duration`, `src_bytes`, `dst_bytes`,
`packet_count`, `packet_rate`, `distinct_ports`, `failed_conn_ratio`, `proto`,
`ttl_mean` och `inter_arrival_time`. Fast seed `42` ger samma data och split
vid varje körning.

## Modellresultat

Tre metoder jämförs med 5-fold cross-validation och hyperparameter-tuning:

| Modell | Test accuracy | Precision attack | Recall attack | F1 attack |
|---|---:|---:|---:|---:|
| Random Forest | 0,9600 | 0,9815 | 0,8833 | 0,9298 |
| Gradient Boosting | 0,9450 | 0,9298 | 0,8833 | 0,9060 |
| Logistic Regression | 0,9150 | 0,9135 | 0,7917 | 0,8482 |

Random Forest väljs eftersom den har högst cross-validerad F1. Se
[`docs/results/model_metrics.json`](docs/results/model_metrics.json),
[`docs/results/confusion_matrix.png`](docs/results/confusion_matrix.png) och
[`docs/results/model_comparison.png`](docs/results/model_comparison.png).

## Robusthet

`attack.py` utgår från ett korrekt detekterat portscan-flöde.

- Den enkla demon flippar Random Forest till normal efter fem perturbationssteg.
- Ingen enskild feature räcker för att flippa modellen.
- Kombinerad perturbation flippar modellen vid 47,5 % mot normalvärden.
- Logistic Regression flippar vid 40,0 %, Random Forest vid 47,5 % och
  Gradient Boosting vid 49,0 %.

Resultaten finns i
[`docs/results/robustness_metrics.json`](docs/results/robustness_metrics.json)
och analysen i [`SECURITY.md`](SECURITY.md).

## SIEM/SOAR

Klassificera ett riktigt genererat flöde med den sparade modellen:

```bash
python siem_alert.py --predict-sample port_scan --format json
python siem_alert.py --predict-sample normal --format json
```

Skicka en attackalert via UDP-syslog:

```bash
python siem_alert.py --predict-sample port_scan \
  --syslog-host 127.0.0.1 --syslog-port 5514
```

Skicka samma alert till en webhook:

```bash
python siem_alert.py --predict-sample port_scan \
  --webhook-url http://127.0.0.1:8080/alert
```

Normal trafik undertrycks och skickar ingen alert. Syslog och webhook verifieras
med lokala end-to-end-tester.

## Test

```bash
python -m unittest discover -s tests -v
python -m py_compile generate_data.py train.py attack.py siem_alert.py
```

## Projektfiler

- `generate_data.py`: dataset, features, attacktyper och brus.
- `train.py`: modelljämförelse, tuning, mätvärden och figurer.
- `attack.py`: evasion och systematiska robusthetstest.
- `siem_alert.py`: modellprediktion, alertformat, syslog och webhook.
- `SECURITY.md`: adversarial, poisoning och modellmanipulering.
- `docs/technical_report.md`: teknisk rapport.
- `docs/demo_plan.md`: live-demo och reservplan.
- `docs/presentation_outline.md`: presentationsstruktur.
- `docs/team_review_checklist.md`: granskning före merge till `main`.

## Kravstatus

### G

- [x] Fungerande modell med accuracy över 0,85
- [x] Accuracy, precision, recall och F1 dokumenterade
- [x] Arkitektur, dataset, features och träningsprocess dokumenterade
- [x] Säkerhetsanalys av egen modell
- [x] Körbart train- och attackflöde för live-demo
- [x] Meningsfulla commits från samtliga roller finns i historiken

### VG

- [x] Tre klassificeringsmetoder jämförs och motiveras
- [x] Systematiskt adversarial robusthetstest
- [x] Modell-till-SIEM/SOAR via syslog och webhook
- [x] Reproducerbar kod med fast seed och relativa sökvägar

### Före leverans

- [ ] Teamet granskar `jonny`-branchen
- [ ] Backup-video spelas in
- [ ] Godkända ändringar mergas till `main`

Demo Day är **16 juni 2026** och slutinlämningen är **19 juni 2026**.
