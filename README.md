# Nätverksanomali-detektor

Grupprojekt: ML-baserad nätverksanomali-detektor.

Det här projektet klassificerar syntetiska nätverksflöden som antingen **normal** eller **attack** (portskanningar, DDoS, lateral förflyttning). Modellen tränas på syntetisk data direkt i repot, vilket innebär att ingenting behöver laddas ned och ingen nätanslutning krävs.

Målet är att träna modellen, jämföra resultat, testa adversarial evasion och visa hur en upptäckt kan skickas vidare till SIEM/SOAR.

## Snabbstart

Kör från repo-roten:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python train.py
python attack.py
python siem_alert.py --sample --format json
```

`train.py` skriver ut accuracy, precision, recall och F1. `attack.py` visar hur en angripare kan lura modellen genom att perturbera en attack så att den ser ut som normal trafik. `siem_alert.py` visar hur en alert kan formateras för SIEM/SOAR.

## Projektfiler

- [`generate_data.py`](generate_data.py): syntetisk nätverksdata och features.
- [`train.py`](train.py): modellträning, mätvärden och sparad modell.
- [`attack.py`](attack.py): adversarial evasion-demo.
- [`siem_alert.py`](siem_alert.py): SIEM/SOAR-alert via lokal JSON, syslog eller webhook.
- [`SECURITY.md`](SECURITY.md): säkerhetsanalys av modellen.
- [`docs/demo_plan.md`](docs/demo_plan.md): demo-flöde, beroenden från teamet och backup-plan.
- [`docs/report_outline.md`](docs/report_outline.md): rapportstruktur kopplad till bedömningskraven.

## Person D: integration och demo

Person D ansvarar för att göra projektet lätt att köra, förstå och visa. Arbetet kan påbörjas innan data-, modell- och attackdelarna är helt färdiga genom att förbereda dokumentation, demo-flöde och integrationskod.

Du behöver senare synka följande med gruppen:

- Från data: finala feature-namn, feature-förklaringar och eventuella ändringar i datasetet.
- Från modell: slutligt modellval, modellfil och mätvärden.
- Från attack/säkerhet: robusthetsresultat och förklaring av evasion-strategin.

## Vad ni ska leverera

### G: Godkänt

- [ ] Modellen tränas och ger rimliga mätvärden (accuracy > 0.85)
- [ ] Ni skriver ut och dokumenterar accuracy, precision, recall och F1
- [ ] Kort skriftlig beskrivning: vad modellen gör, vilka features som används, hur datasetet ser ut
- [ ] Ni kör `attack.py` och beskriver vad som händer (vilken attack, vilket resultat)
- [ ] Live-demo för klassen: visa train + attack i terminalen

### VG: Väl godkänt

- [ ] Jämför minst två klassificeringsmetoder (t.ex. Random Forest vs. Logistic Regression eller SVM)
- [ ] Robusthetstest: systematisk analys av hur mycket perturbation som krävs för att lura modellen, och varför
- [ ] Integration mot SIEM eller SOAR (t.ex. skicka alert till Wazuh via syslog, eller trigga ett webhook)
- [ ] Ren, reproducerbar kod: fixed seed, klar struktur, kommentarer på engelska, inga hardkodade stigar

## Roller i teamet

| Roll | Ansvar |
|------|--------|
| Dataansvarig | `generate_data.py`, feature engineering, datakvalitet |
| Modellansvarig | `train.py`, hyperparameter-tuning, jämförelse av metoder |
| Attack/säkerhet | `attack.py`, adversarial evasion, robusthetsanalys |
| Integration/demo | `siem_alert.py`, `README.md`, `docs/`, rapport och slutredovisning |

Rollerna är en startpunkt. I praktiken arbetar ni tillsammans och alla bör förstå hela systemet.

## Attackera er egen modell

Starta med det medföljande demoangreppet:

```bash
python attack.py
```

Scriptet hittar ett flöde som modellen korrekt klassificerar som attack, och perturberar det minimalt tills modellen flippar till normal. Ni ser exakt vilka variabler som ändrades och med hur mycket.

Frågor att besvara i `SECURITY.md`:

- Hur lite ändring krävdes?
- Vilka features var lättast att manipulera?
- Hur skulle ni designa om modellen för att vara mer robust?

## Arbetsflöde

Jobba i egen branch och merga inte till `main` förrän gruppen har granskat ändringarna.

```bash
git status
git add <din-fil>
git commit -m "integration: add demo plan"
git push origin <din-branch>
```

## Mer information

Projektbeskrivning, bedömningskriterier och inlämningsinstruktioner finns på Grupprojekt-sidan i portalen: https://web-gilt-three-68.vercel.app/
