# Nätverksanomali-detektor

Det här projektet är ett startpaket för ett maskininlärningsbaserat system som klassificerar nätverksflöden som antingen **normal** eller **attack** (portskanningar, DDoS, lateral förflyttning). Modellen tränas på syntetisk data direkt i repot, vilket innebär att ingenting behöver laddas ned och ingen nätanslutning krävs. Tanken är att ni får en fungerande baslinje på tre kommandon, och sedan förbättrar, utvärderar och attackerar er egen modell.

## Snabbstart

```bash
python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
python train.py
python attack.py
```

Det är allt. `train.py` skriver ut accuracy, precision, recall och F1. `attack.py` visar hur en angripare kan lura modellen genom att perturbera en attack så att den ser ut som normal trafik.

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
| Presentation | Demo, dokumentation, SECURITY.md, slutredovisning |

Rollerna är en startpunkt. I praktiken arbetar ni tillsammans och alla bör förstå hela systemet.

## Attackera er egen modell

Starta med det medföljande demoangreppet:

```bash
python attack.py
```

Scriptet hittar ett flöde som modellen korrekt klassificerar som attack, och perturberar det minimalt tills modellen flippar till normal. Ni ser exakt vilka variabler som ändrades och med hur mycket.

Frågor att besvara i SECURITY.md:
- Hur lite ändring krävdes?
- Vilka features var lättast att manipulera?
- Hur skulle ni designa om modellen för att vara mer robust?

## Skala upp med riktig data

När ni vill gå bortom syntetisk data kan ni använda följande offentliga dataset. Ladda ned och ersätt `generate_data.py` med en laddningsfunktion som returnerar samma kolumnformat.

- **CICIDS2017** (Canadian Institute for Cybersecurity): portskanning, DDoS, brute force, infiltration.
  `https://www.unb.ca/cic/datasets/ids-2017.html`
- **NSL-KDD**: klassiskt IDS-benchmark, rensat från duplikat jämfört med KDD99.
  `https://www.unb.ca/cic/datasets/nsl.html`
- **UNSW-NB15**: modern mix av normaltrafik och nio attackkategorier.
  `https://research.unsw.edu.au/projects/unsw-nb15-dataset`

## Mer information

Projektbeskrivning, bedömningskriterier och inlämningsinstruktioner finns på **Grupprojekt-sidan i portalen**: https://web-gilt-three-68.vercel.app/
