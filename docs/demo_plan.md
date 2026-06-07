# Demoplan

## Förberedelser

```bash
cd ML-Network-Anomaly-Detector
source venv/bin/activate
python -m unittest discover -s tests -v
```

Ha `docs/results/confusion_matrix.png` och `model_comparison.png` öppna i VS
Code. Presentationen bör ta 10–15 minuter.

## Live-flöde

### 1. Problem och data, 2 minuter

Förklara normal trafik, portskanning, DDoS och lateral förflyttning. Visa att datasetet
har 2 000 flöden och tio features:

```bash
python generate_data.py
```

### 2. Modelljämförelse, 3 minuter

```bash
python train.py
```

Lyft fram Random Forest: 0,9600 accuracy och 0,9298 F1 för attackklassen. Visa
modelljämförelsen och confusion matrix i `docs/results/`. Förklara även att 14
av 120 attacker missades.

### 3. Adversarial robusthet, 3 minuter

```bash
python attack.py
```

Visa att den enkla demon flippar efter fem steg, att ingen enskild feature
räcker och att Random Forest flippar vid 47,5 % kombinerad perturbation.

### 4. SIEM/SOAR, 2 minuter

Attackflöde:

```bash
python siem_alert.py --predict-sample port_scan --format json
```

Normalflöde:

```bash
python siem_alert.py --predict-sample normal --format json
```

Förklara att modellen laddas från `model.joblib`, att attacken skapar alert och
att normal trafik undertrycks. Syslog och webhook är verifierade i testerna.

### 5. Säkerhet och slutsats, 2 minuter

Sammanfatta adversarial evasion, data poisoning, osäker
`joblib`-deserialisering och begränsningen med syntetisk data.

## Rollfördelning

- Dataansvarig: dataset och features
- Modellansvarig: modelljämförelse och figurer
- Attack/säkerhet: robusthet och hotanalys
- Integration/demo: arkitektur, SIEM/SOAR och slutsats

## Backup

Spela in exakt live-flödet ovan. Spara videon utanför Git och kontrollera ljud,
terminalstorlek och att `model.joblib` har skapats innan inspelningen. Om en
livekörning misslyckas kan videon användas som reserv.
