# Presentationsunderlag

## Slide 1: Problemet

- Traditionella regler missar nya beteenden.
- ML klassificerar nätverksflöden som normal eller attack.
- Systemet visar både nytta och säkerhetsrisker.

## Slide 2: Arkitektur

```text
Data -> Träning -> Modell -> Attacktest -> SIEM/SOAR
```

## Slide 3: Dataset

- 2 000 syntetiska flöden
- 1 400 normal, 600 attack
- Port scan, DDoS och lateral movement
- Tio nätverksfeatures, seed 42

## Slide 4: Modellresultat

- Visa `model_comparison.png`
- Random Forest: 96,0 % accuracy
- Attack F1: 92,98 %
- Fjorton av 120 attacker missades

## Slide 5: Confusion matrix

- Visa `confusion_matrix.png`
- Förklara false positive och false negative
- Betona att recall är viktigt i säkerhet

## Slide 6: Adversarial test

- Evasion genom feature perturbation
- Ingen ensam feature flippade modellen
- Kombinerad flip: Random Forest 47,5 %
- Gradient Boosting mest robust i detta test: 49,0 %

## Slide 7: SIEM/SOAR

- Modellprediktion skapar strukturerad alert
- Normal trafik undertrycks
- UDP-syslog och HTTP-webhook
- Verifierat med end-to-end-tester

## Slide 8: Säkerhet och begränsningar

- Evasion, poisoning och modellmanipulering
- Syntetisk data är inte produktionsdata
- Lokal modellfil ska inte delas eller laddas från opålitlig källa

## Slide 9: Slutsats

- Alla G-krav och fyra VG-spår implementerade
- Prestanda och robusthet är olika egenskaper
- Nästa steg: riktig trafik, autentiserad SIEM och driftövervakning
