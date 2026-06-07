# Presentationsunderlag

## Bild 1: Problemet

- Traditionella regler missar nya beteenden.
- ML klassificerar nätverksflöden som normal eller attack.
- Systemet visar både nytta och säkerhetsrisker.

## Bild 2: Arkitektur

```text
Data -> Träning -> Modell -> Attacktest -> SIEM/SOAR
```

## Bild 3: Dataset

- 2 000 syntetiska flöden
- 1 400 normal, 600 attack
- Portskanning, DDoS och lateral förflyttning
- Tio nätverksfeatures, seed 42

## Bild 4: Modellresultat

- Visa `model_comparison.png`
- Random Forest: 96,0 % accuracy
- Attack F1: 92,98 %
- Fjorton av 120 attacker missades

## Bild 5: Confusion matrix

- Visa `confusion_matrix.png`
- Förklara false positive och false negative
- Betona att recall är viktigt i säkerhet

## Bild 6: Adversarial robusthet

- Evasion genom feature perturbation
- Ingen ensam feature flippade modellen
- Kombinerad flip: Random Forest 47,5 %
- Gradient Boosting mest robust i detta test: 49,0 %

## Bild 7: SIEM/SOAR

- Modellprediktion skapar strukturerad alert
- Normal trafik undertrycks
- UDP-syslog och HTTP-webhook
- Verifierat med end-to-end-tester

## Bild 8: Säkerhet och begränsningar

- Evasion, poisoning och modellmanipulering
- Syntetisk data är inte produktionsdata
- Lokal modellfil ska inte delas eller laddas från opålitlig källa

## Bild 9: Slutsats

- Fungerande modell, robusthetstest och SIEM/SOAR-integration
- Prestanda och robusthet är olika egenskaper
- Nästa steg: riktig trafik, autentiserad SIEM och driftövervakning
