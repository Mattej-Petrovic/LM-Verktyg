# Labbsammanfattning - Jonny Nguyen

Datum: 2026-06-07

## Mål

Samla teamets data-, modell- och attackarbete på `jonny`-branchen och
färdigställa integration, verifiering och dokumentation utan att merga till
`main` före teamets granskning.

## Genomfört

- Mergade aktuell `main` och Julias modellbranch till `jonny`.
- Skapade en lokal `venv` och installerade alla dependencies.
- Kopplade `siem_alert.py` till den tränade `model.joblib`.
- Lade till attackprediktion från JSON och deterministiska datasetflöden.
- Undertryckte alerts för normal trafik.
- Verifierade UDP-syslog och HTTP-webhook med end-to-end-tester.
- Lade till sju unit-/integrationstester.
- Utökade `train.py` med sparade mätvärden och PNG-figurer.
- Optimerade `attack.py` från drygt en minut till cirka 3,6 sekunder.
- Sparade robusthetsresultat som JSON.
- Färdigställde README, teknisk rapport, demoplan, presentationsunderlag och
  teamets granskningschecklista.
- Rättade säkerhetsanalysen till resultaten från den integrerade koden.

## Verifierade resultat

- Random Forest valdes med 0,9600 test accuracy och 0,9298 F1 för attack.
- Gradient Boosting fick 0,9450 accuracy och 0,9060 F1.
- Logistic Regression fick 0,9150 accuracy och 0,8482 F1.
- Random Forest flippade vid 47,5 % kombinerad perturbation.
- Alla sju tester passerade.
- Portscan skapade en SIEM-alert; normalflödet skapade ingen alert.

## Kvar före main

- Teamet granskar resultaten och dokumentationen.
- Attackansvarig godkänner de uppdaterade robusthetssiffrorna.
- Backup-video spelas in.
- PR från `jonny` till `main` granskas av minst en annan teammedlem.
