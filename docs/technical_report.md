# Teknisk rapport: ML-baserad nätverksanomali-detektor

## 1. Översikt

Systemet klassificerar nätverksflöden som normal trafik eller attack. Målet är
att kombinera reproducerbar maskininlärning med säkerhetsanalys och en praktisk
SIEM/SOAR-integration. Projektet körs lokalt och kräver ingen extern datakälla.

## 2. Arkitektur och dataflöde

```text
generate_data.py -> train.py -> model.joblib
                         |             |
                         v             v
                 docs/results/     attack.py
                                       |
                                       v
                                  siem_alert.py
                                  syslog/webhook
```

`generate_data.py` skapar datasetet. `train.py` jämför modeller, väljer den
bästa och sparar både modell och resultat. `attack.py` mäter hur modellen
reagerar på adversarial perturbation. `siem_alert.py` laddar modellen,
klassificerar ett flöde och skickar endast alert när prediktionen är attack.

## 3. Dataset och features

Datasetet innehåller 2 000 syntetiska nätverksflöden:

| Klass/typ | Antal |
|---|---:|
| Normal | 1 400 |
| Port scan | 300 |
| DDoS | 180 |
| Lateral movement | 120 |

Tio features används:

| Feature | Betydelse |
|---|---|
| `duration` | Flödets längd i sekunder |
| `src_bytes` | Bytes skickade från källan |
| `dst_bytes` | Bytes skickade från destinationen |
| `packet_count` | Totalt antal paket |
| `packet_rate` | Paket per sekund |
| `distinct_ports` | Antal kontaktade destinationsportar |
| `failed_conn_ratio` | Andel misslyckade anslutningar |
| `proto` | Protokoll, 6 för TCP och 17 för UDP |
| `ttl_mean` | Genomsnittligt TTL-värde |
| `inter_arrival_time` | Genomsnittlig tid mellan paket |

Klasserna överlappar avsiktligt och numeriska features får Gaussiskt brus. Det
gör uppgiften mer realistisk än helt separerade intervall. Seed `42` används för
att samma dataset och train/test-split ska kunna återskapas.

Begränsningen är att syntetisk data inte representerar all variation, drift och
mätfel i riktig nätverkstrafik. Resultaten visar projektets metod, inte
produktionsprestanda.

## 4. Modellträning och utvärdering

Data delas stratifierat i 80 % träning och 20 % test. Tre modeller jämförs:

- Logistic Regression som linjär baslinje
- Random Forest som bagging-ensemble
- Gradient Boosting som boosting-ensemble

Varje modell genomgår en mindre `GridSearchCV` med fem folds och F1 som
optimeringsmått. F1 prioriteras eftersom både missade attacker och falsklarm är
viktiga i ett säkerhetssystem.

| Modell | CV F1 | Accuracy | Precision | Recall | Test F1 |
|---|---:|---:|---:|---:|---:|
| Random Forest | 0,9269 | 0,9600 | 0,9815 | 0,8833 | 0,9298 |
| Gradient Boosting | 0,9196 | 0,9450 | 0,9298 | 0,8833 | 0,9060 |
| Logistic Regression | 0,8104 | 0,9150 | 0,9135 | 0,7917 | 0,8482 |

Random Forest väljs på högst cross-validerad F1. På testmängden klassificerar
den 278 av 280 normala flöden korrekt och 106 av 120 attacker korrekt.
Fjorton attacker missas, vilket visar varför accuracy ensam inte räcker.

## 5. Robusthet och säkerhet

Evasion-testet väljer ett korrekt detekterat portscan-flöde och gör det gradvis
mer likt normal trafik. Den enkla demon flippar modellen efter fem steg.

När en feature ändras i taget flippar modellen inte. När alla features blandas
mot normalvärden samtidigt flippar Random Forest vid 47,5 %. `dst_bytes` och
`failed_conn_ratio` är nödvändiga vid den uppmätta flippunkten.

| Modell | Test accuracy i robusthetstest | Flip mot normal |
|---|---:|---:|
| Logistic Regression | 0,9025 | 40,0 % |
| Random Forest | 0,9600 | 47,5 % |
| Gradient Boosting | 0,9450 | 49,0 % |

Gradient Boosting är svårast att lura i just detta test, medan Random Forest har
bäst klassificeringsresultat. Detta visar att prestanda och robusthet bör
utvärderas separat.

`SECURITY.md` analyserar också data poisoning och riskerna med att läsa
opålitliga `joblib`-filer. Modellfilen ignoreras av Git och tränas lokalt.

## 6. SIEM/SOAR-integration

`siem_alert.py` kan:

1. läsa ett feature-objekt eller välja ett deterministiskt datasetflöde,
2. ladda `model.joblib`,
3. göra en prediktion och beräkna attackprobabilitet,
4. undertrycka normal trafik,
5. skapa strukturerad JSON för attacker,
6. skicka alerten via UDP-syslog eller HTTP-webhook.

Alerten innehåller timestamp, källa, eventtyp, severity, prediktion,
confidence, meddelande och samtliga features. Severity blir `critical` vid
attackprobabilitet på minst 0,95, annars `high`.

Lokala end-to-end-tester verifierar att både UDP- och HTTP-mottagare tar emot
payloaden. En framtida produktionsversion bör använda TLS, autentisering,
köhantering, retries och ett fast schema för mottagande SIEM.

## 7. Testning och reproducerbarhet

Projektet verifieras med:

```bash
python train.py
python attack.py
python siem_alert.py --predict-sample port_scan --format json
python siem_alert.py --predict-sample normal --format json
python -m unittest discover -s tests -v
```

Resultat och figurer skrivs till `docs/results/`. Alla sökvägar är relativa,
dependencies är versionsbegränsade och seed är fast.

## 8. Begränsningar och förbättringar

- Testdatan är syntetisk och relativt liten.
- Robusthetstestet fokuserar på ett portscan-flöde.
- Hyperparametergriderna är små och bör breddas på ett större dataset.
- SIEM-transporten är verifierad lokalt men inte mot en extern Wazuh-instans.
- Modellen bör övervakas för datadrift och återtränas på granskad riktig data.

## 9. Teamets bidrag

| Roll | Huvudbidrag |
|---|---|
| Data | Dataset, features, attacktyper, klassbalans och brus |
| Modell | Tre modeller, tuning, mätvärden och modellval |
| Attack/säkerhet | Evasion, robusthetstest och `SECURITY.md` |
| Integration/demo | SIEM/SOAR, README, rapport, tester och demo |

Arbetet har genomförts i separata branches och samlats i `jonny` för
teamgranskning innan merge till `main`.
