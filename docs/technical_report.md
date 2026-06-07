# Teknisk rapport: ML-baserad nätverksanomali-detektor

## 1. Sammanfattning

Projektet undersöker hur maskininlärning kan användas för att identifiera
avvikande nätverksflöden. Systemet genererar syntetisk data, tränar och jämför
tre klassificeringsmodeller, mäter modellernas motståndskraft mot adversarial
evasion och skickar detekterade attacker vidare till SIEM/SOAR.

Den valda modellen, Random Forest, uppnår 96,0 % accuracy och F1-värdet 0,9298
för attackklassen. Robusthetstestet visar samtidigt att modellen kan luras när
ett portskanningsflöde förändras 47,5 % mot genomsnittlig normal trafik.

## 2. Syfte och frågeställningar

Projektet besvarar följande frågor:

1. Kan syntetiska nätverksflöden klassificeras med accuracy över 0,85?
2. Hur skiljer sig Logistic Regression, Random Forest och Gradient Boosting?
3. Hur mycket måste ett attackflöde förändras för att undvika detektion?
4. Hur kan en modellprediktion omvandlas till en praktisk SIEM/SOAR-alert?

## 3. Arkitektur och dataflöde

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

1. `generate_data.py` skapar reproducerbara nätverksflöden.
2. `train.py` jämför modeller, väljer den bästa och sparar resultat.
3. `attack.py` utför evasion- och robusthetstest.
4. `siem_alert.py` laddar modellen, klassificerar ett flöde och skickar alert
   när prediktionen är attack.

## 4. Dataset och feature engineering

Datasetet innehåller 2 000 syntetiska flöden:

| Klass/typ | Antal |
|---|---:|
| Normal | 1 400 |
| Portskanning | 300 |
| DDoS | 180 |
| Lateral förflyttning | 120 |

Följande tio features används:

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

Klasserna har avsiktligt överlappande intervall. Numeriska features kompletteras
med Gaussiskt brus för att undvika ett helt trivialt klassificeringsproblem.
DDoS delas dessutom upp i högvolymstrafik och low-and-slow-trafik.

Seed `42` gör datagenerering och train/test-delning reproducerbara. Syntetisk
data är dock en förenkling och resultaten ska inte tolkas som
produktionsprestanda på verklig nätverkstrafik.

## 5. Modellträning

Datasetet delas stratifierat i 80 % träningsdata och 20 % testdata. Tre metoder
jämförs:

- Logistic Regression, en linjär baslinje
- Random Forest, en bagging-ensemble
- Gradient Boosting, en boosting-ensemble

Varje modell genomgår en mindre `GridSearchCV` med fem folds. Modellerna väljs
utifrån cross-validerad F1, eftersom både missade attacker och falsklarm är
viktiga i ett säkerhetssystem. Testmängden används därefter för slutlig
utvärdering.

## 6. Modellresultat

| Modell | CV F1 | Accuracy | Precision | Recall | Test F1 |
|---|---:|---:|---:|---:|---:|
| Random Forest | 0,9269 | 0,9600 | 0,9815 | 0,8833 | 0,9298 |
| Gradient Boosting | 0,9196 | 0,9450 | 0,9298 | 0,8833 | 0,9060 |
| Logistic Regression | 0,8104 | 0,9150 | 0,9135 | 0,7917 | 0,8482 |

Random Forest väljs eftersom modellen har högst cross-validerad F1. På
testmängden klassificeras 278 av 280 normala flöden och 106 av 120 attacker
korrekt. Fjorton attacker missas, vilket visar varför accuracy inte bör
användas som enda kvalitetsmått.

![Jämförelse av modellernas attackmått](results/model_comparison.png)

![Confusion matrix för Random Forest](results/confusion_matrix.png)

## 7. Adversarial evasion och robusthet

Robusthetstestet utgår från ett portskanningsflöde som Random Forest
klassificerar som attack med hög säkerhet. Testet omfattar fyra delar:

1. **Stegvis evasion:** flödet görs långsammare, sprids över längre tid,
   kontaktar färre portar och får mer byte-trafik. Prediktionen flippar till
   normal efter fem steg.
2. **En feature i taget:** varje feature flyttas separat mot medelvärdet för
   normal trafik. Ingen enskild feature flippar modellen inom testintervallet.
3. **Kombinerad perturbation:** alla features flyttas samtidigt mot normal
   trafik. Random Forest flippar vid 47,5 %. Vid flippunkten är `dst_bytes` och
   `failed_conn_ratio` nödvändiga för resultatet.
4. **Modelljämförelse:** samma attack och metod används mot samtliga tre
   modeller.

| Modell | Accuracy i robusthetstest | Flip mot normal |
|---|---:|---:|
| Logistic Regression | 0,9025 | 40,0 % |
| Random Forest | 0,9600 | 47,5 % |
| Gradient Boosting | 0,9450 | 49,0 % |

Gradient Boosting har högst flippunkt i just detta test, medan Random Forest har
bäst klassificeringsresultat. Resultatet visar att prediktionskvalitet och
adversarial robusthet är separata egenskaper.

Den fördjupade hotanalysen finns i [SECURITY.md](../SECURITY.md).

## 8. SIEM/SOAR-integration

`siem_alert.py` utför följande steg:

1. läser ett feature-objekt eller väljer ett reproducerbart exempel,
2. laddar den lokalt tränade modellen,
3. gör en prediktion och beräknar attackprobabilitet,
4. undertrycker normal trafik,
5. skapar en strukturerad JSON-alert för attacker,
6. skickar alerten via UDP-syslog eller HTTP-webhook.

Alerten innehåller timestamp, källa, eventtyp, allvarlighetsgrad, prediktion,
confidence, meddelande och nätverksfeatures. Allvarlighetsgraden blir
`critical` vid attackprobabilitet på minst 0,95 och annars `high`.

UDP- och HTTP-transport verifieras med lokala end-to-end-tester. En
produktionsversion bör även ha TLS, autentisering, köhantering, retries och ett
fast schema anpassat till mottagande SIEM.

## 9. Testning och reproducerbarhet

Projektets huvudflöde verifieras med:

```bash
python train.py
python attack.py
python siem_alert.py --predict-sample port_scan --format json
python siem_alert.py --predict-sample normal --format json
python -m unittest discover -s tests -v
```

Mätvärden och figurer sparas i `docs/results/`. Dependencies är
versionsbegränsade, sökvägarna är relativa och seed är fast.

## 10. Säkerhet och begränsningar

- Datasetet är syntetiskt och relativt litet.
- Robusthetstestet fokuserar på ett enskilt portskanningsexempel.
- Hyperparametergriderna är begränsade.
- SIEM-transporten är verifierad lokalt men inte mot en extern Wazuh-instans.
- `joblib` får endast läsa lokalt genererade och betrodda modellfiler.
- En produktionsmodell behöver driftövervakning och återträning på granskad
  verklig data.

## 11. Slutsats

Projektet uppfyller målet att bygga en fungerande och reproducerbar
nätverksanomali-detektor med dokumenterade mätvärden. Jämförelsen visar att
Random Forest ger bäst samlad klassificeringsprestanda, men robusthetstestet
visar samtidigt att ingen modell är immun mot manipulerad indata.

SIEM/SOAR-integrationen demonstrerar hur en ML-prediktion kan ingå i ett större
säkerhetsflöde. Den viktigaste lärdomen är att en säker ML-lösning måste
utvärderas både för normal prestanda, adversarial robusthet och praktisk
integration.

## 12. Teamets bidrag

Arbetsfördelning och commitunderlag redovisas i
[team_contributions.md](team_contributions.md).
