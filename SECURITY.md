# Säkerhetsanalys

Analysen omfattar tre hot mot den ML-baserade nätverksdetektorn:

1. adversarial evasion mot en tränad modell,
2. data poisoning av träningsunderlaget,
3. manipulering av den sparade modellfilen.

Resultaten är verifierade den 7 juni 2026 med seed `42`. Mätdata finns i
`docs/results/model_metrics.json` och
`docs/results/robustness_metrics.json`.

## 1. Adversarial evasion

Adversarial evasion innebär att en angripare förändrar indata så att en attack
klassificeras som normal trafik. Angreppet riktas alltså mot detektorns
beslutsgräns, inte mot själva nätverket.

Testet utgår från ett portskanningsflöde som Random Forest klassificerar korrekt
som attack. Följande egenskaper förändras stegvis:

- längre `duration`,
- lägre `packet_rate`,
- färre `distinct_ports`,
- högre `src_bytes` och `dst_bytes`,
- lägre `failed_conn_ratio`.

Den stegvisa demon flippar prediktionen från attack till normal efter fem steg.
Angriparen behöver samtidigt göra skanningen långsammare och smalare, vilket
minskar attackens effektivitet.

## 2. Systematiskt robusthetstest

### En feature i taget

Varje feature flyttas separat från attackvärdet mot medelvärdet för normal
trafik. Övriga features hålls konstanta. Ingen enskild feature flippar Random
Forest inom det testade intervallet.

Resultatet visar att modellen inte är beroende av en enda feature för detta
exempel. Det innebär däremot inte att varje feature saknar betydelse, utan att
en kombination av förändringar krävs.

### Kombinerad perturbation

Alla features flyttas samtidigt från attackvärdena mot normaltrafikens
medelvärden. Noll procent motsvarar det ursprungliga attackflödet och hundra
procent motsvarar normaltrafikens medelvärden.

Random Forest flippar vid **47,5 %**. När en feature i taget återställs vid
flippunkten visar testet att `dst_bytes` och `failed_conn_ratio` är nödvändiga
för den uppmätta evasionen.

### Jämförelse mellan modeller

| Modell | Accuracy i testet | Flip mot normal |
|---|---:|---:|
| Logistic Regression | 90,25 % | 40,0 % |
| Random Forest | 96,00 % | 47,5 % |
| Gradient Boosting | 94,50 % | 49,0 % |

Logistic Regression är lättast att lura i detta test. Gradient Boosting har
högst flippunkt, medan Random Forest har bäst klassificeringsresultat.
Prediktionskvalitet och adversarial robusthet måste därför utvärderas separat.

En möjlig förklaring är att Logistic Regression använder en linjär
beslutsgräns, medan trädensembler kan representera mer komplexa gränser.
Resultatet gäller dock ett enskilt testexempel och ska inte generaliseras till
alla dataset eller attacker.

## 3. Manipulerbara features

Det är viktigt att skilja mellan matematisk förändring och vad en angripare
praktiskt kan kontrollera.

### `distinct_ports`

Angriparen styr direkt hur många portar som kontaktas. Färre portar gör flödet
mindre misstänkt, men ger också en mindre heltäckande portskanning.

### `dst_bytes`

Angriparen har främst indirekt kontroll eftersom destinationssystemet genererar
svarstrafiken. Värdet kan påverkas genom val av förfrågningar, men inte styras
fritt.

### `failed_conn_ratio`

Featuren är svår att minska utan att förändra attackens funktion. En
portskanning mot många stängda portar skapar naturligt en hög andel misslyckade
anslutningar.

Modeller bör därför inte enbart förlita sig på features som en angripare enkelt
kan kontrollera. Featureval bör även bedömas utifrån manipulerbarhet.

## 4. Data poisoning

Data poisoning innebär att träningsdata ändras så att modellen lär sig
felaktiga samband. I projektet genereras all data i `generate_data.py`.

Seed `42` gör resultatet reproducerbart men skyddar inte mot poisoning. En
angripare med skrivrättighet kan exempelvis ändra intervallen för
portskanningar så att attacktrafik liknar normal trafik, utan att koden
kraschar.

Eftersom datagenereringen är versionshanterad är förändringar synliga i
Git-historiken. Följande åtgärder minskar risken:

- pull requests och granskning av ändrade dataintervall,
- små och tydliga commits,
- automatiska sanity checks för etiketter och featureintervall,
- jämförelse mot kända mätvärden,
- multifaktorautentisering för utvecklarkonton.

I ett system som tränas på insamlad nätverkstrafik blir angreppsytan större.
Angripare kan då försöka få manipulerad trafik inkluderad i nästa
träningsomgång.

## 5. Modellmanipulering

`train.py` sparar modellen som `model.joblib`, som sedan läses av `attack.py`
och `siem_alert.py`.

Två centrala risker finns:

1. modellen kan bytas mot en modell som medvetet felklassificerar trafik,
2. `joblib` bygger på pickle-deserialisering och kan exekvera kod från en
   manipulerad fil.

Projektet ignorerar därför `model.joblib` i Git. Varje användare tränar modellen
lokalt och ska aldrig ladda en modellfil från en opålitlig källa.

En produktionslösning bör kompletteras med:

- signerade modellartefakter och verifiering av checksumma,
- begränsade filrättigheter,
- versionshanterat modellregister,
- isolerad exekveringsmiljö,
- loggning av modellversion och träningsdata.

## 6. SIEM/SOAR som kompletterande kontroll

En ML-prediktion bör inte ensam avgöra en incident. `siem_alert.py` skickar
modellresultatet tillsammans med confidence och nätverksfeatures så att ett
SIEM kan kombinera alerten med annan kontext, exempelvis:

- tidigare händelser från samma källa,
- autentiseringsloggar,
- asset-värde och nätverkszon,
- signaturbaserade detektioner,
- trösklar och korrelationsregler.

Denna kombination minskar beroendet av ett enskilt modellbeslut.

## 7. Begränsningar

- Datasetet är syntetiskt och innehåller endast 2 000 flöden.
- Robusthetstestet använder ett portskanningsexempel.
- Endast en perturbationsstrategi testas.
- Resultatet mäter inte fysisk genomförbarhet för varje featurekombination.
- SIEM-transporten verifieras lokalt, inte mot en produktionsmiljö.

Fortsatt arbete bör testa flera exempel per attacktyp, fler
perturbationsstrategier och riktig nätverkstrafik med tydlig etikettering.

## 8. Slutsats

Random Forest ger bäst klassificeringsresultat men kan fortfarande luras genom
kombinerad featuremanipulation. Säkerheten ligger därför inte enbart i
modellvalet. Den kräver kontrollerad träningsdata, betrodda modellartefakter,
robusta features, kontinuerlig testning och kontextuell analys i SIEM/SOAR.

*M4K Gang, 2026*
