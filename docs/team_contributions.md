# Teamets arbetsinsats och labbsammanfattning

Sammanställningen bygger på Git-historiken till och med den 7 juni 2026.
Commit-hashar anges för att bidragen ska kunna verifieras i repot.

## Arbetsfördelning

| Medlem | Huvudansvar | Centrala commits |
|---|---|---|
| Carl Persson | Data och feature engineering | `285a224`, `4346cbe`, `ecaa3ed` |
| Julia Persson | Modellträning och modelljämförelse | `aaf422b` |
| Mattej Petrovic | Adversarial attack och säkerhetsanalys | `2431141`, `1bd6487`, `4ee5655` |
| Jonny Nguyen | Integration, testning, dokumentation och demo | `a0f9451`, `9b20a0e` |

Merge-commits redovisas inte som separata tekniska bidrag.

## Tidslinje

| Datum | Sammanfattning |
|---|---|
| 2–3 juni | Repo och startkod etablerades. Projektstrukturen förenklades och integrationsarbetet påbörjades. |
| 4 juni | Modelljämförelse, adversarial robusthetstest och säkerhetsanalys utvecklades. |
| 5 juni | Datasetet utökades med fler features, attacktyper, brus och sanity checks. |
| 7 juni | Teamets delar integrerades, resultat verifierades och SIEM/SOAR, tester, figurer och slutdokumentation färdigställdes. |

## Carl Persson: data och feature engineering

Carl vidareutvecklade `generate_data.py` från startversionen till projektets
slutliga dataset.

Arbetet omfattade:

- utökning från sju till tio modellfeatures,
- tillägg av `proto`, `ttl_mean` och `inter_arrival_time`,
- separat `attack_type` för normal trafik, portskanning, DDoS och lateral
  förflyttning,
- realistisk fördelning mellan attacktyperna,
- överlappande featureintervall för ett mindre trivialt problem,
- uppdelning av DDoS i högvolym och low-and-slow,
- Gaussiskt brus med olika nivåer för trafiktyperna,
- sanity checks för etiketter, paketantal och anslutningskvot,
- bibehållen reproducerbarhet med seed `42`.

Resultatet blev ett dataset med 2 000 flöden och större variation än
startkoden.

## Julia Persson: modellträning och jämförelse

Julia byggde om `train.py` från träning av en enda Random Forest till en
jämförelse av tre metoder:

- Logistic Regression,
- Random Forest,
- Gradient Boosting.

Arbetet omfattade:

- gemensamma pipelines med skalning,
- hyperparametergrider för samtliga modeller,
- femfaldig `GridSearchCV`,
- F1 som optimeringsmått,
- rapportering av accuracy, F1 och confidence,
- val och sparande av den bästa modellen i `model.joblib`,
- funktionen `build_candidates()`, som även används av robusthetstestet.

Den integrerade versionen kompletterades senare med precision, recall,
resultatfiler och figurer utan att ändra Julias grundläggande modellupplägg.

## Mattej Petrovic: attack och säkerhetsanalys

Mattej utvecklade `attack.py` och den ursprungliga säkerhetsanalysen.

Arbetet omfattade:

- etablering av en fristående körbar baslinje från startkoden,
- adversarial evasion mot ett korrekt detekterat attackflöde,
- stegvis förändring av flödet tills modellen flippar till normal,
- robusthetstest av en feature i taget,
- kombinerad sökning efter minsta perturbation,
- analys av vilka features som är nödvändiga vid flippunkten,
- jämförelse av robusthet mellan tre modelltyper,
- analys av adversarial evasion, data poisoning och modellmanipulering,
- diskussion av praktiskt manipulerbara nätverksfeatures.

Attackdelen integrerades senare med det slutliga datasetet, optimerades för
batchprediktion och kompletterades med sparade JSON-resultat.

## Jonny Nguyen: integration, dokumentation och demo

Jonny organiserade projektet i repo-roten och utvecklade integrations- och
leveransdelen.

Arbetet omfattade:

- förenklad projektstruktur utan extra `TEMPLATE`-nivå,
- första versionen av `siem_alert.py`,
- strukturerade alerts i JSON,
- UDP-syslog och HTTP-webhook,
- koppling mellan `model.joblib` och verkliga alertprediktioner,
- undertryckning av normal trafik,
- unit- och end-to-end-tester för alertlogik och transporter,
- generering av confusion matrix, modelljämförelse och JSON-mätvärden,
- prestandaoptimering av robusthetstestet,
- README, teknisk rapport, säkerhetsredigering, demo- och
  presentationsunderlag,
- integration av teamets branches i en gemensam granskningsbranch.

## Gemensamt integrationsarbete

Teamets delar utvecklades separat och kombinerades därefter till ett
sammanhängande flöde:

```text
data -> modell -> robusthetstest -> SIEM/SOAR -> dokumentation och demo
```

Efter integrationen verifierades följande:

- Random Forest valdes med 0,9600 accuracy och 0,9298 attack-F1,
- robusthetstestet kördes mot alla tre modeller,
- portskanning skapade en strukturerad alert,
- normal trafik skapade ingen alert,
- syslog och webhook tog emot alerten i lokala end-to-end-tester,
- sju automatiserade tester passerade.

## Reflektion

Commit-historiken visar en tydlig rollfördelning där varje medlem bidrog med en
egen teknisk del. Integrationsarbetet visade samtidigt att delarna behövde
verifieras tillsammans: ett ändrat dataset påverkar både modellresultat,
robusthetssiffror och dokumentation.

Den viktigaste gemensamma lärdomen är därför att reproducerbara resultat och
återkommande end-to-end-testning är lika viktiga som respektive enskild
kodmodul.
