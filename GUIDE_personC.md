# Projektguide — ML-baserad nätverksanomali-detektor

Skriven för dig som jobbat med attack/säkerhet (Person C) och vill
förstå hela projektet, inte bara din egen del.

---

## 1. Vad är projektet egentligen?

Vi bygger ett verktyg som **läser nätverksflöden och avgör om de är normala
eller en attack**. Flöden är kortfattad statistik om en nätverksuppkoppling —
"vem skickade vad, hur snabbt, till hur många portar" — inte råa paket.

Modellen vi tränar är en **klassificerare**: den tittar på siffrorna och
väljer ett av två svar: NORMAL eller ATTACK. Den lär sig inte av handskrivna
regler utan av **exempel** — det är det som är machine learning.

Datan är helt **syntetisk**: `generate_data.py` hittar på alla 2 000 flöden
med en slumpgenerator. Inget riktigt nätverk är inblandat. Det gör projektet
reproducerbart och körbart offline, men det betyder också att siffrorna inte
direkt speglar hur en riktig modell skulle prestera på verklig trafik.

---

## 2. Filerna och vad de gör

```
generate_data.py   →   train.py   →   model.joblib
                                           |
                              ┌────────────┴────────────┐
                         attack.py               siem_alert.py
                    (robusthetstest)         (alert till SIEM/SOAR)
```

### generate_data.py — Carl (Person A)

Skapar datasetet. Kör `python generate_data.py` så printar den statistik och
avslutar. Inget sparas till disk — den importeras av de andra filerna.

Den producerar **2 000 flöden** med en fast seed (`SEED = 42`) så att
resultatet blir exakt likadant varje körning.

| Trafiktyp | Antal | Vad det simulerar |
|---|---:|---|
| Normal | 1 400 | Vanlig HTTP/SSH/DNS-trafik |
| Portskanning | 300 | Angripare som knackar på massor av portar |
| DDoS | 180 | Överbelastningsattack (hög volym + low-and-slow-variant) |
| Lateral förflyttning | 120 | Angripare som rör sig inne i nätverket |

Varje flöde har **10 features** (kolumner):

| Feature | Vad det mäter | Varför det är relevant |
|---|---|---|
| `duration` | Hur länge uppkopplingen varar (sekunder) | Skanningar är korta |
| `src_bytes` | Bytes som källan skickar | Skanningar skickar lite |
| `dst_bytes` | Bytes som destinationen skickar | Normalt = mer svar |
| `packet_count` | Totalt antal paket | Mängd trafik |
| `packet_rate` | Paket per sekund | Hastigheten — DDoS är snabb |
| `distinct_ports` | Antal unika målportar | Skanningar rör massor av portar |
| `failed_conn_ratio` | Andel misslyckade anslutningar (0–1) | Skanning slår på stängda portar |
| `proto` | Protokoll: 6=TCP, 17=UDP | DDoS använder mer UDP |
| `ttl_mean` | Genomsnittligt TTL-värde | Kan avslöja spoofat ursprung |
| `inter_arrival_time` | Tid mellan paket (sekunder) | DDoS har extremt täta paket |

Carl lade till överlappande intervall med avsikt och Gaussiskt brus så att
klasserna inte är trivialt separerbara — det gör att modellen faktiskt måste
lära sig mönster, inte bara memorera.

---

### train.py — Julia (Person B)

Tränar och jämför tre modeller, väljer den bästa och sparar den.

Flödet:
1. Anropar `generate_dataset()` → hämtar de 2 000 flödena
2. Delar 80 % träning / 20 % test (stratifierat så klassbalansen bevaras)
3. Kör `GridSearchCV` med 5-faldig korsvalidering på varje modell —
   testar olika hyperparametrar och väljer de bästa per modell
4. Utvärderar den vinnande konfigurationen på testdatan
5. Sparar bästa modell som `model.joblib`, mätvärden till `docs/results/`

**De tre modellerna:**

| Modell | Typ | Hur den fungerar kortfattat |
|---|---|---|
| Logistic Regression | Linjär | Drar en rak gräns i feature-rymden |
| Random Forest | Ensemble (bagging) | ~100 beslutsträd som röstar, majoriteten vinner |
| Gradient Boosting | Ensemble (boosting) | Bygger träd i sekvens, varje träd fixar föregåendes fel |

**Resultat:**

| Modell | Accuracy | Precision (attack) | Recall (attack) | F1 (attack) |
|---|---:|---:|---:|---:|
| Random Forest | 0,9600 | 0,9815 | 0,8833 | 0,9298 |
| Gradient Boosting | 0,9450 | 0,9298 | 0,8833 | 0,9060 |
| Logistic Regression | 0,9150 | 0,9135 | 0,7917 | 0,8482 |

**Varför F1 och inte bara accuracy?** Accuracy räknar rätt/fel på alla flöden.
På obalanserade dataset (vi har 70 % normal) kan en modell som alltid svarar
"normal" nå 70 % accuracy utan att hitta en enda attack. F1 balanserar
precision (hur många av larmen var verkliga attacker?) och recall (hur många
verkliga attacker hittades?). I säkerhetssammanhang är missade attacker
(låg recall) farligare än falsklarm (låg precision).

Random Forest väljs som slutmodell (högst korsvaliderat F1).

---

### attack.py — Mattej/du (Person C)

Det här är din fil. Den **attackerar den tränade modellens detekteringsförmåga**
— inte nätverket. Modellen är vakten, du bevisar att den kan luras.

Scriptet kör fyra delar i sekvens:

**Del 1 — Evasion-demo**
Tar ett portskanningsflöde som modellen klassar som ATTACK med hög säkerhet
och perturberar det stegvis: sprider skanningen över längre tid, sänker
`packet_rate`, minskar `distinct_ports`, lägger till lite padding-bytes.
Upprepas tills modellen flippar till NORMAL. I vår körning räcker 5 steg.

*Poängen:* visar konkret att modellen går att lura.

**Del 2 — Per-feature robusthetstest**
Rör EN feature i taget mot normalt beteende (alla andra frysta) och mäter
hur stor ändring som krävs för att flippa modellen.

Resultat: **ingen enskild feature räcker**. Det är inte ett misslyckande —
det är ett resultat. Random Forest tittar på features i kombination via sina
beslutsträd. Att en feature inte räcker ensam betyder att modellen är robust
mot enskilda-feature-attacker.

**Del 3 — Kombinerad minimal perturbation**
Drar ALLA features samtidigt från attackvärden mot normal-medelvärdet i små
steg. Letar efter den minsta totala förändring (uttryckt som %) som flippar
modellen.

Vår Random Forest flippar vid **47,5 %**. Det innebär att angriparen måste
sudda ut nästan halva attacken innan detektorn luras — relativt robust.

Testet identifierar också vilka features som *bär* attacken: om man ångrar en
feature i taget vid flippunkten och modellen flippar tillbaka, var den featuren
nödvändig. Hos oss: `dst_bytes` och `failed_conn_ratio`.

**Del 4 — Modelljämförelse ur säkerhetsperspektiv**
Kör samma robusthetstest mot alla tre modeller:

| Modell | Accuracy | Flippar vid |
|---|---:|---:|
| Logistic Regression | 0,9025 | 40,0 % |
| Random Forest | 0,9600 | 47,5 % |
| Gradient Boosting | 0,9450 | 49,0 % |

**Kärninsikt:** Logistic Regression och Random Forest är nästan lika noggranna
men inte alls lika robusta. LR luras vid 40 %, RF kräver 47,5 % — RF är
betydligt svårare att lura trots liknande accuracy.

*Varför LR är lättast att lura:* LR drar en **rak linje** mellan normal och
attack. Det räcker att nudda linjen för att byta sida. RF bygger ~100
beslutsträd som röstar — för att lura RF måste man vända majoriteten av träden,
vilket kräver en mycket större förändring. Enklare modeller = lättare att
lura med adversarial perturbation, känt fenomen inom ML-säkerhet.

*Koppling till Julia:* hennes modellval landade på RF via korsvaliderat F1,
och RF råkade vara den mest robusta modellen. Noggrannhet och robusthet
sammanföll här — men det är inte garanterat. Ett moget säkerhetsverktyg borde
mäta båda explicit.

---

### siem_alert.py — Jonny (Person D)

Integrationen. Tar en modellprediktion och skickar en strukturerad alert
vidare till ett SIEM eller SOAR-system (t.ex. Wazuh).

**SIEM** (Security Information and Event Management) = ett centralt system
som samlar säkerhetshändelser från hela infrastrukturen. Tänk en stor loggbok
med larm. **SOAR** (Security Orchestration, Automation and Response) =
automatiserar svaret på larmen, t.ex. blockera en IP automatiskt.

Flödet i scriptet:
1. Tar emot features (antingen från kommandoraden eller stdin)
2. Laddar `model.joblib` och kör en prediktion
3. Om NORMAL → undertrycker, inget larm skickas
4. Om ATTACK → skapar en strukturerad JSON-alert med timestamp, severity,
   confidence, features och meddelande
5. Skickar alerten via **UDP-syslog** eller **HTTP-webhook**

**Severity-logik:**
- `critical` om attackprobabilitet ≥ 0,95
- `high` annars

Körexempel:
```bash
# Klassificera ett portskanning-flöde och visa JSON-alerten
python siem_alert.py --predict-sample port_scan --format json

# Skicka till en lokal syslog-mottagare
python siem_alert.py --predict-sample port_scan --syslog-host 127.0.0.1 --syslog-port 5514

# Normal trafik → ingen alert
python siem_alert.py --predict-sample normal --format json
```

`tests/test_siem_alert.py` innehåller 7 automatiserade tester inklusive
end-to-end-tester med riktiga lokala UDP-sockets och HTTP-servrar.

---

## 3. Hela kedjan i ett svep

```
python train.py
    └─ anropar generate_data.py
    └─ tränar 3 modeller, väljer bästa
    └─ sparar model.joblib + docs/results/*.json + *.png

python attack.py
    └─ anropar generate_data.py (för att hämta normaldata + attackexempel)
    └─ laddar model.joblib
    └─ kör 4 robusthetstest, printar analys

python siem_alert.py --predict-sample port_scan --format json
    └─ anropar generate_data.py (för att hämta ett portskanning-exempel)
    └─ laddar model.joblib
    └─ kör prediktion → skapar alert → skriver ut / skickar
```

`model.joblib` är länken mellan `train.py` och de andra två. Den innehåller
den tränade pipelines (StandardScaler + Random Forest). Den committas INTE
till Git — alla kör `train.py` lokalt och genererar sin egen.

---

## 4. Säkerhetsanalys — de tre hoten

Det här är din (Person C:s) huvudbidrag utöver koden.

### Adversarial evasion

Lura den FÄRDIGA modellen genom att manipulera indatan. Det vi demonstrerar
i `attack.py`. Angriparen vet hur modellen fungerar och plockar features som
är billiga att ändra.

Insikten från robusthetstesterna: inte alla features är lika farliga att
modellen litar på:

| Feature | Bär attacken? | Angriparens kontroll | Bedömning |
|---|---|---|---|
| `distinct_ports` | Ja | Full — skanna färre portar | Verklig svaghet |
| `dst_bytes` | Ja | Indirekt — det är MÅLET som skickar, inte angriparen | Svårutnyttjad |
| `failed_conn_ratio` | Ja | Nästan omöjlig — hög ratio ÄR skanningen | Naturligt försvar |

**Slutsats:** robusthet handlar inte bara om *hur mycket* perturbation som
krävs utan om *vilka features* modellen litar på. `distinct_ports` är en
inställning angriparen kan skruva ner och ändå attackera.
`failed_conn_ratio` kan inte sänkas utan att sluta skanna.

### Data poisoning

Förgifta träningsdatan INNAN modellen tränas. Liknelse: evasion = lura vakten
på plats, poisoning = muta lärarboken vakten pluggade på.

Vår data är syntetisk och föds i `generate_data.py`. Det betyder att
poisoning kräver en kodändring i ett Git-repo — synligt i historiken,
granskat via PR, reproducerbart (fast seed gör att kända siffror ändras om
någon mixtrar med reglerna). Jämfört med ett riktigt system som tränar på
insamlad trafik är vår angreppsyta mer spårbar.

**Viktig nyansl om seeden:** `SEED = 42` garanterar att datan är *förutsägbar*,
inte att den är *ärlig*. En angripare ändrar inte slumpen — hen ändrar
REGLERNA. Exempel: ändra `distinct_ports` för port-scan från `integers(50, 1024)`
till `integers(1, 5)` → skanningar ser ut som normal → modellen lär sig att
de är ofarliga. Seeden är fortfarande 42, koden kraschar inte.

Realistiskt hot: insider med skrivrätt till repot, eller ett kapat gruppkonto.

### Modellmanipulering

Attackera `model.joblib` direkt. Två varianter:

1. **Model swapping** — byt ut filen mot en som alltid svarar NORMAL.
   Detektorn slutar fungera men ser ut att köra normalt. Tyst sabotage.

2. **Pickle deserialization** — joblib-filer kan innehålla godtycklig kod som
   körs när filen laddas. En förgiftad `model.joblib` kan exekvera vad som
   helst via `joblib.load()`.

Vår säkerhetsegenskap: `model.joblib` är i `.gitignore` och delas aldrig.
Alla tränar lokalt. Att börja skicka modellfiler via Slack eller mejl öppnar
direkt för attack 2.

---

## 5. VG-krav — vad vi levererar

| Krav | Vem | Status |
|---|---|---|
| Accuracy > 0,85, dokumenterade metriker | Julia | ✓ RF: 0,9600 |
| Teknisk dokumentation | Jonny | ✓ `docs/technical_report.md` |
| Säkerhetsanalys (evasion, poisoning, manipulering) | Mattej | ✓ `SECURITY.md` |
| Jämförelse ≥2 ML-metoder med motivering | Julia | ✓ 3 modeller, GridSearchCV |
| Robusthetstest mot adversarial | Mattej | ✓ 3 tester i `attack.py` |
| SIEM/SOAR-integration | Jonny | ✓ syslog + webhook |
| Reproducerbar kodbas | Alla | ✓ fast seed, relativa sökvägar |

---

## 6. GUI:t — hur det fungerar och vad det visar

Starta med: `python gui.py` → öppnar `http://localhost:5000` automatiskt.

### Tab 1 — Dashboard

Visar alla sparade resultat från senaste `train.py`-körningen. Fyra metrikkort
högst upp (accuracy, F1 osv), sedan modelljämförelsetabellen, robusthetstabellen
och de två figurerna (confusion matrix + modelljämförelse).

**"Träna modell"-knappen** kör `train.py` i bakgrunden. En progress-animation
visas medan det tränas (~10 sekunder). När klart uppdateras alla siffror och
figurer automatiskt utan att ladda om sidan.

### Tab 2 — Live Demo

**Vad är det egentligen vi demonstrerar här?**

Vi låtsas att vi är ett riktigt säkerhetssystem. Tänk dig att nätverket
genererar flöden hela tiden — statistik om varje uppkoppling. Vi tar ett
sådant flöde (hämtat från vår genererade testdata) och låter modellen
klassificera det i realtid. Det är det knapparna gör.

**Port Scan-knappen — vad händer?**
1. GUI:t skickar en förfrågan till Flask-servern
2. Servern kör `siem_alert.py --predict-sample port_scan`
3. `siem_alert.py` hämtar ett portskanning-flöde från `generate_data.py`
   (ett av de 300 port-scan-flödena vi har i datasetet)
4. Den laddar `model.joblib` och kör prediktionen: modellen tittar på de
   10 features och svarar ATTACK
5. En strukturerad JSON-alert skapas och skickas tillbaka till GUI:t
6. GUI:t renderar alertkortet med severity, confidence och features

**På vad kör vi port scan?** Inte på ett riktigt nätverk — på ett
*syntetiskt flöde* ur vår testdata. Vi simulerar att ett riktigt
portskanning-flöde kom in i systemet och att vår modell fångade det.
Det är en demo av att modellen *fungerar* på attacktrafik.

**Vad är "Normal"-knappen?**
Samma flöde, men nu är det ett normalt flöde ur datasetet. Modellen
svarar NORMAL och ingen alert skapas — kortet visar "SUPPRIMERAT".
Poängen: ett fungerande säkerhetssystem larmar INTE på normal trafik,
bara på attacker. Det visar att modellen inte är för känslig.

**Det du saknar — "evasion"-knappen:**
Du har rätt att det saknas något. Det `attack.py` gör är just det —
den tar ett port scan-flöde som modellen FÅNGAT och manipulerar det
tills modellen MISSAR det. Det är det "Kör attack.py"-knappen visar.
Så ordningen på Tab 2 är egentligen:

1. Tryck Port Scan → modellen fångar det (ATTACK, 98 % confidence)
2. Tryck Normal → modellen ignorerar det (ingen alert)
3. Kör attack.py → se hur en angripare manipulerar port-scan-flödet
   tills modellen *tror* det är normalt trots att det fortfarande är
   en attack — modellen luras

Det är den dramatiska poängen: steg 1 visar att modellen fungerar,
steg 3 visar att den ändå kan luras. Det är hela syftet med din del.

**"Kör attack.py"-knappen:**
Kör hela `attack.py` i bakgrunden (~2 minuter). Progress-animation
visas. När klart visas resultaten: robusthetssiffror per modell,
flip-procent, nödvändiga features. Terminalen i dashboard-tabben
visar hela output när det är klart.

---

## 7. Inför demon — vad du ska kunna förklara

**Om din del (attack.py):**
- Vad adversarial evasion är och varför det är relevant (modellen är en attackyta)
- Vad evasion-demon visar och varför det tar exakt 5 steg
- Varför "ingen enskild feature flippade" är ett *resultat*, inte ett misslyckande
- Vad 47,5 % robusthetssiffra betyder (0 % = ren attack, 100 % = fullt normalt)
- Varför Logistic Regression (40 %) är lättare att lura än Random Forest (47,5 %)
- Varför `distinct_ports` är den verkliga svagheten men `failed_conn_ratio` är ett
  naturligt försvar

**Om andras delar (grundläggande):**
- Carl: 10 features, 2 000 flöden, seed 42, överlappande intervall för realism
- Julia: 3 modeller, GridSearchCV, F1 som optimeringsmått, RF väljs
- Jonny: JSON-alert, UDP-syslog / HTTP-webhook, undertrycker normal trafik
