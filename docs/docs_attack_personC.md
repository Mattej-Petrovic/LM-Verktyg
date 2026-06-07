# Robusthetstest och attack (Person C)

> Den här texten dokumenterar attack.py och hör ihop med säkerhetsanalysen i SECURITY.md.
> Tänkt att infogas i projektets gemensamma README av Person D, eller läsas fristående.

## Vad gör attack.py?

attack.py attackerar vår egen modell istället för att bygga den. Tanken är att modellen är
en detektor som ropar attack eller normal, och vi visar att en angripare kan lura den genom
att pilla på indatan tills den byter åsikt. Scriptet kör mot den tränade modellen i
model.joblib, så det fungerar mot vilken modell som helst som train.py sparar.

## Hur kör man det?

Modellen måste vara tränad först, annars finns ingen model.joblib att attackera.

```bash
python train.py    # tränar och sparar model.joblib
python attack.py   # kör attacken och robusthetstesten mot den sparade modellen
```

attack.py skriver ut allt i terminalen. Ingen extra installation utöver requirements.txt.

## Vad visar utskriften?

Scriptet kör först den enkla evasion-demon och sedan tre egna robusthetstest.

**Demo, evasion.** Tar ett portskannings flöde som modellen klassar som attack, och
perturberar det stegvis mot normalt tills modellen flippar till normal. Visar att modellen
går att lura och med hur mycket.

**Test 1, en feature i taget.** Rör en feature åt gången mot normalt beteende, alla andra
frysta, och mäter hur stor ändring som krävs för att flippa. Resultatet är att ingen enskild
feature räcker, vilket betyder att modellen är robust mot attacker som bara rör en variabel.

**Test 2, kombinerad och minsta möjliga ändring.** Drar alla features samtidigt från attack
mot normalt och hittar den minsta totala ändringen som flippar modellen, uttryckt som hur
många procent flödet är draget mot normalt. Visar också vilka features som faktiskt bär
attacken, genom att återställa en i taget och se om modellen flippar tillbaka.

**Test 3, samma attack mot olika modeller.** Kör samma robusthetstest mot de tre modeller
som train.py jämför, och ställer noggrannhet mot robusthet bredvid varandra. Poängen är att
modeller med nästan samma noggrannhet ändå kan vara olika lätta att lura, alltså att
noggrannhet och säkerhet inte är samma sak.

## Hur tolkar man robusthetssiffran?

Siffran är hur många procent flödet behövde dras mot normalt innan modellen flippade, där
noll procent är ren attack och hundra procent är ett helt normalt flöde. Ett lågt tal betyder
att modellen luras lätt, ett högt tal att den är robust. I den verifierade körningen den
7 juni 2026 flippade Logistic Regression vid 40,0 procent, Random Forest vid 47,5 procent
och Gradient Boosting vid 49,0 procent.

Den fullständiga säkerhetsanalysen, inklusive data poisoning och modellmanipulering, finns i
SECURITY.md.
