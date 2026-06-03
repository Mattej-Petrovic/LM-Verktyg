# Labbsammanfattning - Jonny Nguyen

Datum: 2026-06-03

## Projekt

ML-baserad nätverksanomali-detektor.

## Min roll

Jag arbetar som person D i gruppen, med ansvar för integration, dokumentation och demo. Min del handlar om att göra projektet lätt att köra, förstå och presentera, samt att förbereda kopplingen mot SIEM/SOAR.

## Vad jag gjorde idag

Under dagens labb började jag med att kontrollera repository-strukturen och säkerställa att arbetet sker på min egen branch, `jonny`, utan att påverka `main`.

Jag städade även projektstrukturen så att gruppen kan arbeta direkt från repo-roten `ML-Verktyg/` i stället för via en extra `TEMPLATE/`-mapp. Detta gör projektet enklare att navigera och minskar risken för att filer redigeras på fel plats.

Jag uppdaterade `README.md` så att snabbstart, projektfiler, roller och VG-fokus är tydligare beskrivna. README-filen beskriver nu hur projektet körs direkt från repo-roten och vilka filer som hör till respektive del av projektet.

Jag skapade också en första version av `siem_alert.py`. Scriptet kan skapa en test-alert i JSON-format och är tänkt som en grund för SIEM/SOAR-integrationen. Just nu kan det köras lokalt utan extra beroenden, vilket gör det möjligt att demonstrera integrationsdelen även innan den slutliga SIEM-lösningen är bestämd.

Utöver detta skapade jag dokumentationsfiler i `docs/`:

- `demo_plan.md`, som beskriver ett möjligt demoflöde och vad jag behöver från de andra rollerna.
- `report_outline.md`, som ger en struktur för den kommande rapporten.

## Resultat

Efter dagens arbete finns en tydligare grund för person D:s del av projektet. Projektet är nu mer organiserat, README-filen är mer användbar och det finns en första teknisk grund för SIEM/SOAR-alerts.

Jag verifierade också att `siem_alert.py` fungerar genom att köra:

```bash
python3 siem_alert.py --sample --format json
```

Scriptet skrev ut en strukturerad alert med information om prediktion, confidence, severity och nätverksfeatures.

## Nästa steg

Nästa steg är att invänta och synka med de andra gruppmedlemmarnas delar:

- Dataansvarig behöver ge finala features och eventuell uppdaterad datalogik.
- Modellansvarig behöver ge slutlig modell, modellfil och mätvärden.
- Attack/säkerhetsansvarig behöver ge robusthetsresultat och förklaring av attacktestet.

När dessa delar är klara kan jag koppla ihop dem tydligare med demo-planen, rapporten och SIEM/SOAR-integrationen.

## Reflektion

Min del är delvis beroende av de andra rollerna, men dagens arbete visar att integration och demo kan förberedas tidigt. Genom att skapa struktur, dokumentation och en teknisk alert-grund blir det lättare att snabbt sätta ihop helheten när data-, modell- och attackdelarna är färdiga.
