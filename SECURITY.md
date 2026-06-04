# Säkerhetsanalys av vår egen modell

> Det här är vår analys av säkerhetsriskerna i vårt eget ML system. Vi tittar på tre
> sorters hot mot modellen: adversarial evasion (lura den färdiga modellen), data
> poisoning (förgifta träningsdatan) och modellmanipulering (attackera själva modellfilen).
>
> Siffrorna nedan är mätta mot Person B:s slutgiltiga train.py, som jämför tre modeller och
> sparar den bästa. Vi kör också vårt robusthetstest mot alla tre modellerna för att jämföra
> hur lätta de är att lura, se sektion 3.

---

## 1. Vilken attack testade vi?

Vi testade adversarial evasion, alltså att lura den redan tränade modellen genom att
pilla på indatan. Vi attackerar inte nätverket, vi attackerar detektorn. Tanken är att
modellen är som en vakt som ropar "attack", och vi ändrar ett attack flöde precis lagom
så att vakten tror det är normal trafik, fast det fortfarande är en attack.

Vi utgick från ett flöde som var en portskanning, alltså en attack som snabbt knackar på
massor av portar för att se vilka som är öppna. Modellen klassade det helt rätt som attack
med full säkerhet. Sedan perturberade vi flödet, vilket betyder att vi ändrade dess
features stegvis mot hur normal trafik ser ut, tills modellen bytte åsikt till normal.

De features som ändrades i den första demon var främst packet_rate (hur snabbt paketen
skickas), distinct_ports (hur många olika portar flödet rör) och failed_conn_ratio
(andelen misslyckade uppkopplingar), plus lite padding på bytes.

---

## 2. Vad hände?

Modellen flippade från attack till normal. I lärarens enkla demo, där sex features ändras
samtidigt, räckte det med ganska små ändringar för att lura modellen. Den sänkte
packet_rate kraftigt, drog ner distinct_ports och failed_conn_ratio, och spred ut
skanningen över längre tid.

Det som överraskade oss kom när vi byggde ett eget, mer systematiskt test (se sektion 3).
Den enkla demon såg ut som att packet_rate och distinct_ports gjorde hela jobbet. När vi
mätte ordentligt visade det sig att packet_rate faktiskt inte behövdes, medan dst_bytes
och failed_conn_ratio var avgörande. Så vår första magkänsla var fel, och det är just
därför man mäter istället för att gissa.

En annan viktig poäng är att en lyckad evasion inte är gratis för angriparen. Sänker man
distinct_ports skannar man färre portar, alltså en sämre skanning. Sänker man packet_rate
tar skanningen mycket längre tid. Angriparen betalar alltså med en långsammare och smalare
attack i utbyte mot att slippa upptäckas.

---

## 3. Robusthetstest, hur mycket krävs egentligen?

Det här är vår fördjupning. Istället för att bara visa att modellen kan luras ville vi
mäta hur lätt eller svårt det är. Vi byggde två test i attack.py.

**Test 1, en feature i taget.** Vi rörde bara en feature åt gången, mot hur normal trafik
ser ut, och frös alla andra. Resultatet var att ingen enskild feature kunde flippa
modellen på egen hand. Bara failed_conn_ratio gick, och då krävdes en helt orealistiskt
stor ändring. Slutsatsen är att modellen är robust mot attacker som bara rör en feature.
Den luras bara av en kombination, vilket beror på att en Random Forest tittar på flera
features tillsammans, inte var för sig. Att svaret blev "mest nej" är alltså inte ett
misslyckande, det är ett resultat.

**Test 2, kombinerad och minsta möjliga ändring.** Här drog vi alla features samtidigt
från attackvärdena mot normalt beteende, och letade efter den minsta totala ändringen som
flippade modellen. Vi uttryckte det som hur många procent flödet var draget mot normalt,
där noll procent är ren attack och hundra procent är ett helt normalt flöde. Modellen vek
sig först vid 85 procent. Det är en hög siffra och betyder att modellen är ganska robust,
för en angripare måste nästan sudda ut hela attacken innan den luras.

I samma test kollade vi också vilka features som faktiskt bär attacken. Vi återställde en
feature i taget till sitt attackvärde och såg om modellen flippade tillbaka till attack.
Tre features var nödvändiga: dst_bytes, distinct_ports och failed_conn_ratio. De andra fyra
behövdes inte, de var bara med på resan.

**Test 3, samma attack mot olika modeller.** Person B jämför tre modeller i train.py, så
vi körde vårt robusthetstest mot alla tre för att se om olika modeller är olika lätta att
lura. Det här är vår jämförelse ur ett säkerhetsperspektiv.

| Modell | Test noggrannhet | Flippar vid (procent draget mot normalt) |
|---|---|---|
| Logistic Regression | 99,75 % | 54 % (lättast att lura) |
| Gradient Boosting | 100 % | 83 % |
| Random Forest | 100 % | 85 % (svårast att lura) |

Det här är den mest intressanta poängen i hela vår analys. Logistic Regression och Random
Forest är nästan exakt lika noggranna på ren data, 99,75 mot 100 procent, men de är inte
alls lika svåra att lura. Logistic Regression viker sig redan vid 54 procent, medan Random
Forest håller ut till 85 procent. Random Forest är alltså mer än femtio procent svårare att
lura, trots att den ser likadan ut på det vanliga noggrannhetsmåttet. Slutsatsen är att
noggrannhet och säkerhet inte är samma sak. En modell som ser bäst ut på papperet är inte
nödvändigtvis den som är svårast att attackera.

Anledningen till att Logistic Regression är lättast att lura är att den är en linjär modell.
Den drar i praktiken en rak linje mellan normalt och attack, och då går det att glida förbi
med jämna små perturbationer. Random Forest bygger istället ett mer rörigt och icke linjärt
staket av många beslutsträd, som är svårare att smyga igenom. Det är ett känt fenomen att
enklare modeller ofta är mer sårbara för den här sortens evasion.

Det här binder också ihop med Person B:s del. Hennes modellval landade på Random Forest, via
en tie breaker på högsta confidence, och det råkade vara den mest robusta modellen också.
Hennes urval ledde alltså rätt, även om koden aldrig mätte robusthet. En slutsats vi tar med
oss är att ett moget säkerhetsverktyg egentligen borde väga in både noggrannhet och
motståndskraft mot attacker när det väljer modell, inte bara noggrannheten.

---

## 4. Vilka features var lättast att manipulera?

Här är det viktigt att skilja på vad som är matematiskt möjligt och vad en riktig angripare
faktiskt kan styra. Av de tre features som bär attacken ser bilden ut så här.

**distinct_ports** har angriparen full och direkt kontroll över. Vill man röra färre portar
skannar man bara färre portar. Det här är den verkliga svagheten, eftersom featuren både
bär attacken och är trivial att styra.

**dst_bytes** har angriparen bara indirekt kontroll över, för det är målet eller servern
som skickar dst_bytes, inte angriparen själv. Man kan möjligen putta på den indirekt genom
att trigga större svar, men man sätter inte värdet, och en portskanning får oftast väldigt
lite tillbaka. Svår att utnyttja i praktiken.

**failed_conn_ratio** är nästan omöjlig att styra utan att förstöra attacken. En hög andel
misslyckade uppkopplingar är själva skanningen, eftersom man knackar på massor av stängda
portar. För att sänka den måste man sluta knacka på stängda portar, alltså sluta skanna.
Den här featuren fungerar därför nästan som ett inbyggt försvar.

Den stora insikten är att det inte bara handlar om hur mycket perturbation som krävs, utan
om vilka features modellen litar på. distinct_ports är bara en inställning man kan skruva
på och ändå attackera. failed_conn_ratio är knuten till attackens natur och kan inte fejkas.

---

## 5. Data poisoning, kan man förgifta vår träningsdata?

Data poisoning betyder att man förgiftar exemplen som modellen lär sig av, innan den ens är
tränad. Om evasion är att lura vakten på plats, så är poisoning att muta lärarboken som
vakten pluggade på.

Vår data är syntetisk, vilket betyder att den hittas på av datorn i generate_data.py istället
för att samlas in från riktig trafik. Datan kommer från regler i koden, alltså siffror som
en människa har valt, till exempel att en normal uppkoppling varar mellan 1 och 120 sekunder.
Vi använder också en fast seed, vilket gör att datan blir exakt likadan varje gång man kör
filen. En viktig sak vi förstod är att seeden inte skyddar mot poisoning. Den garanterar bara
att datan är förutsägbar, inte att den är ärlig. En angripare rör inte seeden, utan ändrar
reglerna. Till exempel kan man ändra så att portskanningar i datan bara rör några få portar
istället för många, och då lär sig modellen att skanningar är ofarliga, fast seeden
fortfarande är densamma och koden inte kraschar.

Det intressanta är att vårt upplägg faktiskt är svårare att förgifta än ett riktigt system.
Eftersom datan föds i en kodfil betyder en förgiftning att man måste ändra kod i ett git repo.
Det är synligt i historiken med namn och tid, det granskas via pull requests, och tack vare
den fasta seeden ändras våra kända siffror om någon mixtrar, så det syns. Ett riktigt system
som tränar på insamlad trafik är mycket lättare att förgifta i smyg, för då kan en angripare
bara skicka konstig trafik som tyst hamnar i datan utan att någon granskar den. Vår säkerhet
kommer alltså inte av att ML:en är säkrare, utan av att angreppsytan är ett granskat git repo.

Det realistiska hotet för oss är därför en insider, alltså någon med skrivrättigheter till
repot. Det kan vara en gruppmedlem som gör det med flit eller bara en slarvig commit, eller
en utomstående som kapar ett gruppkonto med svagt lösenord och pushar i någons namn. Våra
försvar är pull request granskning och den fasta seeden med kända förväntade siffror, men vi
är ärliga med att en subtil sifferändring i en stor commit kan glida förbi om granskningen
slarvas.

---

## 6. Modellmanipulering, kan man attackera själva modellfilen?

Den tredje sortens attack handlar inte om datan eller indatan, utan om själva den tränade
modellen. I vårt projekt är det konkret kopplat till filen model.joblib. train.py sparar
modellen till den filen, och attack.py och Person D:s siem_alert.py laddar in den för att
göra prediktioner.

Det första hotet är att någon byter ut model.joblib mot en trasig modell, till exempel en
som alltid säger normal. Då slutar hela detektorn fungera, men allt ser ut att köra som
vanligt, alltså ett tyst sabotage. Det andra och läskigare hotet är att joblib filer kan
innehålla kod som körs när filen laddas in. En förgiftad model.joblib är därför inte bara
fel data, den kan exekvera vad som helst på datorn som kör joblib.load. Det är ett känt
problem som brukar kallas pickle deserialization.

Vårt upplägg har en bra säkerhetsegenskap här. model.joblib ligger i gitignore och committas
aldrig. Var och en kör train.py själv och får sin egen lokala modell. För att byta ut eller
förgifta den måste en angripare alltså redan ha tagit sig in på just den datorn, vilket är en
mycket högre tröskel än att pusha en commit. Det här gör att vi medvetet aldrig delar
modellfiler mellan oss, utan alla tränar själva lokalt. Skulle vi börja skicka model.joblib
till varandra via till exempel Slack eller mejl, öppnar vi precis det farliga hotet, för då
kan man ladda ner en lagkamrats kanske kapade modellfil och köra skadlig kod på sin egen dator.
Att inte dela modellfiler är alltså ett säkerhetsval, inte bara bekvämt.

---

## 7. Hur skulle vi försvara modellen?

Vår robusthetsanalys pekar rakt mot ett konkret försvar. Modellen är som svagast där den
litar på features som angriparen lätt kan styra, framför allt distinct_ports. Om modellen
istället lutade sig mer på de features som angriparen inte kan röra utan att förstöra attacken,
som failed_conn_ratio, skulle den bli svårare att lura. Ett försvar är alltså att medvetet
välja och vikta features efter hur lätta de är att manipulera, inte bara efter hur bra de
separerar datan.

Andra försvar vi ser är att kombinera flera modeller så att en angripare måste lura alla
samtidigt, att kalibrera tröskeln för när något flaggas, och att inte enbart lita på modellens
ja eller nej utan också lägga till kontext via SIEM, vilket är det Person D bygger. Mot data
poisoning är försvaret framför allt processen runt koden, alltså noggrann pull request
granskning, fast seed med kända förväntade siffror, och tvåfaktor på allas git konton. Mot
modellmanipulering är försvaret att aldrig dela modellfiler och att alltid träna lokalt.

---

## 8. Övrigt och begränsningar

Den största begränsningen är att modellen tränas på syntetisk data som är väldigt ren och
lättseparerad. Det är därför modellen får hundra procent accuracy på testdatan, vilket låter
imponerande men egentligen är ett varningstecken. En modell som är perfekt på ren data kan
ändå luras, vilket är precis det vi visar. Mot riktig och stökigare trafik skulle siffrorna
se annorlunda ut.

En annan begränsning är att vårt evasion test bara utgår från ett portskannings flöde. Andra
attacktyper som DDoS eller lateral förflyttning kan bete sig annorlunda och vore värt att
testa på samma sätt om vi har tid.

Siffrorna i det här dokumentet är mätta mot Person B:s slutgiltiga train.py, som jämför tre
modeller och väljer Random Forest. Eftersom det urvalet landade på samma modelltyp som
lärarens baseline blev robustheten oförändrad mot baseline, så istället för en baseline
jämförelse gjorde vi modelljämförelsen i sektion 3, som säger mer.

---

*Signatur: [Teamnamn], [Datum]*
