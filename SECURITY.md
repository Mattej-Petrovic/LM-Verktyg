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

Modellen flippade från attack till normal. I den enkla evasion-demon, där flera features ändras
samtidigt steg för steg, räckte det med fem steg för att lura modellen. Den sänkte
packet_rate, drog ner distinct_ports och failed_conn_ratio, spred ut skanningen över längre
tid och lade till lite padding på bytes.

Det som överraskade oss kom när vi byggde ett eget, mer systematiskt test (se sektion 3).
Den enkla demon såg ut som att packet_rate och distinct_ports gjorde hela jobbet. När vi
mätte ordentligt visade det sig att varken packet_rate eller distinct_ports faktiskt
behövdes, medan dst_bytes och failed_conn_ratio var avgörande. Så vår första magkänsla var
fel, och det är just därför man mäter istället för att gissa.

En annan viktig poäng är att en lyckad evasion inte är gratis för angriparen. Sänker man
distinct_ports skannar man färre portar, alltså en sämre skanning. Sänker man packet_rate
tar skanningen mycket längre tid. Angriparen betalar alltså med en långsammare och smalare
attack i utbyte mot att slippa upptäckas.

---

## 3. Robusthetstest, hur mycket krävs egentligen?

Det här är vår fördjupning. Istället för att bara visa att modellen kan luras ville vi
mäta hur lätt eller svårt det är. Vi byggde tre test i attack.py.

**Test 1, en feature i taget.** Vi rörde bara en feature åt gången, mot hur normal trafik
ser ut, och frös alla andra. Resultatet var att ingen enskild feature kunde flippa
modellen på egen hand, inte ens om vi drog den hela vägen till normalt medelvärde.
Slutsatsen är att modellen är robust mot attacker som bara rör en feature.
Den luras bara av en kombination, vilket beror på att en Random Forest tittar på flera
features tillsammans, inte var för sig. Att svaret blev "nej, ingen feature räcker ensam"
är alltså inte ett misslyckande, det är ett resultat.

**Test 2, kombinerad och minsta möjliga ändring.** Här drog vi alla features samtidigt
från attackvärdena mot normalt beteende, och letade efter den minsta totala ändringen som
flippade modellen. Vi uttryckte det som hur många procent flödet var draget mot normalt,
där noll procent är ren attack och hundra procent är ett helt normalt flöde. Modellen vek
sig först vid 47,5 procent. Det betyder att en angripare måste sudda ut nästan halva
attacken innan modellen luras, vilket är relativt robust.

I samma test kollade vi också vilka features som faktiskt bär attacken. Vi återställde en
feature i taget till sitt attackvärde och såg om modellen flippade tillbaka till attack.
Två features var nödvändiga: dst_bytes och failed_conn_ratio. De andra åtta
behövdes inte, de var bara med på resan.

**Test 3, samma attack mot olika modeller.** Person B jämför tre modeller i train.py, så
vi körde vårt robusthetstest mot alla tre för att se om olika modeller är olika lätta att
lura. Det här är vår jämförelse ur ett säkerhetsperspektiv.

| Modell | Test noggrannhet | Flippar vid (procent draget mot normalt) |
|---|---|---|
| Logistic Regression | 90,25 % | 40 % (lättast att lura) |
| Random Forest | 96 % | 47,5 % |
| Gradient Boosting | 94,5 % | 49 % (svårast att lura) |

Det här är en av de mest intressanta poängerna i hela vår analys. Modellerna rangordnas inte
likadant på noggrannhet som på robusthet. Logistic Regression är både minst noggrann (90,25 %)
och lättast att lura (flippar redan vid 40 %), så där följs måtten åt. Men Random Forest har
högst noggrannhet (96 %) och ändå är det Gradient Boosting (94,5 %) som är svårast att lura,
49 mot 47,5 procent. Den modell som ser bäst ut på det vanliga noggrannhetsmåttet är alltså
inte den som är svårast att attackera. Slutsatsen är att noggrannhet och säkerhet inte är
samma sak, och att den ena inte kan användas som mått på den andra.

Anledningen till att Logistic Regression är lättast att lura är att den är en linjär modell.
Den drar i praktiken en rak linje mellan normalt och attack, och då går det att glida förbi
med jämna små perturbationer. Random Forest och Gradient Boosting bygger istället ett mer
rörigt och icke linjärt staket av många beslutsträd, som är svårare att smyga igenom. Det är
ett känt fenomen att enklare modeller ofta är mer sårbara för den här sortens evasion.

Det här binder också ihop med Person B:s del. Hennes modellval landade på Random Forest via
högst korsvaliderat F1, och det är den mest noggranna modellen men inte den allra mest robusta,
Gradient Boosting ligger marginellt högre i robusthet. Skillnaden mellan de två ensemblerna är
liten (47,5 mot 49 procent), så valet är försvarbart, men poängen kvarstår: koden valde aldrig
på robusthet. En slutsats vi tar med oss är att ett moget säkerhetsverktyg egentligen borde
väga in både noggrannhet och motståndskraft mot attacker när det väljer modell, inte bara
noggrannheten.

---

## 4. Vilka features var lättast att manipulera?

Här är det viktigt att skilja på två olika frågor: vilka features modellen faktiskt litar på
(de som bär attacken, dst_bytes och failed_conn_ratio), och hur lätt en riktig angripare kan
styra en feature. De två sammanfaller inte, och just det är den intressanta poängen.

**dst_bytes** är en av de två features som bär attacken, men angriparen har bara indirekt
kontroll över den, för det är målet eller servern som skickar dst_bytes, inte angriparen
själv. Man kan möjligen putta på den indirekt genom att trigga större svar, men man sätter
inte värdet, och en portskanning får oftast väldigt lite tillbaka. Svår att utnyttja i
praktiken trots att modellen lutar sig mot den.

**failed_conn_ratio** är den andra featuren som bär attacken, och den är nästan omöjlig att
styra utan att förstöra attacken. En hög andel misslyckade uppkopplingar är själva skanningen,
eftersom man knackar på massor av stängda portar. För att sänka den måste man sluta knacka på
stängda portar, alltså sluta skanna. Den här featuren fungerar därför nästan som ett inbyggt
försvar, och det är bra ur säkerhetssynpunkt att modellen litar på just den.

**distinct_ports** är tvärtom: den featuren har angriparen full och direkt kontroll över,
vill man röra färre portar skannar man bara färre portar. I vår nuvarande data bär den dock
inte attacken, eftersom skanningarnas portintervall överlappar med normal trafik. Den är
alltså lätt att manipulera men inte avgörande för detektionen just nu. Det är ändå värt att
flagga, för om man tränade om modellen på data där skanningar rörde tydligt fler portar skulle
distinct_ports kunna bli en feature modellen lutar sig mot, och då vore den en verklig svaghet
just för att den är så trivial att skruva på.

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

Vår robusthetsanalys pekar rakt mot ett konkret försvar. En modell är som svagast om den litar
på features som angriparen lätt kan styra. I vårt fall är det egentligen en styrka att de
features som bär attacken är dst_bytes och failed_conn_ratio, eftersom båda är svåra för en
angripare att manipulera utan att förstöra själva attacken. Det försvaret bör man bevara och
förstärka: medvetet välja och vikta features efter hur lätta de är att manipulera, inte bara
efter hur bra de separerar datan, och undvika att luta sig på lättstyrda features som
distinct_ports.

Andra försvar vi ser är att kombinera flera modeller så att en angripare måste lura alla
samtidigt, att kalibrera tröskeln för när något flaggas, och att inte enbart lita på modellens
ja eller nej utan också lägga till kontext via SIEM, vilket är det Person D bygger. Mot data
poisoning är försvaret framför allt processen runt koden, alltså noggrann pull request
granskning, fast seed med kända förväntade siffror, och tvåfaktor på allas git konton. Mot
modellmanipulering är försvaret att aldrig dela modellfiler och att alltid träna lokalt.

---

## 8. Övrigt och begränsningar

Den största begränsningen är att modellen tränas på syntetisk data. Datan har medvetet
överlappande intervall och tillagt brus, så den är inte trivialt separerbar, men den är
fortfarande renare än verklig nätverkstrafik. Modellen når 96 procent accuracy på testdatan,
vilket låter bra men ändå inte säger något om hur svår den är att lura, vilket är precis det
vi visar. Mot riktig och stökigare trafik skulle siffrorna se annorlunda ut.

En annan begränsning är att vårt evasion test bara utgår från ett portskannings flöde. Andra
attacktyper som DDoS eller lateral förflyttning kan bete sig annorlunda och vore värt att
testa på samma sätt om vi har tid.

Siffrorna i det här dokumentet är mätta mot Person B:s slutgiltiga train.py, som jämför tre
modeller och väljer Random Forest, och mot Person A:s slutgiltiga generate_data.py. Eftersom
modellvalet landade på samma modelltyp som lärarens baseline gjorde vi modelljämförelsen i
sektion 3 i stället för en baseline jämförelse, eftersom den säger mer om säkerhet.

---

*Signatur: M4K Gang*
