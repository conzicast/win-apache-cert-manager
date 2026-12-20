# Win Apache Certificate Manager

Versione corrente: **2.1.7**

La variante separata per IIS si compila con `iis\build.bat`. Vedere il [manuale IIS](iis/release/LEGGIMI-IIS.txt) per requisiti, configurazione e verifica.

Applicazione Windows x64 con interfaccia grafica per creare e rinnovare certificati HTTPS su installazioni Apache configurabili.

## Compatibilità

- Windows 7 x64 SP1 con .NET Framework 4.8
- Windows 10 x64
- Windows 11 x64

L'applicazione non usa PowerShell. Il rilevamento dei processi e servizi Apache usa API Windows e WMI disponibili su Windows 7.

La verifica dei domini SAN viene eseguita direttamente tramite .NET, senza richiedere l'opzione OpenSSL `-checkhost`; sono quindi supportate anche le vecchie versioni OpenSSL incluse in XAMPP su Windows 7.

## Campi configurabili

- uno o più domini, uno per riga;
- cartella completa del sito;
- cartella di destinazione di certificato e chiave;
- servizio Windows Apache selezionato tra quelli attivi;
- `openssl.exe`;
- `le64.exe`;
- file `httpd-vhosts.conf`.

Il primo dominio diventa `ServerName`. Gli altri diventano `ServerAlias` e vengono richiesti come nomi SAN nello stesso certificato.

## Ruolo centrale di ssl-le64

`le64.exe` è il client ACME che comunica con Let's Encrypt ed è il componente centrale per l'emissione e il rinnovo dei certificati. L'applicazione non sostituisce `le64.exe`: ne coordina l'esecuzione insieme ad Apache e OpenSSL.

Durante la prima configurazione l'applicazione:

1. riavvia il servizio Apache con un listener e un VirtualHost HTTP temporanei;
2. esegue il `le64.exe` selezionato, passando tutti i domini, la cartella `.well-known\acme-challenge` e i percorsi di account, CSR, chiave e certificato;
3. lascia che `le64.exe` crei il file della challenge, richieda a Let's Encrypt la verifica HTTP-01 sulla porta 80 e generi il certificato;
4. richiude la porta 80, verifica con .NET e OpenSSL il certificato prodotto, lo installa nella cartella scelta e attiva HTTPS.

Anche `AggiornaCertificati.bat` richiama indirettamente lo stesso `le64.exe`, tramite il percorso salvato in `GestioneCertificati.profiles.xml`. La richiesta di rinnovo usa una soglia di 20 giorni.

`le64.exe` non è incluso nel repository e deve essere già presente sul server. Il percorso proposto dall'interfaccia è `C:\server\ssl-le64\le64.exe` e può essere cambiato. I file di lavoro ACME restano nella cartella di `le64.exe`. Il log mensile registra i comandi usati per configurare il sito.

## Procedura automatica

1. Valida domini, cartelle, eseguibili e configurazione Apache corrente.
2. Crea il backup di VirtualHost ed eventuali certificati precedenti.
3. Disattiva le direttive `Listen` sulla porta 80 nei file di configurazione attivi. Salva un backup accanto a ogni file modificato.
4. Verifica la configurazione e avvia il servizio Apache con la porta 80 e il VirtualHost HTTP temporanei.
5. Avvia `le64.exe`, che esegue la challenge ACME HTTP-01 dalla cartella `.well-known\acme-challenge` del sito e richiede il certificato a Let's Encrypt.
6. Riavvia il servizio per chiudere la porta 80, anche in caso di errore ACME. Verifica i domini SAN, la validità temporale e la corrispondenza tra certificato e chiave.
7. Installa certificato e chiave nella cartella selezionata.
8. Aggiunge il VirtualHost HTTPS sulla porta 443.
9. Verifica e riavvia nuovamente l'Apache selezionato.
10. Salva il profilo necessario al rinnovo periodico.

Se l'installazione HTTPS fallisce, ripristina il VirtualHost e i certificati precedenti mantenendo la porta 80 disattivata.

## Selezione Apache

Selezionare un Apache in esecuzione come **servizio Windows**. Per applicare subito la regola a un'installazione esistente, selezionare il servizio e il file VirtualHost e premere **Disattiva porta 80**. La modifica vale per tutti i siti su quell'istanza. L'app verifica la configurazione e usa arresto e avvio del servizio quando cambia il listener. Durante il cambio anche HTTPS subisce una breve interruzione. Se manca un listener 443, l'app aggiunge `Listen 443 https` al file VirtualHost scelto.

Il listener 80 temporaneo è un argomento di avvio del servizio. Un processo separato tenta la chiusura anche se l'app viene terminata. Se la porta 80 resta occupata da un altro processo, viene segnalato un errore. La gestione riguarda Apache sul server Windows. L'inoltro e le regole di rete devono consentire l'HTTP-01 quando Apache è in ascolto.

**Abilita porta 80** ripristina le direttive `Listen` commentate dall'app. Se non ce ne sono, propone `Listen 80` su tutti gli indirizzi nel file VirtualHost selezionato. Dopo l'anteprima e la conferma, salva un backup, verifica la sintassi e riavvia il servizio.

**Modalità porta 80** si salva per il servizio selezionato in `GestioneCertificati.apache.xml`, accanto all'EXE. Il salvataggio non riavvia Apache.

- **Mantieni aperta la porta 80** lascia inalterate le direttive `Listen`. Per una nuova emissione, l'app aggiunge e carica il VirtualHost HTTP per i nomi che ne sono privi, esegue HTTP-01 e aggiunge HTTPS. I VirtualHost HTTP esistenti vengono riutilizzati. Se l'operazione fallisce, l'app ripristina la configurazione precedente. La verifica del file di prova usa il DNS visto dal server e richiede una risposta HTTP diretta, anche durante i rinnovi.
- **Solo durante la challenge** ripristina il flusso di apertura temporanea. La modifica si applica al prossimo controllo o alla prossima emissione. Per chiudere subito usare **Disattiva porta 80**.

## Rinnovo periodico

Se il batch installa almeno un certificato rinnovato, a fine esecuzione riavvia una sola volta il servizio Windows `hMailServer`, se presente. Un errore di arresto o avvio viene mostrato nell'output del batch e restituisce un codice di errore. Aggiornare insieme il batch e l'eseguibile. hMailServer deve già puntare ai file del certificato e della chiave che il rinnovo sostituisce.

Il pulsante **Certificati registrati** mostra i profili nell'XML e legge dai file dei certificati la scadenza (ora locale) e i giorni interi rimanenti. I certificati scaduti e i file mancanti o illeggibili sono indicati nell'elenco. La consultazione è in sola lettura.

Tenere nella stessa cartella:

- `GestioneCertificati.exe`
- `AggiornaCertificati.bat`
- `GestioneCertificati.profiles.xml`, creato automaticamente dopo la prima configurazione riuscita

Pianificare `AggiornaCertificati.bat` giornalmente con **Esegui con i privilegi più elevati**. Ogni profilo conserva domini, cartelle, Apache, OpenSSL, le64 e file VirtualHost scelti.

Il rinnovo usa la scadenza del certificato installato e avvia la challenge entro la soglia di 20 giorni. Anche un controllo anticipato applica la modalità salvata per il servizio.

L'app crea la cartella `logs` accanto all'eseguibile e scrive un file al mese, per esempio `GestioneCertificati-2026-12.log`. Contiene gli esiti della lettura dei certificati, della configurazione e dei rinnovi.

## Prerequisiti esterni

- Prima di emettere un certificato o avviare un rinnovo che richiede HTTP-01, l'app confronta i record pubblici A e AAAA di tutti i nomi su Google e Cloudflare (HTTPS in uscita). Risposte discordanti, assenti su entrambi o non verificabili fermano la richiesta. Con IPv6 presente e concordante, l'app ricorda che anche la destinazione IPv6 deve servire la challenge. Il controllo DNS non verifica che la porta 80 sia raggiungibile da Internet.

- Tutti i domini devono risolvere verso il server.
- La porta TCP 80 pubblica deve raggiungere l'Apache selezionato.
- La porta TCP 443 deve essere pubblicata per il servizio HTTPS.
- Il file VirtualHost deve essere incluso dalla configurazione dell'Apache selezionato.
- `mod_ssl` e `mod_log_config` devono essere abilitati.
- L'utente deve avere permessi amministrativi.

## Build

Il sorgente è in `src/CertificatiWeb`. Eseguire `build.bat` per generare `build/GestioneCertificati.exe`.

La build è x64, richiede amministratore tramite manifest ed è compilata sul runtime CLR v4 compatibile con .NET Framework 4.8.

I file già compilati sono disponibili nella cartella `release`.

L'eseguibile non è firmato digitalmente.

## Licenza

Il progetto è distribuito con licenza [MIT](LICENSE).
