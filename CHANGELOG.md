# Changelog

## 2.1.7

- Il batch Apache riavvia hMailServer dopo almeno un rinnovo installato.

## 2.1.6

- Verifica preliminare A/AAAA su Google e Cloudflare per ogni dominio prima di emissioni e rinnovi con challenge.

## 2.1.5

- Con la porta 80 mantenuta aperta, la prima emissione carica prima il VirtualHost HTTP per i domini non configurati, poi verifica HTTP-01 e aggiunge HTTPS. Un errore ripristina la configurazione precedente.

## 2.1.4

- Aggiunta la modalità persistente **Mantieni aperta la porta 80** per servizio Apache, con verifica HTTP-01 per emissioni e rinnovi.

## 2.1.3

- Aggiunto **Abilita porta 80** per Apache, con anteprima, backup e ripristino della configurazione in caso di errore.

## 2.1.2

- Mostrate data di scadenza e giorni residui dei certificati registrati.
- Riuniti i log applicativi in un file mensile nella cartella `logs` accanto all'eseguibile.

## 2.1.1

- Aggiunto **Certificati registrati** per consultare i profili di rinnovo salvati nell'XML.

## 2.1.0 - 2026-12-02

- Porta TCP 80 chiusa normalmente e aperta al servizio Apache solo durante le challenge HTTP-01.
- Aggiunto il pulsante **Disattiva porta 80** per le installazioni esistenti, con backup delle configurazioni modificate.
- Il controllo periodico verifica la scadenza del certificato installato prima di aprire la porta.

## 2.0.2 - 2026-10-12

- Documentato il ruolo centrale di `le64.exe` nell'emissione e nel rinnovo dei certificati.
- Precisati i parametri gestiti dall'applicazione, la posizione dei log e il fatto che `le64.exe` è un prerequisito esterno.

## 2.0.1 - 2026-10-11

- Sostituita la verifica OpenSSL `-checkhost`, assente nelle vecchie versioni XAMPP, con lettura diretta dei nomi SAN tramite .NET.
- Migliorato il messaggio di errore indicando i nomi effettivamente presenti nel certificato.
- Mantenuta la compatibilità Windows 7 x64 SP1.

## 2.0.0 - 2026-10-11

- Aggiunta gestione di più domini nello stesso certificato SAN.
- Aggiunti selettori per cartella sito, cartella certificati, OpenSSL, le64 e file VirtualHost.
- Aggiunto rilevamento degli Apache attivi con associazione al servizio Windows quando disponibile.
- Aggiunto profilo XML persistente per il rinnovo periodico con percorsi personalizzati.
- Aggiunta build x64 e compatibilità dichiarata con Windows 7 SP1 e .NET Framework 4.8.
- Mantenuto il flusso protetto HTTP, challenge porta 80, HTTPS, backup e rollback.

## 1.1.0 - 2026-10-05

- Aggiunto supporto alla document root principale di `htdocs`.
- Aggiunte indicazioni visibili nell'interfaccia e versioning dell'eseguibile.

## 1.0.0 - 2026-10-04

- Prima versione dell'applicazione grafica e del rinnovo pianificato.
