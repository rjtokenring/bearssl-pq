# Audit di sicurezza del codice C (BearSSL, fork bearssl-pq)

Data: dicembre 2026. Base: branch `pq` al commit `0f8b707` (upstream
`7bea48e` del 2026-04-06 più gli strumenti T0 del fork). Branch di lavoro:
`audit`. Il codice TLS 1.3 aggiunto dopo su `pq` non fa parte di questo audit.

## In breve

Non ho trovato vulnerabilità gravi (nessun buffer overflow, nessuna lettura
fuori dai limiti, nessun problema di tempo costante sui segreti) nel codice
che elabora input dall'attaccante. Ho trovato e corretto due difetti reali
di gravità bassa:

1. il segreto X25519 tutto-zero (punto di ordine basso inviato dal peer) non
   viene rifiutato né dal client né dal server TLS 1.2, contro RFC 8422 §5.11;
2. il decoder PEM sbaglia il nome dell'oggetto con i fine riga CRLF.

Il resto sono osservazioni informative. Il codice di parsing (record,
handshake, X.509, PEM, chiavi) ha controlli di lunghezza sistematici e ha
retto a circa 3,5 ore-CPU di fuzzing con ASan e UBSan.

## Ambito

Rivisto a mano, leggendo il codice:

- record layer ed engine: `src/ssl/ssl_engine.c` (ricezione e invio,
  `recvrec_ack`, gestione buffer), `ssl_rec_cbc.c` (incluso il MAC a tempo
  costante `src/mac/hmac_ct.c`), `ssl_rec_gcm.c`, `ssl_rec_chapol.c`,
  `ssl_rec_ccm.c`;
- handshake (`.t0` e blocchi `cc:`): parole di lettura e limiti
  (`check-len`, `open-elt`, `read-blob`), ClientHello lato server (suite,
  SNI, ALPN, curve, firme, rinegoziazione sicura, max_fragment_length),
  ServerHello, ServerKeyExchange e verifica della firma lato client,
  ClientKeyExchange RSA (contromisura Bleichenbacher) ed ECDH/ECDHE,
  CertificateVerify, ChangeCipherSpec e Finished;
- X.509/ASN.1/PEM/chiavi: `x509_minimal.t0` (estrazione dei nomi, confronto
  del nome del server con wildcard, copie delle chiavi), `asn1.t0`,
  `skey_decoder.t0`, `pemdec.t0`;
- chiave pubblica: punti di scansione dei limiti in `src/ec` (scalari,
  `check_scalar` di p256_m64), `src/rsa/rsa_ssl_decrypt.c`, calcolo del
  modulo RSA;
- warning del compilatore e output dell'analizzatore statico (vedi sotto).

## Metodi e strumenti

| Strumento | Esito |
|---|---|
| Build e test di base (`make`, `testcrypto all`, `testx509`) | passano |
| ASan + UBSan (Homebrew clang, `-O1 -g`), `testcrypto all` (63 s) e `testx509` | passano (con `-fno-sanitize=function`, vedi I-4) |
| `clang --analyze` su tutti i `src/**/*.c` (7 s) | 30 avvisi, tutti falsi positivi (vedi I-5) |
| `-Wall -Wextra -Wshadow -Wconversion` | 279 avvisi (vedi I-6) |
| libFuzzer + ASan + UBSan, 7 harness in `fuzz/` | nessun crash (tabella sotto) |

### Fuzzing

Harness in `fuzz/` (istruzioni in `fuzz/README.md`). Due tornate da 15
minuti per harness, sette processi in parallelo su 8 core: la prima sulla
libreria di partenza, la seconda sulla libreria corretta, ripartendo dai
corpus della prima.

| Harness | Input eseguiti (tornata 1 + 2) | Esito |
|---|---|---|
| `fuzz_x509` (x509_minimal + x509_decoder, catene, chunk variabili) | 819 232 + 865 520 | nessun errore |
| `fuzz_pem` | 3 081 198 + 3 300 036 | nessun errore |
| `fuzz_skey` (decoder + uso della chiave) | 686 545 + 1 150 501 | nessun errore |
| `fuzz_record` (CBC/GCM/ChaPol/CCM, buffer di dimensione esatta, round-trip) | 1 688 502 + 1 695 237 | nessun errore |
| `fuzz_pubkey` (differenziale EC, ECDSA, RSA PKCS#1/PSS) | 75 427 + 81 333 | nessun errore |
| `fuzz_client` (engine client, byte del "server") | 698 450 + 687 190 | nessun errore |
| `fuzz_server` (engine server, byte del "client") | 289 057 + 287 516 | nessun errore |

I seed dei due harness TLS sono handshake completi registrati in memoria
tra client e server BearSSL con RNG e data fissi (`fuzz/gen_seeds.c`): il
replay arriva fino ai dati applicativi, con TLS 1.0/1.1/1.2, scambio RSA,
ECDHE, ECDH statico, AES-GCM, AES-CBC, 3DES, ChaCha20-Poly1305, CCM e CCM_8,
richiesta di certificato client, max_fragment_length.

Controllo di efficacia: reintroducendo il bug upstream `7bea48e` (lunghezza
CBC non multipla del blocco), `fuzz_record` lo trova subito, già sul corpus
iniziale (heap-buffer-overflow in `br_aes_big_cbcdec_run`).

Durante la messa a punto, `fuzz_pubkey` ha segnalato una differenza tra
implementazioni EC che si è rivelata un comportamento documentato (I-1), e
`fuzz_record` un falso positivo dell'harness stesso (bit invertito
nell'header del secondo record dello split 1/n-1 di TLS 1.0), corretto
prima del commit.

## Risultati, in ordine di gravità

### F-1. Segreto X25519 tutto-zero accettato (client e server) — bassa

- **Dove**: `src/ssl/ssl_hs_server.t0`, `do_ecdhe_part2()` (circa riga 290);
  `src/ssl/ssl_hs_client.t0`, `make_pms_ecdh()` (circa riga 260).
- **Scenario**: in una suite ECDHE con X25519 il peer invia un punto di
  ordine basso (ad esempio 32 byte a zero). Le implementazioni X25519
  (`ec_c25519_*`) restituiscono sempre 1 da `mul()`, e il codice di
  handshake non controlla il risultato: il premaster secret diventa 32 zeri,
  noto, e l'handshake si completa. RFC 8422 §5.11 impone ("MUST") di
  rifiutarlo.
- **Impatto**: l'attaccante è il peer stesso, quindi la riservatezza di
  quella connessione non cambia. Il problema è la perdita della proprietà
  "contributiva" dello scambio: un server malevolo può forzare lo stesso
  master secret su due connessioni diverse. È l'ingrediente degli attacchi
  di tipo triple handshake e invalida i binding di canale; BearSSL non
  implementa Extended Master Secret (RFC 7627), che altrimenti mitigherebbe.
- **Correzione**: server, `ctl` azzerato in tempo costante e premaster
  casuale come per i punti non validi (l'handshake fallisce su Finished);
  client, errore `BR_ERR_INVALID_ALGORITHM` prima di derivare il master
  secret.
- **Test**: `testcrypto SSL_X25519_zero`, handshake in memoria con un'implementazione
  EC "malevola" sul client o sul server. Fallisce prima della correzione,
  passa dopo.
- **Stato**: corretto nei commit `49ca42f` (server) e `fab6710` (client).
  Valido anche per upstream.
- **Confidenza**: confermato.
- **Per TLS 1.3 (lavoro in corso su `pq`)**: RFC 8446 §7.4.2 richiede lo
  stesso controllo, e per X25519MLKEM768 vale per la parte X25519 del
  segreto ibrido. Il nuovo codice TLS 1.3 deve farlo, perché `mul()` non lo
  segnala.

### F-2. Nome dell'oggetto PEM errato con fine riga CRLF — bassa (funzionale)

- **Dove**: `src/codec/pemdec.t0`, parola `read-bytes` (circa riga 141).
- **Scenario**: per ogni `\r` nella riga `-----BEGIN ...-----` il puntatore
  di destinazione avanzava senza scrivere, lasciando un byte "vecchio" nel
  buffer del nome. Con un file CRLF il primo oggetto risulta
  `"CERTIFICATE-----"` invece di `"CERTIFICATE"`; gli oggetti successivi
  possono contenere byte del nome precedente.
- **Impatto**: nessun accesso fuori dai limiti (si resta in `name[128]`).
  Viola la documentazione di `br_pem_decoder_name()`. Chi confronta il nome
  con `strcmp()` non riconosce i file PEM con CRLF, frequenti su Windows.
  `brssl` non se ne accorge perché il suo confronto ignora i trattini.
- **Correzione**: i `\r` non vengono né scritti né contati.
- **Test**: `testx509`, nuovo test "PEM names" (LF, CRLF, CRLF dopo un nome
  più lungo, `\r` dentro il banner). Fallisce prima, passa dopo.
- **Stato**: corretto nel commit `792e3d1`. Valido anche per upstream.
- **Confidenza**: confermato.

### I-1. p256_m62/m64 rifiutano scalari con più di 32 byte — informativo

- **Dove**: `src/ec/ec_p256_m64.c` e `ec_p256_m62.c`, `check_scalar()`.
- Le implementazioni p256_m62/m64 (predefinite sulle piattaforme a 64 bit) e
  quindi `br_ec_all_m31` rifiutano in `mul()` uno scalare codificato su 33
  byte con uno zero iniziale. Le altre (m15, m31, i15, i31) lo accettano.
  L'API lascia "indeterminato" il risultato solo per valori ≥ ordine, quindi
  è un'incoerenza tra implementazioni, non una violazione di sicurezza: il
  rifiuto è il lato prudente. Effetto pratico: una chiave privata EC con
  codifica non canonica (33 byte) funziona su un'implementazione e non su
  un'altra.
- **Stato**: solo segnalato. Confidenza: confermato (riprodotto).

### I-2. CertificateVerify: byte dell'algoritmo di firma accettato in modo largo — informativo

- **Dove**: `src/ssl/ssl_hs_server.t0`, `read-CertificateVerify`.
- Il controllo `(sig + 1) >> 1 == key-type` accetta anche il valore 2 (DSA)
  per chiavi RSA e 4 per chiavi EC. La firma viene comunque verificata con
  la chiave reale del certificato client, quindi non c'è impatto.
- **Stato**: solo segnalato.

### I-3. Wildcard su un solo livello sopra il TLD — informativo

- **Dove**: `src/x509/x509_minimal.t0`, `match-server-name`.
- `*.com` corrisponde a `example.com`. È lecito secondo RFC 6125, ma molte
  implementazioni lo rifiutano. Il rischio dipende solo da certificati emessi
  per errore da una CA fidata.
- **Stato**: solo segnalato. Nota: con un nome server senza punti il calcolo
  `n1 -= u` va in underflow, ma il confronto che segue lo esclude: nessuna
  lettura.

### I-4. Chiamate tramite puntatori a funzione di tipo diverso — informativo

- UBSan `-fsanitize=function` segnala ogni chiamata attraverso le vtable
  (ad esempio `br_md5_init` chiamata come `void (*)(const br_hash_class **)`).
  Per C99 è comportamento indefinito (6.3.2.3p8), ma è il design di base di
  BearSSL e funziona su tutte le ABI note. Va tenuto presente se si abilita
  CFI (`-fsanitize=cfi-icall`). Per questo ASan/UBSan e il fuzzing usano
  `-fno-sanitize=function`.
- **Stato**: solo segnalato, non modificabile senza un cambio di design.

### I-5. Analizzatore statico — informativo

30 avvisi, tutti nei `.c` generati da T0: shift con operando "negativo",
divisioni "per zero", "valore non inizializzato" negli opcode generici
dell'interprete (`<<`, `>>`, `/`, `%`, `eqOID`, `data-get8`), più due
aritmetiche su puntatore `NULL` in `recvpld_buf`/`sendpld_buf` (non
raggiungibili: con `ibuf` nullo l'engine è in stato di errore). Ho
controllato tutti gli usi di shift e divisione nei `.t0`: i conteggi sono
costanti o già validati (ad esempio `dup 32 >= if fail` prima di `1 swap <<`
sulle curve, `ign 7 > if fail` sui bit inutilizzati). Tutti falsi positivi.

### I-6. Warning del compilatore — informativo

Con `-Wall -Wextra -Wshadow -Wconversion` su `src/`: 279 avvisi, di cui 141
`-Wsign-conversion`, 93 `-Wimplicit-int-conversion`, 42
`-Wshorten-64-to-32` e 3 `-Wshadow`. Le conversioni controllate a campione
riguardano valori già limitati (lunghezze di record ≤ 16 KB, indici dello
stack T0, dimensioni di hash): sono rumore, non le ho toccate. Shadow: quello
in `ssl_ccert_single_ec.c` è stato rimosso (commit `f871d75`); i due in
`i15_moddiv.c`/`i31_moddiv.c` (variabile `r` interna) sono innocui e li ho
lasciati per non allontanarmi da upstream.

### I-7. File di build tracciati con percorsi assoluti (solo fork) — informativo

`tools/t0comp/obj/*.json` (output di `dotnet restore`) sono nel repository e
contengono percorsi assoluti della macchina originale. `regen.sh` li
riscrive a ogni esecuzione, `--check` compreso, quindi l'albero di lavoro
risulta modificato. Proposta: toglierli dal repository e aggiungere
`tools/t0comp/obj/` a `.gitignore`. Non l'ho fatto per non entrare in
conflitto con il lavoro in corso su `pq`.

## Verificato e corretto

- Lunghezze minime prima delle sottrazioni nei decrypt di record
  (`check_length` di CBC/GCM/ChaPol/CCM); confronti dei tag in tempo costante.
- CBC: padding e MAC in tempo costante (`hmac_ct.c`, rotazione del MAC),
  `min_len`/`max_len` coerenti con `cbc_check_length` (con la correzione
  upstream `7bea48e`).
- Decrittazione RSA del premaster lato server: senza rami sul segreto,
  premaster casuale in caso di errore, versione massima del client imposta.
- Handshake: ogni copia in buffer fisso è preceduta da un controllo
  (session ID ≤ 32, SNI ≤ 255 nel buffer di 256, punti ECDHE ≤ 133, firme ≤
  512 nel pad di 512, suite limitate a `css-max`, ALPN ≤ 255).
- X.509: copie dei nomi limitate a `ne->len`, chiavi in `pkey_data`/
  `ee_pkey_data` limitate da `BR_X509_BUFSIZE_KEY`, stack T0 entro i limiti
  (massimi statici da `regen.sh`: dati 17, ritorno 27 su 31 per
  x509_minimal).
- Decoder delle chiavi private: offset per p, q, dp, dq, iq calcolati sullo
  spazio residuo di `key_data` (correzione upstream `b715b43`).

## Aree non coperte

- Il codice TLS 1.3 / ML-KEM del branch `pq` successivo a `0f8b707`.
- Verifica strumentale del tempo costante (dudect, ctgrind, analisi del
  binario): il tempo costante è stato verificato solo leggendo il codice
  nei punti indicati.
- Implementazioni specifiche di piattaforma non eseguibili su arm64 macOS:
  AES-NI, PCLMUL, SSE2 (ChaCha20), POWER8. Coperte solo dai test esistenti
  sulle piattaforme dove girano, cioè non in questo audit.
- Comportamento a 32 bit (i target MCU): sanitizer e fuzzing sono stati
  eseguiti solo a 64 bit. Le implementazioni m15/m31/i15/i31 sono state
  esercitate a 64 bit da `fuzz_pubkey` e `testcrypto`.
- Primitive simmetriche e hash rivisti solo tramite i test KAT esistenti e il
  round-trip di `fuzz_record`, non riga per riga. Generazione di chiavi RSA ed
  EC. Strumenti `brssl` e `samples/`. Compilatore T0 (C#).
- Build Windows/MSVC.

## Dopo l'audit

A dicembre 2026 la CI su Linux x86-64 (ASan e UBSan con glibc) e il
fuzzing in un container Debian hanno trovato due cose che su arm64 macOS
non si vedono:

- accessi non allineati in `br_dec32le`, `br_dec64le` e simili: su x86
  BearSSL li fa apposta (`BR_LE_UNALIGNED`, `BR_BE_UNALIGNED`).
  Funzionano su x86, ma per C99 sono comportamento indefinito. Le build
  con sanitizer li disattivano (`conf/UnixSan.mk`, `fuzz/build.sh`);
- `br_asn1_encode_uint` chiamava `memcpy` con sorgente `NULL` e lunghezza
  0 per l'intero zero (la versione in `br_encode_rsa_raw_der`). glibc
  dichiara quegli argomenti nonnull, quindi è comportamento indefinito
  anche con lunghezza 0, e UBSan lo segnala nel seed di `fuzz_skey`.
  Corretto: la copia si salta se la lunghezza è 0 (correzione valida
  anche per upstream).

È stato aggiunto `fuzz_client13` (client TLS 1.3, vedi `fuzz/README.md`).
Arriva ai parser dei messaggi di handshake cifrati, ma non sostituisce
una revisione a mano del codice TLS 1.3, che resta fuori da questo audit.

## Revisione del client TLS 1.3 (26 dicembre 2026)

Letti a mano: `ssl_engine_tls13.c`, `ssl_rec_gcm13.c`, `ssl_rec_chapol13.c`,
`tls13_kdf.c`, le parti TLS 1.3 di `ssl_hs_client.t0` e
`ssl_hs_common.t0`, le differenze di `ssl_engine.c` da upstream. Quattro
difetti, tutti del fork, corretti e con un test che falliva prima:

| Difetto | Gravità | Commit |
|---|---|---|
| **Ripresa di sessione con il session ID casuale.** Il client TLS 1.3 manda 32 byte casuali come session ID. Un server TLS 1.2 che li rimandava indietro veniva creduto in ripresa di sessione, con il master secret lasciato nel contesto dalla connessione precedente: il server di quella connessione TLS 1.2 poteva spacciarsi per qualsiasi altro, senza certificato. Serve un contesto riusato con il solo `br_ssl_client_reset()`: `br_ssl_client_init_full()` lo azzera. | alta, se il contesto è riusato | `b57ec3b` |
| **`br_ssl_key_export()` con TLS 1.3** restituiva una chiave calcolata da un master secret di zeri e da valori pubblici, quindi nota a tutti. Ora restituisce 0. | alta, per chi usa la funzione | `1e72135` |
| **Alert di errore con livello "warning"** ignorati in TLS 1.3 (RFC 8446 §6): il client restava in attesa. | bassa | `1841b08` |
| **Byte in chiaro dopo il ServerHello** nello stesso record, letti come messaggi cifrati (RFC 8446 §5.1). Il Finished del server non sarebbe tornato. | bassa | `a03c437` |

Osservazioni, non corrette: i segreti temporanei sullo stack non vengono
cancellati (come nel resto di BearSSL); il client non chiede mai un
KeyUpdate, nemmeno oltre il limite di dati di AES-GCM (circa 2^24 record
con la stessa chiave); 28 dei 32 byte del client random sono casuali, come
in BearSSL.

È una rilettura fatta dallo stesso assistente che ha scritto parte del
codice: non sostituisce una revisione indipendente. Non riletti:
mlkem-native, le prove di tempo costante.

## Commit sul branch `audit`

| Commit | Tipo | Descrizione |
|---|---|---|
| `49ca42f` | fix (upstream) | ssl: reject all-zero X25519 secret on the server side |
| `fab6710` | fix (upstream) | ssl: reject all-zero X25519 secret on the client side |
| `792e3d1` | fix (upstream) | t0: fix CR handling in PEM banner names |
| `cf80370` … `087823d` | fork | 7 commit `fuzz:` con harness, script di build e generatore di seed |
| `12bd990` | fork | docs: add fuzz/README.md |
| `f871d75` | pulizia (upstream) | ssl: drop shadowing declaration in ssl_ccert_single_ec.c |
| `b17ee72` | pulizia (upstream) | docs: fix y/ylen description of br_ec_impl.muladd |
