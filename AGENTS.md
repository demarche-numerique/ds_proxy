# ds_proxy

Proxy HTTP de chiffrement en streaming devant un object storage S3 et/ou
Swift. Le stockage ne voit que du chiffré ; le proxy chiffre à l'upload et
déchiffre au téléchargement, de façon transparente pour le client. Le readme
décrit l'installation et les modes ; ce fichier fixe ce qu'il faut savoir pour
travailler sur le code sans casser ses garanties.

## Carte du code

- `src/http/proxy.rs` : routes et middlewares. `/ping`, `/upstream/…`
  (relai chiffrant), `/local/encrypt/{name}` (chiffrement vers le disque).
- `src/http/handlers/` : `fetch` (GET, déchiffre), `forward` (PUT, chiffre),
  `simple_proxy` (toute autre méthode, relai sans transformation),
  `encrypt_to_file` / `fetch_file` (endpoints `/local`).
- `src/http/middlewares/mod.rs` : `verify_s3_signature` (auth des requêtes
  S3), `ensure_write_once` (verrou Redis sur les URL présignées d'écriture).
- `src/http/utils/` : `admission` (`admit` décide une fois du flavor, vérifie
  la signature et rend un `Admitted`, que le verrou write-once et les
  handlers lisent), `verify_signature` (vérification SigV4 entrante),
  `s3_helper` (re-signature sortante), `flavor` (détection S3 / Swift),
  `partial_extractor` (plages d'octets sur le flux déchiffré).
- `src/crypto/` : format de fichier (en-tête ds + secretstream
  xchacha20poly1305 par chunks), encodeur et décodeur en streaming.
- `src/config.rs` : lecture des flags et variables d'environnement, chemin
  des fichiers `/local`.
- `src/upstream_url.rs` : `UpstreamUrl`, l'URL amont d'une requête. Elle
  se construit une fois, de la base de l'exploitant et de la ligne de
  requête reçue, et rend les seules URL que le proxy relaie, signe ou
  joint.
- `src/keyring*.rs` : keyring chiffré par un mot de passe maître, rotation.
- `src/write_once_service.rs` : verrou `SET NX EX` dans Redis.

## Déploiement de référence

- Mode **dual S3 + Swift**, `--write-once` actif avec Redis.
- L'application backend parle au proxy sur un réseau privé (socket Unix ou
  adresse interne). Elle seule utilise `/local`.
- Les navigateurs des usagers atteignent `/upstream` à travers un reverse
  proxy public (haproxy ou équivalent), avec des URL présignées S3 ou des
  TempURL Swift générées par l'application.
- Le bucket contient durablement des objets stockés en clair, que le proxy
  sert tels quels (repli « pas de préfixe ds = clair »). C'est voulu.

Exigence de déploiement qui en découle : le reverse proxy public ne doit
router que `/upstream` (et `/ping`). `/local` n'a pas d'authentification et
repose entièrement sur le fait de n'être joignable que depuis l'application.

## Modèle de menace

Acteurs de confiance : l'application backend, l'exploitant (variables
d'environnement, flags, keyring, mot de passe maître), le réseau privé entre
l'application et le proxy.

Le stockage amont est de confiance pour la disponibilité et l'intégrité, pas
pour la confidentialité : c'est la raison d'être du proxy. Quiconque lit le
bucket sans passer par le proxy ne doit rien apprendre du contenu.

Attaquants considérés :

1. Un usager qui détient une URL présignée ou une TempURL légitime, et qui
   essaie d'en tirer plus que l'opération pour laquelle elle a été émise
   (autre objet, autre méthode, rejeu, en-têtes ajoutés).
2. Un tiers qui a récupéré une telle URL après coup (historique, journaux,
   partage) pendant sa durée de validité.
3. Un lecteur des journaux du proxy ou de leur agrégateur.
4. Un acteur qui accède au bucket directement, sans le proxy.

Hors périmètre : un attaquant présent sur le réseau privé, le contrôle des
variables d'environnement ou de la ligne de commande, le déni de service.

## Invariants de sécurité

Chaque invariant indique où il est appliqué et le test qui le couvre. Une
modification qui en affaiblit un doit être discutée avant d'être écrite.

1. **Le stockage ne reçoit que du chiffré, le client ne reçoit que du
   déchiffré.** `forward` passe tout corps par `encode`, `fetch` par
   `decode`. Le contenu en clair n'existe qu'en mémoire du proxy. La
   longueur annoncée à l'amont est celle que l'encodeur produit :
   `encrypted_body` construit les deux ensemble.
   Tests : `tests/upload_and_download.rs`, `tests/encryption_tests.rs`.
   Preuves : `crypto::proofs`, `crypto::header_decoder::proofs` (longueurs
   et en-tête seulement).
2. **Une requête S3 sur `/upstream` n'est relayée que si sa signature SigV4
   est valide pour les credentials du proxy.** Une signature valide ne peut
   venir que de l'application, directement ou via une URL qu'elle a
   présignée. La signature se vérifie sur la ligne de requête reçue
   (`req.uri()`), dont le verrou write-once et l'URL amont sont aussi tirés,
   jamais sur une URL reconstruite à partir d'en-têtes (`Host`, `Forwarded`,
   `X-Forwarded-*`). Le chemin entre dans la signature tel qu'il est écrit,
   sans résolution des segments `.` et `..`, sans fusion des segments vides
   et sans passer par `url::Url` : une signature ne vaut pas pour une autre
   graphie du chemin signé. Les handlers ne routent et ne signent qu'à partir
   de l'`Admitted` que `admit` a construit : un preflight `OPTIONS`, que rien
   ne vérifie, n'est jamais signé, et une requête arrivée sans `Admitted`
   reçoit un 500. Les paramètres de la signature se lisent là où SigV4 les
   place, et nulle part ailleurs : dans la query pour une URL présignée
   (`x-amz-signature` y figure), dans les en-têtes sinon. Seule une URL
   présignée a une expiration, et elle en a toujours une ; une requête qui
   porte les autres paramètres d'une URL présignée sans sa signature en
   query est refusée. La valeur d'un en-tête signé ne se lit que dans les
   en-têtes.
   `verify_s3_signature`, `admit`, `Credential`,
   `is_signature_valid_with_date`, `url_without_signature`,
   `sign_for_upstream`.
   Tests : `verify_signature.rs` (unitaires), `check_s3_signature`.
   Fuzz : `signature`, `presigned_scope`, `presigned_rewrite`,
   `presigned_any`, `presigned_expiry`.
3. **Le proxy ne re-signe que ce que le client a signé.** Tout en-tête
   `x-amz-*` absent de `SignedHeaders` est refusé en 403, comme le fait S3
   (`x-amz-content-sha256` toléré). Sans cela, la re-signature avec les
   credentials du proxy donnerait du poids à un en-tête que personne n'a
   autorisé. La query relayée est celle que le client a envoyée, octet pour
   octet, moins les paires dont la clé figure dans
   `S3_SIGNATURE_RELATED_KEYS` (signature et sommes de contrôle).
   `unsigned_amz_headers`,
   `sign_request` (préfixe `x-amz-`), `query_without_s3_signature`.
   Tests : `tests/unsigned_amz_headers.rs`, `verify_signature.rs`,
   `s3_helper.rs`.
4. **L'hôte amont ne dépend jamais de la requête.** L'URL amont est une
   concaténation `base + chemin brut`, jamais un `Url::join`, pour qu'aucune
   forme de chemin ne puisse changer de schéma, d'hôte ou de port.
   `UpstreamUrl` est la seule dérivation : la re-signature et la cible de
   connexion lui demandent leur URL, elles ne relisent pas celle que porte
   la requête sortante. `UpstreamUrl`, `route`, `sign_for_upstream`.
   Tests : `upstream_url.rs` (`test_ssrf_*`, `test_dialed_at`),
   `s3_helper.rs`, `tests/traversal_attack.rs`, `tests/connect_url.rs`.
   Fuzz : `upstream_url`.
5. **Une URL présignée d'écriture ne réussit qu'une fois par objet.** Le
   verrou Redis est calculé sur le chemin décodé une fois (`%2F` compris),
   les segments `.` et `..` et l'antislash gardés littéraux : c'est ainsi
   que S3, Swift et l'API S3 d'OpenIO identifient un objet, octet par octet,
   sans rien normaliser. Toutes les graphies qui décodent à l'identique
   partagent donc un verrou — Swift signe sa TempURL sur ce chemin décodé —,
   tandis que deux objets réellement distincts gardent des verrous distincts.
   Une requête est reconnue présignée sur le credential du stockage vers
   lequel elle est routée. Vers S3, c'est une URL présignée telle que la
   vérification de signature la lit (`x-amz-signature` dans la query, clés
   décodées), portée par l'`Admitted`. Vers Swift, c'est `temp_url_sig` ou
   `temp_url_expires` dans la query, clés décodées, `;` compté comme
   séparateur (le `parse_qs` de Python le faisait avant 3.9.2). Le verrou
   dure aussi longtemps que le credential reste acceptable, jamais moins
   d'une heure. Swift lit `temp_url_expires` avec `int()` de
   Python et en prend la première occurrence : le verrou retient la plus
   lointaine, et une valeur illisible ici vaut la durée maximale.
   L'expiration S3 n'est pas relue par le verrou : c'est celle que la
   vérification de signature a lue, portée par l'`Admitted` ; sans
   `Admitted`, le verrou répond 500 et ne pose rien. Quand une query se lit
   à la fois comme URL présignée S3 et comme TempURL, seule compte la
   lecture du stockage vers lequel la requête est routée : l'autre ne la
   voit jamais. Seule une réponse 2xx de l'amont consomme le verrou.
   Un client qui coupe avant la réponse le relâche s'il n'avait pas fini
   d'envoyer son corps, et le laisse consommé sinon : l'amont a pu stocker
   l'objet. `ensure_write_once`, `HeldLock`, `normalized_path`,
   `PresignedQuery`.
   Tests : `tests/ensure_write_once.rs` (dont un passage par `routes`, les
   deux middlewares dans leur ordre réel), `presigned.rs`, `admission.rs` et
   `middlewares/mod.rs` (unitaires).
   Preuves : `presigned::proofs` (durée du verrou vers S3 seulement).
6. **`/local` ne sort jamais de son répertoire.** Le nom demandé est réduit
   à son dernier segment ; `..`, `/` et vide sont refusés par un 400.
   `local_encryption_path_for`. Tests : `config.rs`,
   `tests/local_encryption.rs`.
7. **Les journaux aux niveaux `info`, `warn` et `error` ne contiennent ni
   en-têtes de requête ni jetons.** `X-Auth-Token` et `X-Amz-Security-Token`
   ne doivent jamais y apparaître. On journalise méthode, chemin, statut.
   Les niveaux `debug` et `trace` ne sont pas destinés à la production.
8. **Le mot de passe maître et les clés ne sont lus qu'au démarrage**, depuis
   `DS_PASSWORD`, `--password-file` ou le keyring, et ne sont jamais
   journalisés ni renvoyés dans une réponse.
9. **En mode Swift, le proxy n'élargit aucun droit.** Il relaie la requête
   telle quelle, sans credentials propres ; l'authentification appartient à
   l'amont.

## Limites connues et décisions ouvertes

Ces points sont connus et assumés en l'état. Les rouvrir demande une décision
produit, pas seulement un correctif.

- Le format de fichier ne marque pas la fin du flux (`TAG_FINAL` absent) :
  le décodeur ne peut pas distinguer un objet complet d'un objet coupé sur
  une frontière de chunk. Corriger impose une évolution de format.
- `simple_proxy` relaie toute méthode autre que GET et PUT sans
  transformation. Une liste blanche de méthodes est envisageable.
- Une URL présignée reste acceptée 15 minutes après son expiration, et
  aucune durée maximale n'est imposée à `x-amz-expires`.
- Les endpoints `/local` n'ont pas d'authentification propre (voir
  l'exigence de déploiement ci-dessus).

## Conventions

- Commits atomiques, titre conventionnel `type(scope): …` en anglais ;
  `breaking(scope):` pour un changement cassant. Pas de trailer
  d'attribution.
- Titres et descriptions de PR en anglais. Le readme et ce fichier sont en
  français.
- Le dépôt est public : une PR, un commit ou une issue décrit le correctif
  et la garantie apportée, jamais la marche à suivre pour exploiter le
  défaut.
- Un correctif de sécurité arrive avec le test qui échoue sans lui.
- Écrire le code le plus simple qui passe les tests. Une abstraction, un
  garde, une tâche de fond ou un cas limite ne se justifie que par un
  comportement démontré, en lisant les sources du framework ou par un test
  qui reproduit le cas réel, jamais par un cas supposé. Une piste issue d'un
  rapport ou d'une revue se vérifie avant d'être codée. Une optimisation qui
  coûte en lisibilité, comme éviter une allocation sur un chemin rare, se
  justifie par une mesure, sinon on prend la forme lisible.

## Vérifications

```
cargo fmt --all -- --check
cargo clippy --all-targets
cargo test --all-features
```

Clippy refuse `Url::join` et `HttpRequest::full_url` partout, et `url::Url`
dans `src/http/` : la requête se lit par `http::Uri`, `url::Url` ne lit que
la configuration de l'exploitant (`clippy.toml`, `[lints]` de `Cargo.toml`).
La CI compile aussi les cibles de `fuzz/` (`cargo fuzz build`).

Les tests d'intégration lancent un vrai binaire `ds_proxy`, un backend node
(`npm install` dans `tests/fixtures/server-static`), `redis-server` et
`curl`. Ils sont sérialisés (`#[serial(servers)]`) et occupent les ports
4444, 3333, 5555 ainsi que la socket `/tmp/actix-uds.socket`. Chaque test
attend environ 4 secondes le démarrage des serveurs.

## Fuzzing

Le crate `fuzz/` porte des cibles libFuzzer (`cargo install cargo-fuzz`,
toolchain nightly). Chaque cible vérifie une propriété, pas seulement
l'absence de panic :

- `signature` : aucune requête ne valide sans le secret.
- `presigned_scope`, `presigned_rewrite`, `presigned_any` : ce que le proxy
  accepte sur la foi d'une URL présignée est l'opération pour laquelle elle
  a été émise (même méthode, même chemin, même objet amont, mêmes en-têtes
  signés, même clé de verrou). La première part de requêtes libres, les deux
  autres gardent la signature entière et réécrivent ce qui l'entoure.
- `presigned_expiry` : une URL présignée expirée ne revalide jamais.
- `write_once_key` : durée du verrou bornée, et le verrou est le nom de
  l'objet tel que le stockage le lit : un même nom a le même verrou quelle
  que soit sa graphie, deux noms distincts en UTF-8 valide n'en partagent
  jamais un. Chaque entrée est admise deux fois, routée vers Swift puis
  vers S3 : la durée couvre l'expiration de la TempURL dans le premier cas,
  celle de l'URL présignée S3 telle que l'`Admitted` la porte dans le
  second.
- `upstream_url` : l'hôte amont ne dépend pas de la requête, avant et après
  re-signature, et la requête re-signée porte le chemin et la query reçus,
  octet pour octet, moins les seules paires de signature. Jointe à une
  cible de connexion, elle garde ce chemin et cette query.
- `local_path` : le chemin de chiffrement `/local` reste dans son répertoire,
  quel que soit le nom demandé (un seul nom de fichier, jamais `.`, `..`, un
  chemin absolu ni une remontée).
- `ds_header`, `roundtrip` : longueurs annoncées et aller-retour
  chiffrement / déchiffrement.
- `app` : chaque entrée traverse routes, middlewares et handlers devant un
  faux stockage (`fuzz/src/upstream.rs`). Le stockage ne reçoit que du
  chiffré et jamais de requête re-signée sans signature valide ; le client
  reçoit exactement le clair que le proxy sert — l'objet entier dès que le
  proxy répond 200, quels que soient les en-têtes du stockage, et la plage
  demandée quand il découpe lui-même une réponse 200 de l'amont. Une longueur
  déclarée trop grande pour être chiffrée est refusée avant tout envoi à
  l'amont.

```
cargo +nightly fuzz run presigned_any fuzz/corpus/presigned_any \
  fuzz/seeds/issued -- -dict=fuzz/requests.dict -max_total_time=600
ASAN_OPTIONS=detect_leaks=0 cargo +nightly fuzz run app fuzz/corpus/app \
  fuzz/seeds/app -- -dict=fuzz/requests.dict -detect_leaks=0
```

Les graines sont dans `fuzz/seeds/` : `requests` pour `signature`,
`presigned_scope`, `presigned_expiry`, `write_once_key` et `upstream_url`,
`rewrites` pour `presigned_rewrite`, `issued` pour `presigned_any`, `local`
pour `local_path`, `app` pour `app`. Sans ses graines, `app` ne trouve ni
`GET` ni `PUT` et n'exerce
que `simple_proxy` : `cargo +nightly fuzz coverage app fuzz/corpus/app`
(composant `llvm-tools-preview`) dit ce qu'un corpus atteint réellement.
`app` tourne sans write-once : le middleware n'est couvert que par
`write_once_key` et `tests/ensure_write_once.rs`.
`fuzz/Cargo.lock` est une copie de celui du projet, à recopier quand il
change : les cibles doivent tourner avec les dépendances livrées.

Un crash se réduit (`cargo +nightly fuzz tmin`), devient un test qui échoue,
puis un correctif. Corpus et artefacts restent hors du dépôt
(`fuzz/.gitignore`) : un artefact de crash est une marche à suivre. Après un
correctif qui change ce qu'une cible accepte, vider son corpus : il garde
des entrées apprises contre l'ancien code.

Les panics du décodeur sur un objet au chiffré invalide ou à clé inconnue
sont le comportement attendu aujourd'hui (la réponse est coupée, le proxy
continue de servir, voir `tests/corrupted_object.rs`) : `app` ne sert donc
que des objets valides ou en clair.

## Preuves

Quelques fonctions pures portent des harnais Kani (`cargo install --locked
kani-verifier`, `cargo kani setup`), dans un module `#[cfg(kani)] mod proofs`
à côté du code. Là où un test ou une cible de fuzz essaie des entrées, un
harnais les couvre toutes, dans le domaine qu'il déclare :

- `crypto::proofs` : toute longueur que le proxy annonce à l'amont se relit
  comme la longueur en clair (taille de chunk du proxy, clair jusqu'à
  256 Mio), et une longueur stockée ne se déchiffre jamais en plus qu'elle
  (tout `usize`, toute taille de chunk).
- `crypto::header_decoder::proofs` : des octets stockés ne sont lus comme un
  objet ds que derrière le préfixe, l'en-tête consommé est celui annoncé, et
  un en-tête écrit se relit à l'identique. C'est ce harnais qui relie la
  taille de chunk et l'en-tête supposés par le précédent à ce qui est écrit.
- `presigned::proofs` : le verrou d'une requête routée vers S3 dure entre la
  durée par défaut et la durée maximale (toute date), et, tant qu'il n'est
  pas plafonné à la durée maximale, au moins aussi longtemps que la
  vérification de signature accepte son URL présignée (horloge et date à
  la seconde entière, de 1970 à 2242, `x-amz-expires` sur 32 bits). La
  preuve porte sur la durée que rend `lock_duration`, pas sur son écriture
  dans Redis. Le harnais part de l'expiration que porte l'`Admitted` : que
  `admit` y mette bien celle que la signature a lue reste couvert par
  `admission.rs` et la cible `write_once_key`.

```
cargo kani --output-format terse
```

Une preuve vaut pour le domaine écrit dans son harnais et pour la version
de Kani qui l'a rendue (0.68). La plus longue,
`an_s3_lock_outlives_the_acceptance_of_its_presigned_url`, prend une
vingtaine de minutes et quelques Gio : sur une petite machine, lancer les
harnais un par un (`--harness`). Elles ne tournent pas en CI.

Hors de portée de Kani 0.68, donc toujours couverts par les tests et le
fuzzing seulement :

- tout ce qui lit une `HttpRequest` (`admit`, `Credential`, `flavor`,
  `local_encryption_path_for`) : le compilateur de Kani s'arrête sur actix ;
- `UpstreamUrl`, à cause de `url::Url`, et tout ce qui décode une chaîne
  (`normalized_path`, `query_without_s3_signature`, `PresignedQuery::parse`,
  l'expiration d'une TempURL) : le solveur ne rend rien en vingt minutes ou
  dépasse 6 Gio, même sur quelques octets ;
- le chiffrement lui-même (libsodium, appel externe) et les flux
  asynchrones.

Un harnais qui échoue rend un contre-exemple : il devient un test, puis un
correctif, comme un crash de fuzz.
