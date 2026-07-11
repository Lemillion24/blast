# BLAST — Journal d'evolution

Ce document retrace l'evolution du projet BLAST : fonctionnalites implementees, bugs rencontres et corrections apportees.

---

## Phase 1 — Fondations

### Ce qui a ete fait

- Structure du projet Go avec `go.mod` (module `github.com/Lemillion24/blast`)
- CLI complete avec `cobra` : commandes `blast`, `blast version`, `blast scan <chemin>`, `blast stop`, flags `--daemon`, `--config`, `--log-level`
- Modele TUI principal Bubbletea (`AppModel`) avec 5 onglets navigables (Tab/Shift+Tab ou touches 1-5)
- Palette de couleurs Lipgloss : vert neon (`#00FF9C`), rouge alerte (`#FF4444`), orange warning (`#FFB800`), fond quasi-noir
- Module `internal/monitor` : collecte CPU, RAM, Disk et top 15 processus via `gopsutil`
- Barres de progression textuelles colorees (vert → orange → rouge selon seuil)
- Tableau des processus tries par CPU decroissant
- Fichier de configuration `config/blast.yaml` avec tous les parametres

### Problemes rencontres et corrections

**1. Module Go pointe vers le mauvais repo**
- Probleme : `go.mod` et tous les imports utilisaient `github.com/nossyrrah/blast` au lieu de `github.com/Lemillion24/blast`
- Correction : remplacement dans les 7 fichiers concernes (`go.mod`, `model.go`, 5 fichiers components)

**2. `ForensicPanel` et `LogsPanel` ne compilaient pas**
- Probleme : methode `Init()` manquante, requise par l'interface `tea.Model` de Bubbletea v1.1.0
- Correction : ajout de `Init() tea.Cmd` retournant `nil` aux deux panneaux

**3. Le TUI ne se lancait pas**
- Probleme : `runTUI()` dans `main.go` affichait un `Println` au lieu d'appeler le TUI
- Correction : remplacement par `return tui.Start()`

**4. Rafraichissement mort du panneau Monitoring**
- Probleme : le panneau utilisait `case interface{ isTickMsg() }` pour detecter les ticks, mais `TickMsg` n'implementait pas cette interface — les metriques ne se mettaient jamais a jour apres le premier affichage
- Correction : introduction d'un type `RefreshMsg` explicite envoye par `model.go` sur chaque tick

**5. Panic runtime sur `p.Status()`**
- Probleme : `gopsutil` peut retourner un slice vide pour le statut d'un processus ; l'acces `status[0]` sans verification causait un panic
- Correction : verification `len(statusSlice) > 0` avant acces

**6. `LoadRulesCmd` et `QuickScanCmd` retournaient des types bruts**
- Probleme : `LoadRulesCmd` retournait `[]Rule` et `QuickScanCmd` retournait `[]Alert` — le panneau Securite attendait `RulesLoadedMsg` et ne captait jamais ces messages
- Correction : creation des types `security.RulesLoadedMsg` et `security.ScanResultMsg`, utilises comme types de retour

**7. `go.mod` parasite a la racine**
- Probleme : en lancant `go run` depuis `blast/` au lieu de `blast/BlastTui/`, Go ne trouvait pas le module. L'utilisateur a cree un `go.mod` parasite a la racine
- Correction : suppression du `go.mod` racine. Rappel : toujours travailler depuis `BlastTui/`

---

## Phase 2 — Reseau

### Ce qui a ete fait

- Module `internal/network` : parsing de `/proc/net/tcp` et `/proc/net/tcp6`
- Conversion des adresses hexadecimales en IP:port lisibles (`hexToAddr`)
- Conversion des codes d'etat TCP (`01` → `ESTABLISHED`, `0A` → `LISTEN`, etc.)
- Construction de la map inode → PID via `/proc/[pid]/fd` (`buildInodePIDMap`)
- Resolution DNS inverse des adresses distantes (`net.LookupAddr`)
- Panneau reseau TUI avec tableau colore par etat (vert ESTABLISHED, orange TIME_WAIT, rouge SYN_SENT)
- Rafraichissement automatique via `RefreshMsg`

### Problemes rencontres et corrections

**8. PID toujours 0 dans le panneau Reseau**
- Probleme : `extractInode()` etait un stub qui retournait toujours `("", false)`. Le champ inode n'etait pas extrait de `/proc/net/tcp` lors du parsing. `buildInodePIDMap()` existait mais n'etait jamais exploite
- Correction :
  - Ajout du champ `Inode string` dans la struct `Connection`
  - Extraction du champ index 9 (inode) dans `parseProcNetTCP()`
  - Reecriture de `extractInode()` pour retourner `c.Inode` quand il est non-vide et different de `"0"`

---

## Phase 3 — Securite

### Ce qui a ete fait

- Module `internal/security` : types `Alert`, `Rule`, `BehaviorRule`, `Scanner`
- Chargement des regles comportementales YAML depuis `rules/custom/`
- Scan stub comportemental (detection des scripts `.sh` executables)
- Scan rapide des zones a risque (`/tmp`, `/dev/shm`, `/var/tmp`) via `QuickScanCmd`
- Panneau securite TUI avec affichage des regles chargees et des alertes
- Types de messages types : `RulesLoadedMsg`, `ScanResultMsg`
- Module `internal/alerts` : `Manager` avec envoi vers log fichier (`zerolog`), notification bureau (`beeep`/notify-send), et channel TUI

### Ce qui reste a faire

- Integration reelle de `go-yara` (necesssite `libyara-dev` et CGO)
- Moteur de regles YAML : evaluation des conditions
- Correlation reseau + processus
- Kill/Suspend de processus avec confirmation TUI
- Instanciation et connexion de `alerts.Manager` dans le pipeline

---

## Corrections TUI globales

### Problemes rencontres et corrections

**9. Panneaux qui se superposent (bug critique)**
- Probleme : `View()` dans `model.go` calculait `contentHeight` mais le jetait avec `_ = contentHeight`. Chaque panneau generait du contenu sans limite de hauteur. En changeant d'onglet, les anciens panneaux restaient visibles en-dessous, les status bars se dupliquaient, "Quitter" s'empilait
- Correction : troncature du contenu a `contentHeight` lignes (terminal - header - statusbar), padding si trop court. Le rendu occupe maintenant exactement la hauteur du terminal

**10. Messages de donnees perdus quand un panneau n'est pas actif**
- Probleme : `Update()` routait tous les messages uniquement vers le panneau actif. Les `ConnectionsMsg` et `RulesLoadedMsg` issus de `Init()` etaient perdus si le panneau Monitor etait actif au demarrage
- Correction : routage par type de message. `StatsMsg` → monitorPanel, `ConnectionsMsg` → networkPanel, `RulesLoadedMsg`/`ScanResultMsg` → securityPanel, `EventMsg`/`ExportDoneMsg` → forensicPanel, `LogLineMsg` → logsPanel. Seuls les `tea.KeyMsg` vont au panneau actif

**11. `WindowSizeMsg` non propage a tous les panneaux**
- Probleme : `LogsPanel` a besoin de `WindowSizeMsg` pour initialiser son viewport (`bubbles/viewport`). Mais ce message n'etait envoye qu'au panneau actif — si Logs n'etait pas actif au demarrage, le viewport ne s'initialisait jamais
- Correction : `WindowSizeMsg` et `RefreshMsg` sont propages a tous les panneaux via `updateAllPanels()`

**12. RAM et Disk affiches en bytes bruts**
- Probleme : les barres RAM et Disk affichaient des valeurs brutes en bytes (ex: `17179869184.0/17179869184.0 Go`) car `gopsutil` retourne des `uint64` en bytes
- Correction : division par `1024*1024*1024` avant passage a `renderBar()` pour afficher en Go

---

## Session 2026-05-02 — Implementations majeures

### Ce qui a ete fait

- **Cache DNS avec TTL 5min** : `sync.RWMutex` thread-safe dans `network.go`, plus de lookups bloquants repetes
- **Parsing IPv6** : `hexToAddr()` decode correctement les 32 chars hex (little-endian par groupe de 4 octets)
- **Filtre texte reseau** : touche `/` pour saisir un filtre, `Esc` pour annuler, `c` pour effacer, recherche dans PID/processus/adresse/hostname
- **Moteur de regles YAML** : `matchBehaviorRule()` evalue les conditions (`file_extension`, `file_executable`, `file_hidden`, `file_in_tmp`, `file_size_gt`)
- **Correlation reseau + processus** : `ScanConnections()` evalue les regles comportementales sur les connexions actives (detection reverse shell)
- **Alimentation logs** : `model.go` envoie `LogLineMsg` depuis monitor (metriques), network (connexions), security (scan/regles), forensic (exports)
- **Alimentation forensic** : `model.go` envoie `forensic.EventMsg` pour chaque alerte (CPU>90%, RAM>90%, scan, correlation reseau)
- **alerts.Manager instancie** : cree dans `New()`, connecte via channel TUI, log fichier `logs/blast_alerts.log`, notifications bureau pour alertes HIGH+
- **CLI `blast scan` fonctionnel** : scanne un fichier ou repertoire avec les regles YAML, affiche les alertes trouvees
- **Suppression code mort** : `FetchConnectionsCmd` exporte dans `network.go` (etait inutilise)
- **Fix alertCount** : `strconv.Itoa` au lieu de `string(rune('0'+n))`
- **RefreshMsg cible** : envoye uniquement a monitor, network, security (plus a forensic/logs)

### Corrections bugs

- Bug 13 : alertCount affichage casse pour n >= 10 → `strconv.Itoa`
- Bug 14 : DNS inverse bloque le thread principal → cache TTL
- Bug 15 : IPv6 non parse → decodage complet
- Bug 16 : `FetchConnectionsCmd` exporte mort → supprime
- Bug 17 : `RefreshMsg` envoye inutilement a forensic/logs → cible

---

## Session 2026-05-12 — Correction des patterns et anti-patterns

### Audit realise

Audit complet du codebase par un expert en ingenierie logicielle et securite informatique.
21 problemes identifies, classes par criticite (critique, haute, moyenne, faible).
Cette session corrige les 10 problemes de pattern les plus impactants.

### Corrections apportees

**18. Bubble sort O(n2) remplace par sort.Slice — `monitor.go`**
- Probleme : le tri des processus par CPU utilisait un bubble sort O(n2) naif.
  Sur un systeme avec 500+ processus, la complexite quadratique ralentissait
  inutilement chaque tick de rafraichissement (1 fois/seconde)
- Correction : remplacement par `sort.Slice()` qui utilise un introsort O(n log n).
  Import `sort` ajoute, 6 lignes remplacees par 3

**19. Injection regex via regles YAML — `security.go`**
- Probleme : les champs `file_extension` et `process_name` des regles YAML etaient
  injectes directement dans `regexp.MatchString("^("+value+")$", ...)` sans validation.
  Une regle malformee pouvait causer un ReDoS (backtracking exponentiel).
  De plus, `regexp.MatchString` recompilait la regex a chaque appel (pas de cache)
- Correction :
  - Nouveau type `compiledBehaviorRule` qui encapsule `BehaviorRule` avec des champs
    `fileExtensionRe *regexp.Regexp` et `processNameRe *regexp.Regexp` pre-compiles
  - Nouvelle fonction `compileRule()` appelee au chargement (`LoadRules`) :
    valide la severity, valide l'action, compile les regex, pre-parse `file_size_gt`
  - Si une regex est invalide, la regle est rejetee avec un message d'erreur explicite
    au lieu d'etre chargee silencieusement
  - `matchBehaviorRule()` et `ScanConnections()` utilisent les regex pre-compilees
  - Plus aucun appel a `regexp.MatchString` dans le code

**20. Validation des regles YAML — `security.go`**
- Probleme : les regles etaient deserializees et utilisees sans aucune validation.
  `severity` pouvait etre n'importe quelle string, `action` aussi,
  `file_size_gt` avec une valeur non-numerique donnait threshold=0 (matche tout)
- Correction :
  - Whitelists `validSeverities` et `validActions` verifiees dans `compileRule()`
  - `file_size_gt` pre-parse avec `strconv.ParseInt` — erreur explicite si non-numerique
  - `LoadRules()` collecte toutes les erreurs et les remonte dans un message agrege
    au lieu de `continue` silencieux

**21. Walk /tmp sans limite — `security.go`**
- Probleme : `QuickScanCmd()` faisait un `filepath.Walk` recursif sur `/tmp`, `/dev/shm`,
  `/var/tmp` sans limite. Sur un systeme avec un /tmp rempli (conteneurs, builds CI),
  le scan pouvait bloquer le goroutine pendant des minutes et consommer beaucoup de memoire
- Correction : constante `maxWalkFiles = 10000`. Le Walk s'arrete avec `filepath.SkipAll`
  une fois la limite atteinte. Compteur `fileCount` incremente avant chaque `ScanFile`

**22. Flood d'alertes sans deduplication — `model.go`**
- Probleme : a chaque tick (1s), si CPU > 90%, une alerte HIGH etait levee.
  Ca generait 1 alerte/seconde tant que la charge etait haute, soit 60 alertes/minute
  dans le forensic, les logs, et en notification desktop (beeep.Notify a chaque fois).
  Meme probleme pour les alertes RAM et les alertes reseau
- Correction :
  - Nouvelle constante `alertCooldown = 30 * time.Second`
  - Nouveau champ `lastAlertTime map[string]time.Time` dans `AppModel`
  - Nouvelle methode `raiseAlertWithCooldown(key, ...)` qui verifie le dernier timestamp
    pour la cle donnee et ignore l'alerte si le cooldown n'est pas expire
  - Les alertes CPU/RAM utilisent les cles `"cpu_high"` et `"ram_high"`
  - Les alertes reseau utilisent la cle `"net_{rule}_{host}_{port}"`
  - Les alertes de scan (declenchees manuellement) n'ont pas de cooldown

**23. Race condition TOCTOU sur le DNS cache — `network.go`**
- Probleme : le cache DNS utilisait un pattern RLock/RUnlock puis Lock/Unlock separes.
  Entre le RUnlock et le Lock, un autre goroutine pouvait ecrire la meme entree.
  Ce n'etait pas un bug grave (double resolution benigne) mais c'est un anti-pattern
  qui peut masquer des bugs reels dans du code plus complexe
- Correction : remplacement du `sync.RWMutex` par un `sync.Mutex` unique.
  Le check et le write utilisent le meme lock. La resolution DNS se fait hors du lock
  (entre Unlock et Lock) donc pas de contention sur le resolver. Les doublons sont
  benignes et le Mutex est plus simple a raisonner

**24. buildInodePIDMap reconstruit a chaque seconde — `network.go`**
- Probleme : `buildInodePIDMap()` scannait tout `/proc` a chaque appel de
  `ListConnections()` (1 fois/seconde). Sur un systeme avec 500 processus et
  10k file descriptors, ca faisait des milliers de syscalls par seconde inutilement
- Correction :
  - Nouveau cache `inodeCache` avec `sync.Mutex`, maps PID/Name et timestamp d'expiration
  - Constante `inodeCacheTTL = 2 * time.Second` — la map est reconstruite au maximum
    toutes les 2 secondes (compromis entre fraicheur et performance)
  - Nouvelle fonction `getCachedInodePIDMap()` qui retourne le cache si valide,
    ou reconstruit et met en cache sinon
  - `ListConnections()` appelle `getCachedInodePIDMap()` au lieu de `buildInodePIDMap()`

**25. Graceful shutdown casse — `model.go`**
- Probleme : `Start()` passait `model` (value type) a `tea.NewProgram()` puis appelait
  `model.alertManager.Close()` sur la copie locale. Bubbletea travaillait sur sa propre
  copie du modele, donc le Close() s'executait sur le modele initial qui n'avait jamais
  recu de messages. Le fichier de log pouvait ne pas etre flush correctement
- Correction : `AppModel` est maintenant passe comme `*AppModel` (pointeur) a
  `tea.NewProgram()`. Les methodes `Init`, `Update`, `View` sont sur `*AppModel`.
  Le `Close()` apres `p.Run()` agit sur le meme objet que Bubbletea a utilise

**26. Permissions trop larges sur le log d'alertes — `alerts.go`**
- Probleme : le fichier `blast_alerts.log` etait cree avec les permissions `0o640`
  (lisible par le groupe). Pour un outil de securite qui logge des alertes sensibles
  (PIDs, connexions, chemins suspects), le groupe ne devrait pas avoir acces
- Correction : permissions changees a `0o600` (lecture/ecriture owner uniquement)

### Problemes identifies mais non corriges (prochaines sessions)

- **Config YAML jamais lue** : `config/blast.yaml` existe mais aucun code ne le parse.
  Toutes les valeurs sont hardcodees. Necessite un refactor pour injecter la config
  dans `New()` et propager aux modules
- **Chemins relatifs hardcodes** : `"logs/blast_alerts.log"`, `"rules"`, `"exports"`.
  Cassent si le binaire est lance depuis un autre repertoire. Le flag `--config` existe
  mais n'est jamais lu. Necessite de passer `configPath` a travers la stack
- **Scanner recree dans LoadRulesCmd/QuickScanCmd** : ces fonctions creent un nouveau
  `Scanner` au lieu d'utiliser celui de `AppModel.scanner`. Les regles ne sont pas partagees.
  Necessite de passer le scanner en parametre des Cmd
- **Erreurs silencieusement ignorees** : pattern `_, err := ...; continue` dans
  monitor, network, forensic. Necessite un logger interne pour les erreurs non-fatales
- **Couplage TUI/metier** : `model.go` contient la logique d'evaluation des seuils
  (CPU>90%, RAM>90%) et la correlation reseau. Devrait etre extrait dans un module
  `internal/engine` ou similaire pour permettre les tests unitaires
- **Repertoires vides** : `internal/daemon/`, `internal/rules/`, `pkg/procfs/`,
  `pkg/sysinfo/` sont des placeholders vides. A supprimer ou implementer

---

## Etat actuel du projet

### Fonctionnel

| Composant | Etat |
|---|---|
| CLI (cobra) | Complet — `blast`, `version`, `scan <path>` fonctionnels |
| TUI 5 onglets (bubbletea) | Complet — rendu contraint, pas de superposition |
| Monitoring CPU/RAM/Disk/Processus | Complet — rafraichissement chaque seconde |
| Reseau /proc/net/tcp → PID | Complet — inode→PID, DNS cache, IPv6, filtre texte |
| Securite regles YAML + scan | Complet — moteur de regles, correlation reseau, scan CLI |
| Forensic timeline + export | Complet — alimente depuis monitor/security/network, export JSON/CSV |
| Logs temps reel | Complet — alimente depuis tous les modules, viewport scrollable |
| Alertes multi-canaux | Complet — Manager instancie, log fichier, notify-send, channel TUI |

### A faire (prochaines etapes)

- Integration YARA reelle via `go-yara` (necessite `libyara-dev` + CGO)
- Kill/Suspend processus avec confirmation TUI
- Regles YARA communautaires (Malware Bazaar)
- Mode daemon + PID file + `blast stop`
- Capture reseau profonde via `gopacket`/`libpcap`
- DPI basique (HTTP, DNS, TLS)
- Rapport HTML optionnel
- Tests unitaires
- Support Windows
