# LastError — Journal des bugs et corrections BLAST

Ce document centralise tous les bugs, erreurs, panics et problèmes rencontrés
durant le développement de BLAST, ainsi que leurs corrections.

---

## 1. Module Go pointe vers le mauvais repo

**Fichier :** `go.mod` + tous les imports

**Problème :** `go.mod` et tous les imports utilisaient `github.com/nossyrrah/blast`
au lieu de `github.com/Lemillion24/blast`, causant des échecs de compilation.

**Correction :** Remplacement dans les 7 fichiers concernés (`go.mod`, `model.go`,
5 fichiers components).

---

## 2. `ForensicPanel` et `LogsPanel` ne compilaient pas

**Fichier :** `BlastTui/internal/tui/components/forensic.go`, `logs.go`

**Problème :** Méthode `Init()` manquante, requise par l'interface `tea.Model`
de Bubbletea v1.1.0.

**Correction :** Ajout de `Init() tea.Cmd` retournant `nil` aux deux panneaux.

---

## 3. Le TUI ne se lançait pas

**Fichier :** `BlastTui/cmd/blast/main.go`

**Problème :** `runTUI()` affichait un `Println` au lieu d'appeler le TUI.

**Correction :** Remplacement par `return tui.Start()`.

---

## 4. Rafraîchissement mort du panneau Monitoring

**Fichiers :** `BlastTui/internal/tui/model.go`, `components/monitor.go`

**Problème :** Le panneau utilisait `case interface{ isTickMsg() }` pour détecter
les ticks, mais `TickMsg` n'implémentait pas cette interface — les métriques
ne se mettaient jamais à jour après le premier affichage.

**Correction :** Introduction d'un type `RefreshMsg` explicite envoyé par
`model.go` sur chaque tick.

---

## 5. Panic runtime sur `p.Status()`

**Fichier :** `BlastTui/internal/monitor/monitor.go`

**Problème :** `gopsutil` peut retourner un slice vide pour le statut d'un
processus ; l'accès `status[0]` sans vérification causait un panic.

**Correction :** Vérification `len(statusSlice) > 0` avant accès.

---

## 6. `LoadRulesCmd` et `QuickScanCmd` retournaient des types bruts

**Fichier :** `BlastTui/internal/security/security.go`

**Problème :** `LoadRulesCmd` retournait `[]Rule` et `QuickScanCmd` retournait
`[]Alert` — le panneau Sécurité attendait `RulesLoadedMsg` et ne captait jamais
ces messages.

**Correction :** Création des types `security.RulesLoadedMsg` et
`security.ScanResultMsg`, utilisés comme types de retour.

---

## 7. `go.mod` parasite à la racine

**Fichier :** Racine du projet

**Problème :** En lançant `go run` depuis `blast/` au lieu de `blast/BlastTui/`,
Go ne trouvait pas le module. L'utilisateur a créé un `go.mod` parasite à la racine.

**Correction :** Suppression du `go.mod` racine. Rappel : toujours travailler
depuis `BlastTui/`.

---

## 8. PID toujours 0 dans le panneau Réseau

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** `extractInode()` était un stub qui retournait toujours `("", false)`.
Le champ inode n'était pas extrait de `/proc/net/tcp` lors du parsing.
`buildInodePIDMap()` existait mais n'était jamais exploité.

**Correction :**
- Ajout du champ `Inode string` dans la struct `Connection`
- Extraction du champ index 9 (inode) dans `parseProcNetTCP()`
- Réécriture de `extractInode()` pour retourner `c.Inode` quand il est non-vide et différent de `"0"`

---

## 9. Panneaux qui se superposent (bug critique)

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** `View()` calculait `contentHeight` mais le jetait avec
`_ = contentHeight`. Chaque panneau générait du contenu sans limite de hauteur.
En changeant d'onglet, les anciens panneaux restaient visibles en-dessous,
les status bars se dupliquaient, "Quitter" s'empilait.

**Correction :** Troncature du contenu à `contentHeight` lignes
(terminal - header - statusbar), padding si trop court. Le rendu occupe
maintenant exactement la hauteur du terminal.

---

## 10. Messages de données perdus quand un panneau n'est pas actif

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** `Update()` routait tous les messages uniquement vers le panneau
actif. Les `ConnectionsMsg` et `RulesLoadedMsg` issus de `Init()` étaient perdus
si le panneau Monitor était actif au démarrage.

**Correction :** Routage par type de message. `StatsMsg` → monitorPanel,
`ConnectionsMsg` → networkPanel, `RulesLoadedMsg`/`ScanResultMsg` → securityPanel,
`EventMsg`/`ExportDoneMsg` → forensicPanel, `LogLineMsg` → logsPanel.
Seuls les `tea.KeyMsg` vont au panneau actif.

---

## 11. `WindowSizeMsg` non propagé à tous les panneaux

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** `LogsPanel` a besoin de `WindowSizeMsg` pour initialiser son
viewport (`bubbles/viewport`). Mais ce message n'était envoyé qu'au panneau
actif — si Logs n'était pas actif au démarrage, le viewport ne s'initialisait
jamais.

**Correction :** `WindowSizeMsg` et `RefreshMsg` sont propagés à tous les
panneaux via `updateAllPanels()`.

---

## 12. RAM et Disk affichés en bytes bruts

**Fichier :** `BlastTui/internal/tui/components/monitor.go`

**Problème :** Les barres RAM et Disk affichaient des valeurs brutes en bytes
(ex: `17179869184.0/17179869184.0 Go`) car `gopsutil` retourne des `uint64`
en bytes.

**Correction :** Division par `1024*1024*1024` avant passage à `renderBar()`
pour afficher en Go.

---

## 13. alertCount affichage cassé pour n >= 10

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** `string(rune('0'+n))` ne fonctionne que pour 0-9 (`rune` est
un seul caractère). Au-delà, le résultat est incorrect.

**Correction :** Remplacement par `strconv.Itoa(n)`.

---

## 14. DNS lookup bloque le thread principal

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** `net.LookupAddr(host)` peut bloquer indéfiniment si le serveur DNS
ne répond pas, gelant le TUI pendant la résolution.

**Correction :** Remplacement par `net.Resolver.LookupAddr(ctx, host)` avec
`context.WithTimeout` de 3 secondes + cache DNS avec TTL 5 min (`sync.RWMutex`).

---

## 15. IPv6 non parsé

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** `hexToAddr()` ne décodait pas correctement les adresses IPv6
(32 chars hex).

**Correction :** Décodage complet little-endian par groupe de 4 octets.

---

## 16. `FetchConnectionsCmd` exporté mort

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** Fonction `FetchConnectionsCmd` exportée mais inutilisée.

**Correction :** Suppression.

---

## 17. `RefreshMsg` envoyé inutilement à forensic/logs

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** `RefreshMsg` était distribué à tous les panneaux y compris
forensic et logs qui n'en ont pas besoin.

**Correction :** Distribution ciblée à monitor, network, security uniquement.

---

## 18. Bubble sort O(n²) — monitor.go

**Fichier :** `BlastTui/internal/monitor/monitor.go`

**Problème :** Le tri des processus par CPU utilisait un bubble sort O(n²) naif.

**Correction :** Remplacement par `sort.Slice()` (introsort O(n log n)).

---

## 19. Injection regex via règles YAML

**Fichier :** `BlastTui/internal/security/security.go`

**Problème :** Les champs `file_extension` et `process_name` des règles YAML
étaient injectés directement dans `regexp.MatchString("^("+value+")$", ...)`
sans validation. Une règle malformée pouvait causer un ReDoS. Pas de cache
de compilation.

**Correction :** Nouveau type `compiledBehaviorRule` avec regex pré-compilées,
validation au chargement, rejet explicite des règles invalides.

---

## 20. Validation absente des règles YAML

**Fichier :** `BlastTui/internal/security/security.go`

**Problème :** Les règles étaient désérialisées et utilisées sans validation.
`severity` et `action` pouvaient être n'importe quelle string, `file_size_gt`
non-numérique donnait threshold=0 (match tout).

**Correction :** Whitelists `validSeverities` et `validActions`, pré-parse de
`file_size_gt` avec `strconv.ParseInt`, erreurs agrégées.

---

## 21. Walk /tmp sans limite

**Fichier :** `BlastTui/internal/security/security.go`

**Problème :** `QuickScanCmd()` faisait un `filepath.Walk` récursif sur `/tmp`,
`/dev/shm`, `/var/tmp` sans limite. Scan pouvait bloquer des minutes.

**Correction :** Constante `maxWalkFiles = 10000`, arrêt avec `filepath.SkipAll`
à la limite.

---

## 22. Flood d'alertes sans déduplication

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** Chaque tick (1s) avec CPU > 90% levait une alerte HIGH.
60 alertes/minute. Même problème pour RAM et réseau.

**Correction :** `alertCooldown = 30s`, map `lastAlertTime`, méthode
`raiseAlertWithCooldown()`. Alertes réseau dédupliquées par clé
`"net_{rule}_{host}_{port}"`.

---

## 23. Race condition TOCTOU sur le cache DNS

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** Cache DNS utilisait RLock/RUnlock puis Lock/Unlock séparés.
Race condition possible entre les deux.

**Correction :** Remplacement par un `sync.Mutex` unique. Check et write
sous le même lock.

---

## 24. buildInodePIDMap reconstruit à chaque seconde

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** `buildInodePIDMap()` scannait tout `/proc` à chaque appel de
`ListConnections()` (1/s). Milliers de syscalls inutiles.

**Correction :** Cache inode avec `sync.Mutex`, TTL 2 secondes, fonction
`getCachedInodePIDMap()`.

---

## 25. Graceful shutdown cassé

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** `Start()` passait `model` (value type) à `tea.NewProgram()` puis
appelait `model.alertManager.Close()` sur la copie locale. Le Close() agissait
sur le mauvais objet.

**Correction :** Passage de `*AppModel` (pointeur) à `tea.NewProgram()`.
Toutes les méthodes sont sur `*AppModel`.

---

## 26. Permissions trop larges sur log d'alertes

**Fichier :** `BlastTui/internal/alerts/alerts.go`

**Problème :** Fichier `blast_alerts.log` créé en `0o640` (lisible par le groupe).

**Correction :** Passage à `0o600` (owner uniquement).

---

## 27. Fuite mémoire : `lastAlertTime` jamais nettoyée

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** La map `lastAlertTime` accumulait les clés indéfiniment.

**Correction :** Ajout de `cleanupAlertCooldown()` appelée chaque tick.
Purge des entrées expirées (> 30s).

---

## 28. Erreurs muettes : `KillProcess` / `SuspendProcess`

**Fichier :** `BlastTui/internal/monitor/monitor.go`

**Problème :** Les erreurs retournées par `process.NewProcess` et
`p.Kill()`/`p.Suspend()` n'étaient pas wrapées avec contexte.

**Correction :** Ajout de `fmt.Errorf` avec wrapping (`%w`) et contexte
(PID, étape).

---

## 29. DNS lookups sans timeout

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** `net.LookupAddr(host)` bloquait indéfiniment si le DNS
ne répondait pas.

**Correction :** Remplacement par `net.Resolver.LookupAddr(ctx, host)` avec
`context.WithTimeout` de 3 secondes.

---

## 30. Drop silencieux : canal d'alertes TUI plein

**Fichier :** `BlastTui/internal/alerts/alerts.go`

**Problème :** Quand le canal TUI était plein, la notification était ignorée
sans aucune trace.

**Correction :** Ajout d'un log `Warn` via zerolog quand le canal droppe
un message.

---

## 31. Panic viewport : `GotoBottom` sur hauteur négative

**Fichier :** `BlastTui/internal/tui/components/logs.go`

**Problème :** Quand le terminal était trop petit ou que `WindowSizeMsg`
arrivait tard, la viewport était créée avec une hauteur négative
(`msg.Height - 8`), et `GotoBottom()` paniquait sur `slice bounds out of range`.

**Correction :** Utilisation de `max(1, msg.Width-4)` et `max(1, msg.Height-8)`
pour garantir des dimensions ≥ 1. Guarde supplémentaire
`l.viewport.Height > 0` avant `GotoBottom()`.

---

## 32. Split vertical rend le reste de l'écran inaccessible

**Fichier :** `BlastTui/internal/tui/model.go` — `renderSplitView()`

**Problème :** La fonction utilisait `lipgloss.JoinHorizontal` + `Width()` pour
assembler les deux panneaux. Les styles de bordure (`PanelBorder`) ajoutaient
4 chars de largeur non comptabilisés, ce qui faisait dépasser la largeur totale
du terminal. Le contenu de droite (agent) repoussait la ligne et rendait la
partie gauche invisible ou tronquée par le terminal.

**Correction :** Remplacement par une jointure ligne par ligne avec troncature
explicite à `leftWidth`/`rightWidth`. Chaque ligne est coupée à la largeur
allouée avant assemblage, garantissant que la sortie ne dépasse jamais la
largeur du terminal. Passage du `WindowSizeMsg` au panneau agent avant render
pour qu'il s'auto-dimensionne correctement.
