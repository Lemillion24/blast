# Security Fix Plan — BLAST Project

> **Généré par** : Planner (après 3 tours de réflexion)  
> **Date** : 2026-07-10  
> **Statut** : **APPROUVÉ — Exécution immédiate**

---

## 1. 🎯 Stratégie Choisie : "Fix P0 Now, P3 Continues in Parallel"

> **Décision après 3 tours de réflexion** : **Corriger les 3 Critiques + 2 Majeures P0 MAINTENANT** (blocage 3-5 jours), **continuer P3 en parallèle** (Daemon/Exports), release v0.1.0 avec corrections intégrées.

---

### 🔄 Tour 1 — Stratégie Globale

| Option | Analyse | Décision |
|--------|---------|----------|
| **A. Tout corriger maintenant** (3-5 sem) | Bloque P3, risque retard release, fatigue équipe | ❌ |
| **B. Continuer P3, corriger plus tard** | Risque prod inacceptable (CRIT-01/02/03 exploitables) | ❌ |
| **C. P0 Now + P3 Parallel** | Corrige surface d'attaque critique, P3 avance (Daemon/Exports indépendants), release propre | ✅ **CHOISIE** |
| **D. P0 Only puis Release** | Laisse MAJ-01/02 (PID reuse, TOCTOU) en prod | ❌ |

**Justification** : Les 3 Critiques sont **exploitables à distance** (Command Injection, SSRF, LLM Injection). Les 2 Majeures P0 (PID Reuse, TOCTOU Config) sont des **élévations de privilèges locales**. Le reste (DAEMON, Exports HTML) peut avancer en parallèle car **indépendant du code vulnérable**.

---

### 🔄 Tour 2 — Architecture des Fixes

| Fix | Branche | Dépendances | Tests Requis |
|-----|---------|-------------|--------------|
| **CRIT-01** YARA Command Injection | `fix/crit-01-yara-injection` | Aucune | Fuzzing paths, race detector |
| **CRIT-02** SSRF Agent Client | `fix/crit-02-ssrf-client` | Aucune | SSRF tests, redirect tests |
| **CRIT-03** LLM Prompt Injection | `fix/crit-03-llm-injection` | Aucune | Prompt injection tests, JSON schema validation |
| **MAJ-01** PID Reuse Race | `fix/maj-01-pid-reuse` | CRIT-01 (kill path) | Concurrency tests, starttime check |
| **MAJ-02** TOCTOU Config Reload | `fix/maj-02-toctou-config` | Aucune | Race detector, config fuzzing |

**Branching Strategy** :
```
main
  └── fix/security-p0-criticals (merge squash après review)
       ├── fix/crit-01-yara-injection
       ├── fix/crit-02-ssrf-client
       ├── fix/crit-03-llm-injection
       ├── fix/maj-01-pid-reuse
       └── fix/maj-02-toctou-config
```
Puis rebase `feature/p3-daemon-exports` sur `main` mis à jour.

---

### 🔄 Tour 3 — Validation & Release

**Critères Go/No-Go par Fix** :
| Fix | Go Criteria |
|-----|-------------|
| CRIT-01 | `go test -race -fuzz=FuzzYaraPath -fuzztime=30s` passe, 0 crash |
| CRIT-02 | SSRF tests passent, redirects bloqués, `baseURL` allowlist |
| CRIT-03 | Prompt injection tests passent, JSON schema enforced |
| MAJ-01 | Race detector clean, 1000 concurrent kill/suspend OK |
| MAJ-02 | Config fuzzing passe, TOCTOU race detector clean |

**Release v0.1.0 Go Criteria** :
- ✅ Tous P0 fixes merged + tests passent (3 runs race detector)
- ✅ `go test -race ./...` clean
- ✅ `go vet ./...` clean
- ✅ `golangci-lint` / `govulncheck` / `govet` clean
- ✅ Security tests suite passe (bandit Python, govulncheck)
- ✅ Coverage > 70% sur code modifié

---

## 2. 📋 Plan d'Action Détaillé (P0 → P3)

### Phase 1 — P0 Criticals (Jours 1-3) ⚡ **EN COURS**

| ID | Titre | Fichier(s) | Est. | Builder | Status |
|----|-------|------------|------|---------|--------|
| **CRIT-01** | Command Injection YARA | `yara_scanner.go:139-148` | 4h | Builder 1 | 🔄 **TODO** |
| **CRIT-02** | SSRF Agent Client | `client.go:26-42`, `agentapi/client.go` | 3h | Builder 2 | 🔄 **TODO** |
| **CRIT-03** | LLM Prompt Injection | `agent/api/routes.py:132-169`, `orchestrator/task_router.py` | 4h | Builder 3 | 🔄 **TODO** |
| **MAJ-01** | PID Reuse Race | `monitor.go:146-175` | 3h | Builder 1 | 🔄 **TODO** |
| **MAJ-02** | TOCTOU Config Reload | `config/watcher.go` | 2h | Builder 2 | 🔄 **TODO** |

#### CRIT-01 — Command Injection YARA (`yara_scanner.go`)
```go
// AVANT (VULNÉRABLE)
args = append(args, rules...)  // rules = user-controlled paths
args = append(args, target)    // target = user-controlled
cmd := exec.CommandContext(ctx, "yara", args...)

// APRÈS (SÉCURISÉ)
func (s *YaraScanner) runYara(rules []string, target string) ([]Alert, error) {
    // 1. Valider chaques règles : path absolu, existe, .yar/.yara, dans rulesDir
    for _, r := range rules {
        abs, _ := filepath.Abs(r)
        if !strings.HasPrefix(abs, s.rulesDir) { return nil, ErrPathTraversal }
        if !strings.HasSuffix(r, ".yar") && !strings.HasSuffix(r, ".yara") { return nil, ErrInvalidRule }
    }
    // 2. Valider target
    absTarget, _ := filepath.Abs(target)
    // 3. Binaire yara en chemin absolu (pas de PATH lookup)
    yaraPath, _ := exec.LookPath("yara") // ou config.YaraPath
    // 4. exec.CommandContext avec timeout, SANS shell
    cmd := exec.CommandContext(ctx, yaraPath, args...)
}
```

#### CRIT-02 — SSRF Agent Client (`agentapi/client.go`)
```go
// AVANT (VULNÉRABLE)
tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}

// APRÈS (SÉCURISÉ)
func NewClient(baseURL string) *Client {
    parsed, _ := url.Parse(baseURL)
    // Allowlist: localhost, 127.0.0.1, [::1], ou config.AllowedAgentHosts
    if !isAllowedHost(parsed.Host) {
        return nil, fmt.Errorf("host %s not in allowlist", parsed.Host)
    }
    tr := &http.Transport{
        TLSClientConfig: &tls.Config{
            MinVersion: tls.VersionTLS12,
            InsecureSkipVerify: false, // JAMAIS true en prod
        },
    }
    client := &http.Client{
        Transport: tr,
        Timeout:    10 * time.Second,
        // BLOQUER redirects
        CheckRedirect: func(req *http.Request, via []*http.Request) error {
            return http.ErrUseLastResponse // Bloquer TOUS redirects
        },
    }
}
```

#### CRIT-03 — LLM Prompt Injection (`routes.py`, `task_router.py`)
```python
# AVANT (VULNÉRABLE)
@app.post("/api/v1/analyze")
async def analyze(req: AnalyzeRequest):
    result = await llm.analyze(req.instruction, req.data)

# APRÈS (SÉCURISÉ)
ALLOWED_ACTIONS = {
    "summarize": "Résume l'état système...",
    "report": "Rapport détaillé...",
    "criticals": "Liste points critiques...",
    "logs": "Analyse logs..."
}

@app.post("/api/v1/analyze")
async def analyze(req: AnalyzeRequest):
    # 1. Allowlist actions seulement
    if req.instruction not in ALLOWED_ACTIONS and not is_safe_custom(req.instruction):
        raise HTTPException(400, "Action not allowed")
    # 2. Sanitize contexte (pas de data utilisateur brute dans prompt)
    safe_context = sanitize_context(req.data)
    # 3. JSON mode forcé + schema strict
    result = await llm.analyze_structured(
        instruction=ALLOWED_ACTIONS.get(req.instruction, req.instruction),
        context=safe_context,
        schema=AnalysisSchema  # Pydantic model strict
    )
    return result
```

#### MAJ-01 — PID Reuse Race (`monitor.go`)
```go
func checkProcessSafe(p *process.Process) error {
    pid := p.Pid
    if protectedPIDs[pid] { return ErrProtected }
    name, _ := p.Name()
    if protectedNames[name] { return ErrProtected }
    
    // NOUVEAU : Vérifier starttime pour éviter PID reuse
    createTime, _ := p.CreateTime() // ms since epoch
    if createTime < minAllowedStartTime { // ex: boot time + 1min
        return ErrPIDReuse
    }
    // Double-check: relire /proc/pid/stat après check
    stat2, _ := readStat(pid)
    if stat2.starttime != createTime { return ErrPIDChanged }
    return nil
}
```

#### MAJ-02 — TOCTOU Config Reload (`config/watcher.go`)
```go
func WatchConfig(path string, onChange func(*Config)) (func() error, error) {
    watcher, _ := fsnotify.NewWatcher()
    w := &configWatcher{watcher: watcher, path: path, onChange: onChange}
    
    go func() {
        for {
            select {
            case event := <-watcher.Events:
                if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
                    // DEBOUNCE 200ms
                    time.Sleep(200 * time.Millisecond)
                    // RE-READ + VALIDATE atomiquement
                    cfg, err := LoadConfig(path)
                    if err != nil { log.Error(err); continue }
                    onChange(cfg)
                }
            }
        }
    }()
}
```

---

## 3. 🔄 Intégration avec Plan P3 (Daemon + Exports)

| P3 Task | Dépendance Sécu | Action |
|---------|-----------------|--------|
| **P3-01** Forensic SQLite | ✅ DONE (indépendant) | Continue |
| **P3-02** Migration TUI | ✅ DONE | Continue |
| **P3-03** Export STIX/HTML | CRIT-03 (LLM) | Attendre CRIT-03 fix |
| **P3-04** Export CSV/JSON | ✅ OK | Continue |
| **P3-05** Daemon systemd | MAJ-01 (PID reuse) | Attendre MAJ-01 fix |
| **P3-06** CLI daemon | MAJ-01 | Attendre MAJ-01 |
| **P3-07** Hot-reload daemon | MAJ-02 (TOCTOU) | Attendre MAJ-02 fix |
| **P3-08/09/10** Tests/Release | Tous P0 fixes | Après merge P0 |

**Règle** : Tout code qui touche `KillProcess`, `SuspendProcess`, `WatchConfig` → **bloqué par MAJ-01/MAJ-02**.

---

## 4. 📅 Ordonnancement Exécution (5 Jours)

```
JOUR 1 (Lundi)          JOUR 2 (Mardi)         JOUR 3 (Mercredi)
├─ CRIT-01 (Builder 1)  ├─ CRIT-01 review      ├─ CRIT-01 merge
├─ CRIT-02 (Builder 2)  ├─ CRIT-02 review      ├─ CRIT-02 merge
├─ CRIT-03 (Builder 3)  ├─ CRIT-03 review      ├─ CRIT-03 merge
                          ├─ MAJ-01 start        ├─ MAJ-01 review
                          ├─ MAJ-02 start        ├─ MAJ-02 review/merge

JOUR 4 (Jeudi)          JOUR 5 (Vendredi)
├─ MAJ-01/02 merge      ├─ Merge all to main
├─ Rebase P3 on main    ├─ Full test suite (3x race)
├─ Continue P3-05/06    ├─ Release v0.1.0 tag
└─ Continue P3-03/04    └─ Changelog + Release
```

---

## 5. 🧪 Tests de Non-Régression Requis

| Test | Commande | Critère |
|------|----------|---------|
| Race detector | `go test -race -count=3 ./...` | 0 data races |
| Fuzzing YARA | `go test -fuzz=FuzzYaraPath -fuzztime=60s` | 0 crash |
| Fuzzing Config | `go test -fuzz=FuzzConfigLoad -fuzztime=30s` | 0 crash |
| SSRF Tests | `go test -v ./internal/agentapi/ -run SSRF` | 0 SSRF |
| Prompt Injection | `pytest agent/tests/test_prompt_injection.py` | 0 injection |
| Race Detector | `go test -race -count=10 ./internal/monitor/` | 0 data races |
| Python Security | `bandit -r agent/` | 0 high/medium |

---

## 6. 🌲 Branching Strategy

```
main (protected)
  │
  ├── fix/security-p0-criticals  ← PR unique, squash merge
  │     ├── fix/crit-01-yara-injection
  │     ├── fix/crit-02-ssrf-client
  │     ├── fix/crit-03-llm-injection
  │     ├── fix/maj-01-pid-reuse
  │     └── fix/maj-02-toctou-config
  │
  ├── feature/p3-daemon-exports  (rebaser sur main après merge)
  │     ├── feat/p3-05-daemon
  │     ├── feat/p3-06-cli-daemon
  │     └── feat/p3-07-hot-reload-daemon
  │
  └── release/v0.1.0  ← TAG après merge + tests complets
```

**Règles** :
- Pas de commit direct sur `main`
- PR requis pour `fix/security-p0-criticals` (2 reviewers min)
- `feature/p3-daemon-exports` rebase à CHAQUE merge sur `main`
- Tag `v0.1.0` seulement après **tous** critères Go réunis

---

## 7. ✅ Checklist Exécution (Builder Checklist)

### Jour 1 — Lundi (CRIT-01, CRIT-02, CRIT-03 start)
- [ ] Branches créées depuis `main`
- [ ] CRIT-01 : Path validation + absolute yara path
- [ ] CRIT-02 : Allowlist + redirect block + TLS verify
- [ ] CRIT-03 : Allowlist actions + JSON schema + sanitize
- [ ] Push branches + ouvrir PRs

### Jour 2 — Mardi (Reviews + MAJ-01/02 start)
- [ ] Reviews croisées (2 reviewers/PR)
- [ ] MAJ-01 : starttime check + double-read stat
- [ ] MAJ-02 : Debounce + atomic reload + validate
- [ ] Fuzzing local (30s min par fuzz)

### Jour 3 — Mercredi (Merge P0)
- [ ] Tous tests passent (race detector x3)
- [ ] Merge squash `fix/security-p0-criticals` → `main`
- [ ] Tag `security-p0-fixed`

### Jour 4-5 — Jeudi/Vendredi (P3 Continue + Release)
- [ ] Rebase `feature/p3-daemon-exports` sur `main`
- [ ] Continue Daemon (P3-05/06) + Exports (P3-03/04)
- [ ] Tests complets suite (3 runs race detector)
- [ ] Tag `v0.1.0` + Release notes + Binaires

---

## 8. 📌 Règles pour les Builders

| Règle | Description |
|-------|-------------|
| **R1** | Pas de `exec.Command` avec input utilisateur non validé |
| **R2** | Pas de `http.Client` sans allowlist + redirect block + TLS verify |
| **R3** | Pas de prompt LLM sans allowlist + JSON schema + sanitization |
| **R4** | Pas de `kill/suspend` sans starttime check |
| **R5** | Pas de config reload sans debounce + validate atomique |
| **R6** | Tests race detector obligatoires sur code concurrent |
| **R7** | Fuzzing obligatoire sur parsers (YARA, Config, Network) |

---

## 8. 🚀 Prochaine Action Immédiate

**Builder 1** → Créer branche `fix/crit-01-yara-injection` + implémenter validation paths  
**Builder 2** → Créer branche `fix/crit-02-ssrf-client` + allowlist + redirect block  
**Builder 3** → Créer branche `fix/crit-03-llm-injection` + allowlist + JSON schema  

**Objectif Jour 1 soir** : 3 PRs ouvertes, tests locaux passent.

---

*Plan validé par Planner — Exécution autorisée immédiatement*