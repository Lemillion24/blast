# Évaluation académique — Projet BLAST

Date : 13 août 2026
Version évaluée : `v0.1.0` (`89148bf`) + correctifs de scan (`441b216`)

## Méthode

Évaluation par 4 agents `.opencode` (security, reviewer, architect, product-manager)
sur le code réel, avec exécution des tests (`go test -race`, `go vet`, `golangci-lint`,
`pytest`, fuzzing). Chaque critère du référentiel académique est jugé :

- ✅ CONFORME — exigence démontrée par le code et les tests
- ⚠️ PARTIEL — exigence partiellement remplie, lacune identifiée
- ❌ NON CONFORME — exigence absente

## Grille critère par critère

| # | Critère du référentiel | Verdict | Note | Preuves |
|---|------------------------|---------|------|---------|
| 1 | Qualité & efficacité | ✅ CONFORME | 4.5/5 | Approche méthodique : `P0_PLAN.md` (critères Go/No-Go), `SECURITY_AUDIT_REPORT.md` (CVSS/CWE), ADR-001 (`.opencode/`), adr-003/004 tracées (`docs/adr/001-tui-architecture.md`, `002-circuit-breaker.md`). Code structuré par domaine (`internal/{security,monitor,forensic,correlation,agentapi,tui}`) |
| 2 | Fiabilité & résilience | ✅ CONFORME | 4.5/5 | `pidfd` anti PID-reuse (`internal/monitor/process_control_linux.go:12-38`), circuit breaker + file bornée (`internal/agentapi/breaker.go:56-77,161-173`), anti-ReDoS `safeCompileRegex` (`internal/security/security.go:101-158`), `maxWalkFiles=10000` (security.go:74), échec-sûr `Refuse unsafe process control without pidfd` (process_control_linux.go:20) |
| 3 | CIA des données (confidentialité/intégrité/disponibilité) | ⚠️ PARTIEL | 4/5 | Auth API constant-time + lockout brute-force (`agent/api/security.py:272-320`, `agent/api/routes.py:67-96`), TLS min 1.2, perms 0600 (rules), WAL SQLite, rate limiting par IP/clé (`routes.py:28-34`), audit JSON rotatif (`security.py:70-133`). Lacune : pas de signature des règles YARA/config |
| 4 | Test & validation | ⚠️ PARTIEL | 3.5/5 | 127 tests Go + 63 pytest, `-race -count=3`, fuzzing (`FuzzYaraPath`, `FuzzConfigLoad`), chaos tests breaker, gates coverage 62.4% panels / 91.7% router / 60% Python (`ci.yml:30-39`). Lacune : pas de SAST/gitleaks/govulncheck automatisé dans `ci.yml` |
| 5 | Pertinence & problèmes complexes | ✅ CONFORME | 4/5 | Chaîne réelle collecte→détection YARA+comportementale→forensic STIX 2.1→corrélation→agent IA multi-LLM (5 sub-agents avec heuristiques locales + enrichissement LLM) |
| 6 | Innovation / proactivité (IA) | ⚠️ PARTIEL | 4/5 | Multi-LLM interchangeables (openai/claude/ollama/openrouter), pidfd, fuzzing, anti-TOCTOU par `/proc/self/fd/3`, STIX 2.1, 5 sub-agents spécialisés. Limitations : pas de vrai ML (heuristiques + LLM), pas de captures paquets kernel |
| 7 | Robustesse / continuité d'activité | ✅ CONFORME | 4/5 | Daemon systemd durci (NoNewPrivileges, capabilities réduites), PID file `O_EXCL`, récupération du circuit breaker (half-open), queue bornée anti-bourrage mémoire (`breaker.go:71,159-173`) |
| 8 | Progression mesurable | ✅ CONFORME | 4/5 | Gates CI chiffrées (coverage panels/router/Python), `/metrics` Prometheus, score sécurité /10 (`SECURITY_AUDIT_REPORT.md`), 5 correctifs P0 + 2 MAJ tracés dans les commits, fuzz tests reproductibles (seed corpus) |

## Objectifs académiques

| Objectif | Verdict | Constat |
|----------|---------|---------|
| 1. Infrastructure / réseaux | ⚠️ PARTIEL | Scan passif `/proc`, `/metrics`, collecte concentrateur. Absence de sondes passives distribuées (probes C++ placeholder, `Makefile:93`) et de capture paquets kernel |
| 2. Applications | ✅ CONFORME | Détection comportementale + YARA (225 règles), STIX 2.1, forensic HTML/SQLite, alertes corrélées |
| 3. Données | ✅ CONFORME | WAL, signature alertes STIX, exposition minimale (audit JSON, rotation) |
| 4. Utilisateurs | ⚠️ PARTIEL | **Brique ajoutée** : consentement télémétrie au premier lancement du TUI (avis daté + empreinte, `internal/consent/consent.go`, écran `renderConsentScreen`, refus = `q`). Reste hors périmètre : session TUI authentifiée, sensibilisation phish continue |

## Points forts à défendre en soutenance

1. **Gestion des risques de bout en bout** : audit `SECURITY_AUDIT_REPORT.md` → correctifs P0 (CRIT-01/02/03, MAJ-01/02) → tests → fuzz → ADR. Processus professionnel complet (exigence explicite du référentiel).
2. **Durcissement défensif réel** : pidfd Linux (attaque PID-reuse), containment YARA (violation du modules/scan roots), circuit breaker réseau, anti-ReDoS, lockout brute-force.
3. **Multi-fournisseurs IA** : architecture provider-agnostic (4 clients LLM) avec fallback automatique.
4. **Progression quantifiée par des gates CI chiffrées** et un score sécurité maintenu.

## Lacunes identifiées (à combler ou assumer)

1. ✅ **Prompt injection LLM (CRIT-03)** — corrigé : séparation stricte des canaux
   (`build_security_prompts`, `agent/llm/base.py`) — la mission de l'opérateur est dans le
   *system prompt* (canal de confiance), la télémétrie est isolée dans `telemetrie_non_fiable`
   ; JSON mode forcé (OpenAI `response_format`, Ollama `format=json`, OpenRouter
   `response_format`) ; allowlist des clés de réponse (`threat_level/confidence/reasoning/
   suggested_action`) dans `_parse_analysis` (`agent/orchestrator/task_router.py`). Tests
   ajoutés (68 pytest verts, mypy/ruff verts).
2. ⚠️ **Objectif "Utilisateurs" (obj. 4)** : la brique consentement (premier lancement)
   couvre l'information/le consentement ; une session TUI authentifiée et une sensibilisation
   proactive (campagnes de phishing simulées) restent hors v1 et doivent être assumées en
   soutenance.
3. ⚠️ **CI** : `ci.yml` n'exécute pas de SAST (Semgrep/CodeQL), ni secrets scan (gitleaks), ni `govulncheck`.
4. ⚠️ **Probes C++** : annoncées mais absentes (`Makefile:93`), capture réseau passive uniquement.

## Verdict global

**~8/10** en l'état — projet solide sur la gestion des risques, l'IA multi-fournisseurs
et la résilience, prompt injection corrigé (séparation de canaux + JSON mode + allowlist),
consentement utilisateur ajouté (premier lancement TUI) ; ~**8.5/10** en documentant/supprimant
les annonces non câblées (probes C++, capture réseau) et en assumant l'absence de session TUI
authentifiée.