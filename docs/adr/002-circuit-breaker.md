# ADR-002 : Circuit Breaker pour Agent IA

## Statut
Accepté

## Contexte
L'agent IA (Python/FastAPI) communique avec le TUI (Go/Bubbletea) via HTTP REST. L'agent peut devenir indisponible (redémarrage, crash, surcharge, réseau). Sans protection, le TUI peut :
- Bloquer sur les appels HTTP bloquants (timeout 10s par défaut)
- Accumuler des goroutines en attente
- Freezer l'interface utilisateur
- Perdre des événements de sécurité (alertes, métriques)

## Décision
Implémenter un **Circuit Breaker** côté Go (TUI) avec la librairie `sony/gobreaker`.

### Paramètres
| Paramètre | Valeur | Justification |
|-----------|--------|---------------|
| FailureThreshold | 5 | Assez tolérant pour les pics transitoires |
| SuccessThreshold | 2 | Nécessite 2 succès consécutifs pour refermer |
| Timeout | 30s | Temps avant tentative half-open |
| QueueSize | 1000 | Tampon local pour stocker les events pendant OPEN |

### Comportement
- **CLOSED** : Appels normaux, compteur d'échecs incrémenté
- **OPEN** : Appels refusés immédiatement, events mis en queue locale (non-bloquant)
- **HALF-OPEN** : jusqu'à `SuccessThreshold` appels de test → succès → CLOSED, échec → OPEN

### API
`BreakerClient` implémente la même interface que `Client` :
- `SendSystemEvent`, `SendNetworkEvent`, `SendSecurityEvent` : **non-bloquants**, queue si OPEN
- `GetAlerts`, `Analyze` : **bloquants avec breaker** (retourne erreur si OPEN)
- `Health` : **bypass breaker** (pour monitoring externe)
- `Execute(fn)` : Exécution générique avec breaker

### Flush automatique
- Worker unique toutes les 250 ms, sans goroutine créée par événement
- Réessaie progressivement la queue en état CLOSED ou HALF-OPEN
- `Close()` s'arrête immédiatement et comptabilise les événements non envoyés

## Conséquences
### Positives
- TUI résilient : ne freeze jamais même si agent down 10min
- Events de sécurité préservés (queue locale)
- Auto-récupération sans intervention
- Métriques observables (QueueLen, BreakerState)

### Négatives
- Complexité ajoutée (gobreaker + queue)
- Latence possible pour GetAlerts/Analyze en HALF-OPEN
- Events rejetés si la queue est pleine ou lors de l'arrêt, observables via `DroppedCount`

## Alternatives considérées
1. **Retry simple avec backoff** : Pas de protection contre cascade failure
2. **Timeout seul** : Ne prévient pas l'accumulation de goroutines
3. **gobreaker sans queue** : Perte d'événements pendant OPEN

## Tests
- `TestBreakerClient_OpenState_QueuesRequests` : Queue remplit en OPEN
- `TestBreakerClient_HalfOpen_AllowsTestRequest` : Transition OPEN→HALF→CLOSED
- `TestBreakerClient_Close_DropsQueue` : arrêt borné et rejets comptabilisés
- `TestBreakerClient_ConcurrentLoad_Chaos` : Charge concurrente avec transitions
- `TestBreakerClient_Health_BypassesBreaker` : Health check ne passe pas par breaker
- `go test -race -count=3` : Tous passent sans race

## Liens
- [ADR-001 : Architecture TUI modulaire](001-tui-architecture.md)
- [AGENT.md](../../AGENT.md)
- `internal/agentapi/breaker.go`
- `internal/agentapi/breaker_test.go`
