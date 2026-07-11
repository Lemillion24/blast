# Journal des modifications — Améliorations BLAST

## 1. Fuite mémoire : `lastAlertTime` jamais nettoyée

**Fichier :** `internal/tui/model.go`

**Problème :** La map `lastAlertTime` accumulait les clés d'alertes indéfiniment, consommant
de la mémoire pour chaque alerte unique rencontrée depuis le lancement.

**Solution :** Ajout de la méthode `cleanupAlertCooldown()` qui purge les entrées
expirées (plus vieilles que `alertCooldown = 30s`). Appelée à chaque `TickMsg`
(1 fois par seconde).

```go
func (m *AppModel) cleanupAlertCooldown() {
    now := time.Now()
    for key, last := range m.lastAlertTime {
        if now.Sub(last) >= alertCooldown {
            delete(m.lastAlertTime, key)
        }
    }
}
```

---

## 2. Erreurs muettes : `KillProcess` / `SuspendProcess`

**Fichier :** `internal/monitor/monitor.go`

**Problème :** Les erreurs retournées par `process.NewProcess` et `p.Kill()`/`p.Suspend()`
n'étaient pas wrapées avec contexte, rendant le diagnostic difficile en cas d'échec.

**Solution :** Ajout de `fmt.Errorf` avec wrapping (`%w`) et contexte (PID, étape).

```go
func KillProcess(pid int32) error {
    p, err := process.NewProcess(pid)
    if err != nil {
        return fmt.Errorf("kill process %d: creation: %w", pid, err)
    }
    if err := p.Kill(); err != nil {
        return fmt.Errorf("kill process %d: kill: %w", pid, err)
    }
    return nil
}
```

Même pattern pour `SuspendProcess`.

---

## 3. DNS lookups sans timeout

**Fichier :** `internal/network/network.go`

**Problème :** `net.LookupAddr(host)` pouvait bloquer indéfiniment si le serveur DNS
ne répondait pas, gelant le TUI pendant la résolution.

**Solution :** Remplacement par `net.Resolver.LookupAddr(ctx, host)` avec un
`context.WithTimeout` de 3 secondes.

```go
const dnsLookupTimeout = 3 * time.Second

ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
defer cancel()
r := net.Resolver{}
names, err := r.LookupAddr(ctx, host)
```

Ajout de l'import `context` dans le fichier.

---

## 4. Drop silencieux : canal d'alertes TUI plein

**Fichier :** `internal/alerts/alerts.go`

**Problème :** Quand le canal TUI était plein, la notification était ignorée sans
aucune trace, rendant le diagnostic impossible.

**Solution :** Ajout d'un log `Warn` via zerolog quand le canal droppe un message.

```go
default:
    m.logger.Warn().
        Str("title", title).
        Msg("Canal TUI plein, notification ignorée")
```
