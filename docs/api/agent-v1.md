# API Agent BLAST v1

L'agent écoute par défaut sur `http://127.0.0.1:8080`. Toutes les routes sont
préfixées par `/api/v1`. Si `BLAST_API_KEY` est défini, envoyer
`Authorization: Bearer <clé>` sur les routes autres que `health`.

Le corps HTTP est limité à 1 Mio, y compris sans `Content-Length`. Les routes
d'ingestion acceptent 600 requêtes/minute/client ; les routes de contrôle et
d'analyse, 60.

## Santé et état

- `GET /health` → `{"status":"ok","version":"0.1.0"}` ou HTTP 503.
- `GET /status` → état de l'orchestrateur, compteurs et fournisseurs LLM.
- `GET /alerts?limit=20` → alertes enrichies, avec `1 <= limit <= 100`.

## Ingestion

`POST /events/system`

```json
{
  "cpu_percent": 12.5,
  "mem_used_bytes": 1024,
  "mem_total_bytes": 4096,
  "mem_percent": 25,
  "disk_used_bytes": 2048,
  "disk_total_bytes": 8192,
  "disk_percent": 25,
  "top_processes": []
}
```

`POST /events/network`

```json
{
  "connections": [
    {
      "pid": 123,
      "process_name": "curl",
      "local_addr": "127.0.0.1:40000",
      "remote_addr": "127.0.0.1:8080",
      "state": "ESTABLISHED",
      "hostname": "localhost",
      "protocol": "tcp"
    }
  ]
}
```

`POST /events/security`

```json
{
  "alerts": [
    {
      "severity": "high",
      "rule_name": "suspicious_binary",
      "target": "/tmp/sample",
      "detail": "YARA match",
      "source": "yara"
    }
  ]
}
```

`POST /events/forensic` accepte un événement forensic conforme aux modèles
Pydantic de `agent/shared/models/events.py`.

## Analyse LLM

`POST /analyze`

```json
{
  "context": "tui",
  "instruction": "Résume les anomalies importantes.",
  "data": {}
}
```

`instruction` contient entre 1 et 2 000 caractères. `data` doit être un objet
JSON et sa représentation est limitée à 100 000 caractères avant
sanitisation. La réponse est validée avec :

```json
{
  "threat_level": "none|low|medium|high|critical|unknown",
  "confidence": 0.0,
  "reasoning": "texte",
  "suggested_action": "texte",
  "raw_llm_output": "texte",
  "model_used": "provider/model"
}
```

Le client Go refuse les redirections et n'autorise que les destinations
loopback. Pour joindre volontairement un agent distant, ajouter son nom/IP à
`BLAST_AGENT_ALLOWED_HOSTS` (liste séparée par des virgules) et utiliser HTTPS.
