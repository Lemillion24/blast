#!/usr/bin/env bash
set -euo pipefail

# ─── BLAST — Launch Agent + TUI ───
# Usage: ./scripts/dev.sh
# Démarre l'agent IA et l'interface TUI en parallèle.

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$SCRIPT_DIR"

cleanup() {
    echo ""
    echo "⏹  Arrêt des services..."
    [ -n "${AGENT_PID:-}" ] && kill "$AGENT_PID" 2>/dev/null
    exit 0
}
trap cleanup SIGINT SIGTERM

echo "╔══════════════════════════════════════════════╗"
echo "║         BLAST — Agent + TUI                 ║"
echo "╚══════════════════════════════════════════════╝"

# ─── 1. Agent IA ───
echo ""
echo "🚀 Démarrage de l'agent IA..."
source agent/.venv/bin/activate
PYTHONPATH="$SCRIPT_DIR" python3 -m uvicorn agent.api.server:app \
    --host "${BLAST_HOST:-127.0.0.1}" \
    --port "${BLAST_PORT:-8080}" \
    --log-level "${BLAST_LOG_LEVEL:-info}" &
AGENT_PID=$!

# Attendre que l'agent soit prêt
echo "⏳ Attente de l'agent..."
for i in $(seq 1 10); do
    if curl -sf http://127.0.0.1:${BLAST_PORT:-8080}/api/v1/health >/dev/null 2>&1; then
        echo "✅ Agent IA prêt sur http://127.0.0.1:${BLAST_PORT:-8080}"
        break
    fi
    sleep 1
done

# ─── 2. TUI ───
echo ""
echo "🖥  Lancement du TUI..."
cd BlastTui
go run ./cmd/blast/
cd "$SCRIPT_DIR"

cleanup
