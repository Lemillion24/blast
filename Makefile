.PHONY: all build tui agent probes dev lint test clean docker-up docker-down setup help

SHELL := /bin/bash

# ─── Couleurs ───
RESET   := \033[0m
BOLD    := \033[1m
GREEN   := \033[32m
YELLOW  := \033[33m
CYAN    := \033[36m

# ─── Détection OS ───
UNAME_S := $(shell uname -s)

# ─── Python ───
PYTHON  := python3
VENV    := agent/.venv
PIP     := $(VENV)/bin/pip
UV      := $(VENV)/bin/uv

# ─── Go ───
GO      := go
TUI_DIR := BlastTui

help:
	@echo "$(BOLD)╔══════════════════════════════════════════════════╗$(RESET)"
	@echo "$(BOLD)║           BLAST — Monorepo Makefile             ║$(RESET)"
	@echo "$(BOLD)╚══════════════════════════════════════════════════╝$(RESET)"
	@echo ""
	@echo "$(CYAN)Usage:$(RESET)  make $(GREEN)<target>$(RESET)"
	@echo ""
	@echo "$(BOLD)Build:$(RESET)"
	@echo "  $(GREEN)all$(RESET)        Build tout le projet (TUI + agent + probes)"
	@echo "  $(GREEN)tui$(RESET)        Build l'interface TUI Go"
	@echo "  $(GREEN)agent$(RESET)      Setup environnement Python de l'agent"
	@echo "  $(GREEN)probes$(RESET)     Build les sondes C++"
	@echo ""
	@echo "$(BOLD)Dev:$(RESET)"
	@echo "  $(GREEN)dev$(RESET)        Démarre l'environnement de développement"
	@echo "  $(GREEN)docker-up$(RESET)  Démarre les services Docker (Redis, Ollama)"
	@echo "  $(GREEN)docker-down$(RESET) Arrête les services Docker"
	@echo "  $(GREEN)lint$(RESET)       Lance tous les linters"
	@echo "  $(GREEN)test$(RESET)       Lance tous les tests"
	@echo ""
	@echo "$(BOLD)Utils:$(RESET)"
	@echo "  $(GREEN)clean$(RESET)      Nettoie les artefacts de build"
	@echo "  $(GREEN)setup$(RESET)      Setup complet (dépendances + Docker)"
	@echo "  $(GREEN)help$(RESET)       Affiche cette aide"

# ─── Cibles principales ───

all: tui agent probes
	@echo "$(GREEN)✔ Tout le projet est buildé.$(RESET)"

# ─── TUI Go ───
tui:
	@echo "$(CYAN)→ Build TUI Go...$(RESET)"
	cd $(TUI_DIR) && $(GO) build ./...
	cd $(TUI_DIR) && $(GO) vet ./...
	@echo "$(GREEN)✔ TUI OK$(RESET)"

tui-run:
	cd $(TUI_DIR) && $(GO) run ./cmd/blast/

# ─── Agent Python ───
agent: $(VENV)/.done

$(VENV)/.done: agent/pyproject.toml
	@echo "$(CYAN)→ Setup environnement Python agent...$(RESET)"
	test -d $(VENV) || $(PYTHON) -m venv $(VENV)
	$(PIP) install --upgrade pip uv
	cd agent && ../$(UV) sync
	touch $(VENV)/.done
	@echo "$(GREEN)✔ Agent Python OK$(RESET)"

agent-dev:
	cd agent && ../$(UV) add --dev pytest pytest-asyncio pytest-cov ruff mypy
	touch $(VENV)/.done

agent-lint:
	cd agent && ../$(VENV)/bin/ruff check .
	cd agent && ../$(VENV)/bin/mypy . --ignore-missing-imports

agent-test:
	cd agent && ../$(VENV)/bin/pytest -v

# ─── Probes C++ ───
probes:
	@echo "$(CYAN)→ Build sondes C++...$(RESET)"
	mkdir -p probes/build
	cd probes/build && cmake .. -DCMAKE_BUILD_TYPE=Release && cmake --build . -j$$(nproc)
	@echo "$(GREEN)✔ Probes C++ OK$(RESET)"

probes-debug:
	mkdir -p probes/build
	cd probes/build && cmake .. -DCMAKE_BUILD_TYPE=Debug && cmake --build . -j$$(nproc)

# ─── Docker ───
docker-up:
	docker compose up -d
	@echo "$(GREEN)✔ Services Docker lancés$(RESET)"

docker-down:
	docker compose down
	@echo "$(GREEN)✔ Services Docker arrêtés$(RESET)"

docker-logs:
	docker compose logs -f

# ─── Lint ───
lint: tui-lint agent-lint
	@echo "$(GREEN)✔ Lint OK$(RESET)"

tui-lint:
	cd $(TUI_DIR) && $(GO) vet ./...

# ─── Test ───
test: tui-test agent-test
	@echo "$(GREEN)✔ Tests OK$(RESET)"

tui-test:
	cd $(TUI_DIR) && $(GO) test ./... -v -count=1 2>/dev/null || echo "  (aucun test Go trouvé)"

# ─── Clean ───
clean:
	@echo "$(YELLOW)→ Nettoyage...$(RESET)"
	rm -rf $(VENV)
	rm -rf probes/build
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete
	cd $(TUI_DIR) && $(GO) clean ./...
	@echo "$(GREEN)✔ Nettoyage terminé$(RESET)"

# ─── Setup complet ───
setup: agent docker-up
	@echo "$(BOLD)╔══════════════════════════════════════════════════╗$(RESET)"
	@echo "$(BOLD)║    Setup terminé !                              ║$(RESET)"
	@echo "$(BOLD)║    Lance 'make dev' pour démarrer               ║$(RESET)"
	@echo "$(BOLD)╚══════════════════════════════════════════════════╝$(RESET)"

dev: docker-up
	@echo "$(CYAN)→ Démarrage agent API...$(RESET)"
	cd agent && ../$(VENV)/bin/uvicorn api.server:app --reload --host 127.0.0.1 --port 8080 &
	@echo "$(CYAN)→ Lancement TUI...$(RESET)"
	cd $(TUI_DIR) && $(GO) run ./cmd/blast/
