.PHONY: all tui tui-run tui-lint tui-test agent agent-dev agent-lint agent-test \
	probes probes-debug dev lint test clean docker-up docker-down docker-logs setup help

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
UV      ?= uv

# ─── Go ───
GO      := go
TUI_DIR := BlastTui
VERSION ?= dev
GO_LDFLAGS := -X main.version=$(VERSION)

help:
	@echo "$(BOLD)╔══════════════════════════════════════════════════╗$(RESET)"
	@echo "$(BOLD)║           BLAST — Monorepo Makefile             ║$(RESET)"
	@echo "$(BOLD)╚══════════════════════════════════════════════════╝$(RESET)"
	@echo ""
	@echo "$(CYAN)Usage:$(RESET)  make $(GREEN)<target>$(RESET)"
	@echo ""
	@echo "$(BOLD)Build:$(RESET)"
	@echo "  $(GREEN)all$(RESET)        Build les composants disponibles (TUI + agent)"
	@echo "  $(GREEN)tui$(RESET)        Build l'interface TUI Go"
	@echo "  $(GREEN)agent$(RESET)      Setup environnement Python de l'agent"
	@echo "  $(GREEN)probes$(RESET)     Build les sondes C++ (quand leur CMakeLists existe)"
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

all: tui agent
	@echo "$(GREEN)✔ Tout le projet est buildé.$(RESET)"

# ─── TUI Go ───
tui:
	@echo "$(CYAN)→ Build TUI Go...$(RESET)"
	cd $(TUI_DIR) && $(GO) build -trimpath -ldflags "$(GO_LDFLAGS)" -o blast ./cmd/blast/
	cd $(TUI_DIR) && $(GO) vet ./...
	@echo "$(GREEN)✔ TUI OK$(RESET)"

tui-run:
	cd $(TUI_DIR) && $(GO) run ./cmd/blast/

# ─── Agent Python ───
agent: $(VENV)/.done

$(VENV)/.done: agent/pyproject.toml agent/uv.lock
	@echo "$(CYAN)→ Setup environnement Python agent...$(RESET)"
	command -v $(UV) >/dev/null || { echo "uv est requis: https://docs.astral.sh/uv/"; exit 1; }
	cd agent && $(UV) sync --locked
	touch $(VENV)/.done
	@echo "$(GREEN)✔ Agent Python OK$(RESET)"

agent-dev:
	command -v $(UV) >/dev/null || { echo "uv est requis: https://docs.astral.sh/uv/"; exit 1; }
	cd agent && $(UV) sync --locked --extra dev
	touch $(VENV)/.done

agent-lint: agent-dev
	cd agent && ../$(VENV)/bin/ruff format --check .
	cd agent && ../$(VENV)/bin/ruff check .
	cd agent && ../$(VENV)/bin/mypy . --ignore-missing-imports

agent-test: agent-dev
	cd agent && ../$(VENV)/bin/pytest -v

# ─── Probes C++ ───
probes:
	@echo "$(CYAN)→ Build sondes C++...$(RESET)"
	@test -f probes/CMakeLists.txt || { echo "$(YELLOW)Sondes non implémentées: probes/CMakeLists.txt absent.$(RESET)"; exit 2; }
	mkdir -p probes/build
	cd probes/build && cmake .. -DCMAKE_BUILD_TYPE=Release && cmake --build . -j$$(nproc)
	@echo "$(GREEN)✔ Probes C++ OK$(RESET)"

probes-debug:
	@test -f probes/CMakeLists.txt || { echo "$(YELLOW)Sondes non implémentées: probes/CMakeLists.txt absent.$(RESET)"; exit 2; }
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
	@test -z "$$(cd $(TUI_DIR) && gofmt -l .)" || { echo "Des fichiers Go ne sont pas formatés."; exit 1; }
	cd $(TUI_DIR) && $(GO) vet ./...
	@command -v golangci-lint >/dev/null || { echo "golangci-lint v2 est requis pour tui-lint"; exit 1; }
	cd $(TUI_DIR) && golangci-lint run

# ─── Test ───
test: tui-test agent-test
	@echo "$(GREEN)✔ Tests OK$(RESET)"

tui-test:
	cd $(TUI_DIR) && $(GO) test -race ./... -count=1

# ─── Clean ───
clean:
	@echo "$(YELLOW)→ Nettoyage...$(RESET)"
	rm -rf $(VENV) agent/.venv_test dist build
	rm -f $(TUI_DIR)/blast .coverage coverage.xml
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

dev: agent
	@echo "$(CYAN)→ Démarrage agent API...$(RESET)"
	@cd agent && .venv/bin/uvicorn api.server:app --reload --host 127.0.0.1 --port 8080 & \
		agent_pid=$$!; \
		trap 'kill $$agent_pid 2>/dev/null || true' EXIT INT TERM; \
		echo "$(CYAN)→ Lancement TUI...$(RESET)"; \
		cd $(TUI_DIR) && $(GO) run ./cmd/blast/
