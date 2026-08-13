# ADR-001 : Architecture TUI modulaire

## Statut

Accepté

## Contexte

Le modèle Bubble Tea historique regroupait rendu, collecte, alertes, appels HTTP et
routage dans un seul fichier. Cette structure rendait le hot-reload difficile à
tester et augmentait le risque de bloquer la boucle d'interface.

## Décision

- `app/AppModel` ne conserve que l'état UI et les dépendances injectées.
- Chaque écran implémente `panels.PanelModel`.
- Les messages du domaine vivent dans `msg/` et sont distribués par `router/`.
- Les commandes lentes restent des `tea.Cmd` et acceptent des délais bornés.
- La configuration, le scanner, le client agent et le store forensic sont injectés
  au démarrage.
- Le fichier `app/app.go` reste sous 150 lignes ; cycle de vie, effets, rendu et
  mise à jour sont séparés par responsabilité dans le même package.

## Conséquences

Les panneaux sont testables isolément, le modèle racine est lisible et les
collectes réseau/agent ne bloquent plus le thread Bubble Tea. La coordination
transversale (seuils et corrélations) reste centralisée dans `app/effects.go` et
pourra évoluer vers un service de politique sans modifier les panneaux.
