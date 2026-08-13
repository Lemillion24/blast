// Package consent gère le consentement explicite de l'opérateur avant que
// BLAST ne collecte de la télémétrie (processus, connexions, fichiers).
//
// Le consentement est persistant (marqueur signé par version de schéma et
// empreinte de l'avis affiché) : si l'avis change, un nouveau consentement
// est demandé.
package consent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// CurrentSchemaVersion invalide tout consentement écrit par une version
// antérieure du format de marqueur.
const CurrentSchemaVersion = 1

// Notice est l'avis affiché à l'opérateur avant la première collecte.
// Son empreinte est enregistrée dans le marqueur : toute modification du
// texte invalide les consentements existants (pas de "cookie wall" silencieux).
const Notice = `BLAST collecte des données de télémétrie système pour la détection de menaces :

  • processus actifs (nom, PID, relations parent-enfant)
  • connexions réseau observées (relations processus ↔ socket)
  • fichiers scannés par les règles YARA et comportementales
  • événements conservés dans une base locale (forensic)

Ces données restent locales sauf si un agent IA est configuré (agent.url).

En appuyant sur [Entrée], tu consens à cette collecte. Tu peux relire cet
avis à tout moment. Pour refuser, appuie sur [q] pour quitter BLAST.`

// Record est le marqueur de consentement persisté.
type Record struct {
	SchemaVersion int       `json:"schema_version"`
	AcceptedAt    time.Time `json:"accepted_at"`
	NoticeHash    string    `json:"notice_hash"`
}

// noticeHash calcule l'empreinte de l'avis actuel.
func noticeHash() string {
	sum := sha256.Sum256([]byte(Notice))
	return hex.EncodeToString(sum[:])
}

// IsAccepted vérifie si un consentement valide existe. Lorsque le fichier
// est absent, aucun consentement n'a été donné. Un enregistrement de schéma
// ou d'avis obsolète est traité comme un refus (consentement à redemandérer).
func IsAccepted(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("lecture marqueur consentement: %w", err)
	}
	var rec Record
	if err := json.Unmarshal(data, &rec); err != nil {
		return false, fmt.Errorf("marqueur consentement corrompu: %w", err)
	}
	if rec.SchemaVersion != CurrentSchemaVersion || rec.NoticeHash != noticeHash() {
		return false, nil
	}
	return true, nil
}

// MarkAccepted persiste le consentement de manière atomique (écriture dans un
// fichier temporaire puis rename) avec des permissions restreintes.
func MarkAccepted(path string) error {
	rec := Record{
		SchemaVersion: CurrentSchemaVersion,
		AcceptedAt:    time.Now().UTC(),
		NoticeHash:    noticeHash(),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("création répertoire consentement: %w", err)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encodage marqueur consentement: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("écriture marqueur consentement: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("validation marqueur consentement: %w", err)
	}
	return nil
}

// writeRaw est utilisé par les tests pour injecter des marqueurs invalides.
func writeRaw(path string, data string) error {
	return os.WriteFile(path, []byte(data), 0o600)
}
