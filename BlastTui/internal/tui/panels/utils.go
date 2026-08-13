package panels

// truncate coupe une chaîne à la longueur max en ajoutant "…" si nécessaire.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}
