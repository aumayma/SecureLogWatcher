package alert

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Alert représente une alerte
type Alert struct {
	ID            string    `json:"id"`
	Type          string    `json:"type"`
	Match         string    `json:"match"`
	RedactedMatch string    `json:"redacted_match"`
	LineNumber    int       `json:"line_number"`
	FilePath      string    `json:"file_path"`
	Context       string    `json:"context"`
	Severity      string    `json:"severity"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Entropy       float64   `json:"entropy,omitempty"`
	NotifiedAt    *time.Time `json:"notified_at,omitempty"`
}

// Manager gère les alertes
type Manager struct {
	db              *sql.DB
	cache           map[string]*Alert
	cacheMu         sync.RWMutex
	dedupeWindow    time.Duration
	notifyCallbacks []func(Alert)
}

// NewManager crée un nouveau manager
func NewManager(dbPath string) (*Manager, error) {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	m := &Manager{
		db:           db,
		cache:        make(map[string]*Alert),
		dedupeWindow: 5 * time.Minute,
	}

	if err := m.initDB(); err != nil {
		return nil, err
	}

	// Goroutine pour nettoyer le cache
	go m.cleanupCache()

	return m, nil
}

// initDB initialise la base de données
func (m *Manager) initDB() error {
	schema := `
	CREATE TABLE IF NOT EXISTS alerts (
		id TEXT PRIMARY KEY,
		type TEXT NOT NULL,
		match TEXT NOT NULL,
		redacted_match TEXT NOT NULL,
		line_number INTEGER,
		file_path TEXT NOT NULL,
		context TEXT,
		severity TEXT NOT NULL,
		status TEXT DEFAULT 'NEW',
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		entropy REAL,
		notified_at TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);
	CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
	CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
	CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(type);
	`

	_, err := m.db.Exec(schema)
	return err
}

// AddAlert ajoute ou met à jour une alerte
func (m *Manager) AddAlert(ctx context.Context, alert Alert) error {
	// Vérifier le cache pour dédoublonner
	m.cacheMu.RLock()
	existing, exists := m.cache[alert.ID]
	m.cacheMu.RUnlock()

	if exists {
		// Alerte dupliquée dans la fenêtre de déduplication
		age := time.Since(existing.CreatedAt)
		if age < m.dedupeWindow {
			log.Printf("Duplicate alert ignored: %s (age: %s)", alert.ID, age)
			return nil
		}
	}

	// Insérer en base
	query := `
	INSERT INTO alerts (
		id, type, match, redacted_match, line_number, file_path,
		context, severity, status, created_at, updated_at, entropy
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		updated_at = ?,
		status = CASE WHEN status = 'RESOLVED' THEN 'REOPENED' ELSE status END
	`

	now := time.Now()
	_, err := m.db.ExecContext(ctx, query,
		alert.ID, alert.Type, alert.Match, alert.RedactedMatch,
		alert.LineNumber, alert.FilePath, alert.Context,
		alert.Severity, "NEW", now, now, alert.Entropy,
		now,
	)

	if err != nil {
		return fmt.Errorf("failed to insert alert: %w", err)
	}

	// Mettre en cache
	alert.CreatedAt = now
	alert.UpdatedAt = now
	alert.Status = "NEW"

	m.cacheMu.Lock()
	m.cache[alert.ID] = &alert
	m.cacheMu.Unlock()

	// Notifier les callbacks
	for _, callback := range m.notifyCallbacks {
		go callback(alert)
	}

	log.Printf("New alert: %s - %s [%s]", alert.Type, alert.RedactedMatch, alert.Severity)

	return nil
}

// GetAlerts récupère les alertes avec filtres
func (m *Manager) GetAlerts(ctx context.Context, filters AlertFilters) ([]Alert, error) {
	query := `SELECT id, type, match, redacted_match, line_number, file_path,
	          context, severity, status, created_at, updated_at, entropy, notified_at
	          FROM alerts WHERE 1=1`
	args := []interface{}{}

	if filters.Severity != "" {
		query += " AND severity = ?"
		args = append(args, filters.Severity)
	}

	if filters.Status != "" {
		query += " AND status = ?"
		args = append(args, filters.Status)
	}

	if filters.Type != "" {
		query += " AND type = ?"
		args = append(args, filters.Type)
	}

	if !filters.Since.IsZero() {
		query += " AND created_at >= ?"
		args = append(args, filters.Since)
	}

	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, filters.Limit)

	rows, err := m.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []Alert
	for rows.Next() {
		var a Alert
		var notifiedAt sql.NullTime

		err := rows.Scan(
			&a.ID, &a.Type, &a.Match, &a.RedactedMatch,
			&a.LineNumber, &a.FilePath, &a.Context,
			&a.Severity, &a.Status, &a.CreatedAt, &a.UpdatedAt,
			&a.Entropy, &notifiedAt,
		)
		if err != nil {
			return nil, err
		}

		if notifiedAt.Valid {
			a.NotifiedAt = &notifiedAt.Time
		}

		alerts = append(alerts, a)
	}

	return alerts, rows.Err()
}

// AlertFilters définit les filtres de recherche
type AlertFilters struct {
	Severity string
	Status   string
	Type     string
	Since    time.Time
	Limit    int
}

// GetStats retourne les statistiques
func (m *Manager) GetStats(ctx context.Context) (Stats, error) {
	var stats Stats

	// Total
	err := m.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM alerts").Scan(&stats.Total)
	if err != nil {
		return stats, err
	}

	// Par sévérité
	rows, err := m.db.QueryContext(ctx, `
		SELECT severity, COUNT(*) FROM alerts GROUP BY severity
	`)
	if err != nil {
		return stats, err
	}
	defer rows.Close()

	stats.BySeverity = make(map[string]int)
	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return stats, err
		}
		stats.BySeverity[severity] = count
	}

	// Par type
	rows, err = m.db.QueryContext(ctx, `
		SELECT type, COUNT(*) FROM alerts GROUP BY type
	`)
	if err != nil {
		return stats, err
	}
	defer rows.Close()

	stats.ByType = make(map[string]int)
	for rows.Next() {
		var alertType string
		var count int
		if err := rows.Scan(&alertType, &count); err != nil {
			return stats, err
		}
		stats.ByType[alertType] = count
	}

	return stats, nil
}

// Stats représente les statistiques
type Stats struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
	ByType     map[string]int `json:"by_type"`
}

// UpdateStatus met à jour le statut d'une alerte
func (m *Manager) UpdateStatus(ctx context.Context, id, status string) error {
	query := `UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?`
	_, err := m.db.ExecContext(ctx, query, status, time.Now(), id)
	return err
}

// MarkNotified marque une alerte comme notifiée
func (m *Manager) MarkNotified(ctx context.Context, id string) error {
	query := `UPDATE alerts SET notified_at = ? WHERE id = ?`
	_, err := m.db.ExecContext(ctx, query, time.Now(), id)
	return err
}

// OnAlert enregistre un callback pour les nouvelles alertes
func (m *Manager) OnAlert(callback func(Alert)) {
	m.notifyCallbacks = append(m.notifyCallbacks, callback)
}

// cleanupCache nettoie périodiquement le cache
func (m *Manager) cleanupCache() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		m.cacheMu.Lock()
		now := time.Now()
		for id, alert := range m.cache {
			if now.Sub(alert.CreatedAt) > m.dedupeWindow*2 {
				delete(m.cache, id)
			}
		}
		m.cacheMu.Unlock()
	}
}

// Close ferme la connexion à la base
func (m *Manager) Close() error {
	return m.db.Close()
}