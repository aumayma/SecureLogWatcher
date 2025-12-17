package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	
	"securelogwatcher/internal/alerts"
	"securelogwatcher/internal/notifier"
	"securelogwatcher/internal/scanner"
	"securelogwatcher/internal/watcher"
	"securelogwatcher/pkg/config"
)

func main() {
	// Parse command line flags
	configPath := flag.String("config", "configs/config.yaml", "Path to config file")
	flag.Parse()

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Initialize components
	app := &Application{
		config: cfg,
	}

	if err := app.Initialize(); err != nil {
		log.Fatalf("Failed to initialize application: %v", err)
	}

	// Start application
	if err := app.Start(); err != nil {
		log.Fatalf("Failed to start application: %v", err)
	}

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down...")
	if err := app.Shutdown(); err != nil {
		log.Printf("Error during shutdown: %v", err)
	}
}

// Application représente l'application principale
type Application struct {
	config       *config.Config
	alertManager *alert.Manager
	scanner      *scanner.Scanner
	watcher      *watcher.Watcher
	notifier     notifier.Notifier
	server       *fiber.App
}

// Initialize initialise tous les composants
func (a *Application) Initialize() error {
	log.Println("Initializing SecureLogWatcher...")

	// Alert Manager
	var err error
	a.alertManager, err = alert.NewManager(a.config.Database.Path)
	if err != nil {
		return err
	}
	log.Println("✓ Alert Manager initialized")

	// Scanner
	a.scanner = scanner.NewScanner()
	log.Println("✓ Secret Scanner initialized")

	// Watcher
	a.watcher, err = watcher.NewWatcher(a.config.Watcher.Paths)
	if err != nil {
		return err
	}
	log.Println("✓ Log Watcher initialized")

	// Notifier (if configured)
	if a.config.Slack.Enabled {
		a.notifier = notifier.NewSlackNotifier(
			a.config.Slack.WebhookURL,
			a.config.Slack.Channel,
			"SecureLogWatcher",
		)
		log.Println("✓ Slack Notifier initialized")
	}

	// Setup alert callback
	a.alertManager.OnAlert(func(alert alert.Alert) {
		if a.notifier != nil {
			notifAlert := notifier.Alert{
				ID:            alert.ID,
				Type:          alert.Type,
				RedactedMatch: alert.RedactedMatch,
				FilePath:      alert.FilePath,
				LineNumber:    alert.LineNumber,
				Severity:      alert.Severity,
				Context:       alert.Context,
				Timestamp:     alert.CreatedAt,
			}
			if err := a.notifier.Notify(notifAlert); err != nil {
				log.Printf("Failed to send notification: %v", err)
			} else {
				a.alertManager.MarkNotified(context.Background(), alert.ID)
			}
		}
	})

	// HTTP Server
	a.server = fiber.New(fiber.Config{
		AppName: "SecureLogWatcher v1.0",
	})

	// Middleware
	a.server.Use(recover.New())
	a.server.Use(logger.New())
	a.server.Use(cors.New())

	// Routes
	a.setupRoutes()
	log.Println("✓ HTTP Server initialized")

	return nil
}

// setupRoutes configure les routes de l'API
func (a *Application) setupRoutes() {
	api := a.server.Group("/api/v1")

	// Health check
	api.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"status": "healthy",
			"time":   time.Now(),
		})
	})

	// Alerts endpoints
	api.Get("/alerts", a.handleGetAlerts)
	api.Get("/alerts/stats", a.handleGetStats)
	api.Put("/alerts/:id/status", a.handleUpdateAlertStatus)

	// Watcher info
	api.Get("/watcher/files", a.handleGetWatchedFiles)
}

// handleGetAlerts récupère les alertes
func (a *Application) handleGetAlerts(c *fiber.Ctx) error {
	filters := alert.AlertFilters{
		Severity: c.Query("severity"),
		Status:   c.Query("status"),
		Type:     c.Query("type"),
		Limit:    c.QueryInt("limit", 100),
	}

	// Parse since parameter
	if since := c.Query("since"); since != "" {
		t, err := time.Parse(time.RFC3339, since)
		if err == nil {
			filters.Since = t
		}
	}

	alerts, err := a.alertManager.GetAlerts(c.Context(), filters)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": err.Error(),
		})
	}

	return c.JSON(fiber.Map{
		"alerts": alerts,
		"count":  len(alerts),
	})
}

// handleGetStats récupère les statistiques
func (a *Application) handleGetStats(c *fiber.Ctx) error {
	stats, err := a.alertManager.GetStats(c.Context())
	if err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": err.Error(),
		})
	}

	return c.JSON(stats)
}

// handleUpdateAlertStatus met à jour le statut d'une alerte
func (a *Application) handleUpdateAlertStatus(c *fiber.Ctx) error {
	id := c.Params("id")
	
	var body struct {
		Status string `json:"status"`
	}
	
	if err := c.BodyParser(&body); err != nil {
		return c.Status(400).JSON(fiber.Map{
			"error": "Invalid request body",
		})
	}

	if err := a.alertManager.UpdateStatus(c.Context(), id, body.Status); err != nil {
		return c.Status(500).JSON(fiber.Map{
			"error": err.Error(),
		})
	}

	return c.JSON(fiber.Map{
		"message": "Status updated",
	})
}

// handleGetWatchedFiles retourne les fichiers surveillés
func (a *Application) handleGetWatchedFiles(c *fiber.Ctx) error {
	files := a.watcher.WatchedFiles()
	return c.JSON(fiber.Map{
		"files": files,
		"count": len(files),
	})
}

// Start démarre l'application
func (a *Application) Start() error {
	// Start watcher
	if err := a.watcher.Start(); err != nil {
		return err
	}
	log.Println("✓ Watcher started")

	// Process log events
	go a.processLogEvents()

	// Start HTTP server
	go func() {
		log.Printf("✓ HTTP Server listening on %s", a.config.Server.Address)
		if err := a.server.Listen(a.config.Server.Address); err != nil {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	return nil
}

// processLogEvents traite les événements de logs
func (a *Application) processLogEvents() {
	for {
		select {
		case event, ok := <-a.watcher.Events():
			if !ok {
				return
			}

			// Scanner la ligne
			detections := a.scanner.ScanLine(event.Line, event.LineNumber, event.FilePath)

			// Créer des alertes
			for _, detection := range detections {
				alert := alert.Alert{
					ID:            detection.ID,
					Type:          string(detection.Type),
					Match:         detection.Match,
					RedactedMatch: detection.RedactedMatch,
					LineNumber:    detection.LineNumber,
					FilePath:      detection.FilePath,
					Context:       detection.Context,
					Severity:      detection.Severity,
					Entropy:       detection.Entropy,
				}

				if err := a.alertManager.AddAlert(context.Background(), alert); err != nil {
					log.Printf("Failed to add alert: %v", err)
				}
			}

		case err, ok := <-a.watcher.Errors():
			if !ok {
				return
			}
			log.Printf("Watcher error: %v", err)
		}
	}
}

// Shutdown arrête proprement l'application
func (a *Application) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := a.server.ShutdownWithContext(ctx); err != nil {
		log.Printf("HTTP server shutdown error: %v", err)
	}

	if err := a.watcher.Stop(); err != nil {
		log.Printf("Watcher shutdown error: %v", err)
	}

	if err := a.alertManager.Close(); err != nil {
		log.Printf("Alert manager shutdown error: %v", err)
	}

	log.Println("Shutdown complete")
	return nil
}