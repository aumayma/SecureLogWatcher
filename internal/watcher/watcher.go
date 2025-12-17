package watcher

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// LogEvent représente un événement de log
type LogEvent struct {
	FilePath   string
	Line       string
	LineNumber int
	Timestamp  time.Time
}

// Watcher surveille les fichiers logs
type Watcher struct {
	paths       []string
	fsWatcher   *fsnotify.Watcher
	events      chan LogEvent
	errors      chan error
	fileOffsets map[string]int64
	mu          sync.RWMutex
	ctx         context.Context
	cancel      context.CancelFunc
}

// NewWatcher crée un nouveau watcher
func NewWatcher(paths []string) (*Watcher, error) {
	fsWatcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("failed to create fs watcher: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	w := &Watcher{
		paths:       paths,
		fsWatcher:   fsWatcher,
		events:      make(chan LogEvent, 1000),
		errors:      make(chan error, 100),
		fileOffsets: make(map[string]int64),
		ctx:         ctx,
		cancel:      cancel,
	}

	return w, nil
}

// Start démarre la surveillance
func (w *Watcher) Start() error {
	// Ajouter tous les chemins à surveiller
	for _, path := range w.paths {
		// Gérer les wildcards et patterns
		matches, err := filepath.Glob(path)
		if err != nil {
			return fmt.Errorf("invalid path pattern %s: %w", path, err)
		}

		if len(matches) == 0 {
			// Si le fichier n'existe pas encore, surveiller le répertoire
			dir := filepath.Dir(path)
			if err := w.fsWatcher.Add(dir); err != nil {
				log.Printf("Warning: cannot watch directory %s: %v", dir, err)
			}
			continue
		}

		for _, match := range matches {
			// Lire le fichier existant depuis le début
			if err := w.tailFile(match); err != nil {
				log.Printf("Error tailing file %s: %v", match, err)
			}

			// Ajouter à la surveillance
			if err := w.fsWatcher.Add(match); err != nil {
				return fmt.Errorf("failed to watch %s: %w", match, err)
			}

			log.Printf("Watching: %s", match)
		}
	}

	// Goroutine pour gérer les événements filesystem
	go w.handleFsEvents()

	return nil
}

// handleFsEvents gère les événements du filesystem
func (w *Watcher) handleFsEvents() {
	for {
		select {
		case <-w.ctx.Done():
			return

		case event, ok := <-w.fsWatcher.Events:
			if !ok {
				return
			}

			switch {
			case event.Op&fsnotify.Write == fsnotify.Write:
				// Fichier modifié - lire les nouvelles lignes
				if err := w.tailFile(event.Name); err != nil {
					w.errors <- fmt.Errorf("error tailing %s: %w", event.Name, err)
				}

			case event.Op&fsnotify.Create == fsnotify.Create:
				// Nouveau fichier créé
				log.Printf("New file detected: %s", event.Name)
				
				// Vérifier si ce fichier correspond à nos patterns
				for _, pattern := range w.paths {
					matched, _ := filepath.Match(filepath.Base(pattern), filepath.Base(event.Name))
					if matched {
						// Commencer à le surveiller
						if err := w.fsWatcher.Add(event.Name); err != nil {
							w.errors <- fmt.Errorf("failed to watch new file %s: %w", event.Name, err)
						} else {
							// Lire depuis le début
							w.mu.Lock()
							w.fileOffsets[event.Name] = 0
							w.mu.Unlock()
							
							if err := w.tailFile(event.Name); err != nil {
								w.errors <- fmt.Errorf("error reading new file %s: %w", event.Name, err)
							}
						}
						break
					}
				}

			case event.Op&fsnotify.Remove == fsnotify.Remove:
				log.Printf("File removed: %s", event.Name)
				w.mu.Lock()
				delete(w.fileOffsets, event.Name)
				w.mu.Unlock()

			case event.Op&fsnotify.Rename == fsnotify.Rename:
				log.Printf("File renamed: %s", event.Name)
				w.mu.Lock()
				delete(w.fileOffsets, event.Name)
				w.mu.Unlock()
			}

		case err, ok := <-w.fsWatcher.Errors:
			if !ok {
				return
			}
			w.errors <- fmt.Errorf("fs watcher error: %w", err)
		}
	}
}

// tailFile lit les nouvelles lignes d'un fichier
func (w *Watcher) tailFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	// Obtenir l'offset actuel
	w.mu.RLock()
	offset := w.fileOffsets[path]
	w.mu.RUnlock()

	// Se positionner à l'offset
	if _, err := file.Seek(offset, 0); err != nil {
		return err
	}

	// Lire ligne par ligne
	scanner := bufio.NewScanner(file)
	lineNumber := int(offset) // Approximatif - juste pour avoir un numéro

	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()

		select {
		case <-w.ctx.Done():
			return nil
		case w.events <- LogEvent{
			FilePath:   path,
			Line:       line,
			LineNumber: lineNumber,
			Timestamp:  time.Now(),
		}:
		default:
			// Channel plein - log warning
			log.Printf("Warning: event channel full, dropping event from %s", path)
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	// Mettre à jour l'offset
	newOffset, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}

	w.mu.Lock()
	w.fileOffsets[path] = newOffset
	w.mu.Unlock()

	return nil
}

// Events retourne le channel d'événements
func (w *Watcher) Events() <-chan LogEvent {
	return w.events
}

// Errors retourne le channel d'erreurs
func (w *Watcher) Errors() <-chan error {
	return w.errors
}

// Stop arrête la surveillance
func (w *Watcher) Stop() error {
	w.cancel()
	close(w.events)
	close(w.errors)
	return w.fsWatcher.Close()
}

// WatchedFiles retourne la liste des fichiers surveillés
func (w *Watcher) WatchedFiles() []string {
	w.mu.RLock()
	defer w.mu.RUnlock()

	files := make([]string, 0, len(w.fileOffsets))
	for file := range w.fileOffsets {
		files = append(files, file)
	}
	return files
}