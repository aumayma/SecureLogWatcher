package scanner

import (
	"crypto/sha256"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

// SecretType représente le type de secret détecté
type SecretType string

const (
	AWSAccessKey     SecretType = "AWS_ACCESS_KEY"
	AWSSecretKey     SecretType = "AWS_SECRET_KEY"
	JWTToken         SecretType = "JWT_TOKEN"
	GitHubToken      SecretType = "GITHUB_TOKEN"
	PrivateKey       SecretType = "PRIVATE_KEY"
	GenericAPIKey    SecretType = "GENERIC_API_KEY"
	Password         SecretType = "PASSWORD"
	DatabaseURL      SecretType = "DATABASE_URL"
	SlackToken       SecretType = "SLACK_TOKEN"
	HighEntropyString SecretType = "HIGH_ENTROPY_STRING"
)

// Detection représente un secret détecté
type Detection struct {
	ID          string     `json:"id"`
	Type        SecretType `json:"type"`
	Match       string     `json:"match"`
	RedactedMatch string   `json:"redacted_match"`
	LineNumber  int        `json:"line_number"`
	FilePath    string     `json:"file_path"`
	Context     string     `json:"context"`
	Severity    string     `json:"severity"`
	Timestamp   time.Time  `json:"timestamp"`
	Entropy     float64    `json:"entropy,omitempty"`
}

// Pattern représente un pattern de détection
type Pattern struct {
	Name     string
	Type     SecretType
	Regex    *regexp.Regexp
	Severity string
}

// Scanner détecte les secrets dans les logs
type Scanner struct {
	patterns        []Pattern
	entropyThreshold float64
	minLength       int
}

// NewScanner crée un nouveau scanner
func NewScanner() *Scanner {
	return &Scanner{
		patterns:        buildPatterns(),
		entropyThreshold: 4.5, // Shannon entropy threshold
		minLength:       20,
	}
}

// buildPatterns construit la liste des patterns de détection
func buildPatterns() []Pattern {
	return []Pattern{
		{
			Name:     "AWS Access Key",
			Type:     AWSAccessKey,
			Regex:    regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16})`),
			Severity: "CRITICAL",
		},
		{
			Name:     "AWS Secret Key",
			Type:     AWSSecretKey,
			Regex:    regexp.MustCompile(`(?i)aws(.{0,20})?['"][0-9a-zA-Z/+]{40}['"]`),
			Severity: "CRITICAL",
		},
		{
			Name:     "JWT Token",
			Type:     JWTToken,
			Regex:    regexp.MustCompile(`eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*`),
			Severity: "HIGH",
		},
		{
			Name:     "GitHub Token",
			Type:     GitHubToken,
			Regex:    regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{36,255}`),
			Severity: "CRITICAL",
		},
		{
			Name:     "Private Key",
			Type:     PrivateKey,
			Regex:    regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),
			Severity: "CRITICAL",
		},
		{
			Name:     "Slack Token",
			Type:     SlackToken,
			Regex:    regexp.MustCompile(`xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}`),
			Severity: "HIGH",
		},
		{
			Name:     "Generic API Key",
			Type:     GenericAPIKey,
			Regex:    regexp.MustCompile(`(?i)(api[_-]?key|apikey|api[_-]?token)['"\s:=]+([a-zA-Z0-9_\-]{20,})`),
			Severity: "HIGH",
		},
		{
			Name:     "Password in Code",
			Type:     Password,
			Regex:    regexp.MustCompile(`(?i)(password|passwd|pwd)['"\s:=]+['"]{1}[^'"\s]{8,}['"]{1}`),
			Severity: "MEDIUM",
		},
		{
			Name:     "Database Connection String",
			Type:     DatabaseURL,
			Regex:    regexp.MustCompile(`(?i)(postgresql|mysql|mongodb)://[^\s]+:[^\s]+@[^\s]+`),
			Severity: "CRITICAL",
		},
	}
}

// ScanLine analyse une ligne de log
func (s *Scanner) ScanLine(line string, lineNumber int, filePath string) []Detection {
	var detections []Detection

	// 1. Scan avec patterns
	for _, pattern := range s.patterns {
		matches := pattern.Regex.FindAllString(line, -1)
		for _, match := range matches {
			detection := Detection{
				ID:            generateID(match, filePath, lineNumber),
				Type:          pattern.Type,
				Match:         match,
				RedactedMatch: redact(match),
				LineNumber:    lineNumber,
				FilePath:      filePath,
				Context:       truncateContext(line, 100),
				Severity:      pattern.Severity,
				Timestamp:     time.Now(),
			}
			detections = append(detections, detection)
		}
	}

	// 2. Détection par entropie (strings aléatoires)
	if len(detections) == 0 {
		highEntropyStrings := s.findHighEntropyStrings(line)
		for _, str := range highEntropyStrings {
			entropy := calculateEntropy(str)
			detection := Detection{
				ID:            generateID(str, filePath, lineNumber),
				Type:          HighEntropyString,
				Match:         str,
				RedactedMatch: redact(str),
				LineNumber:    lineNumber,
				FilePath:      filePath,
				Context:       truncateContext(line, 100),
				Severity:      "MEDIUM",
				Timestamp:     time.Now(),
				Entropy:       entropy,
			}
			detections = append(detections, detection)
		}
	}

	return detections
}

// findHighEntropyStrings trouve les strings avec haute entropie
func (s *Scanner) findHighEntropyStrings(line string) []string {
	words := strings.Fields(line)
	var highEntropyStrings []string

	for _, word := range words {
		// Nettoyer la ponctuation
		cleaned := strings.Trim(word, `"'()[]{}:,;`)
		
		if len(cleaned) >= s.minLength {
			entropy := calculateEntropy(cleaned)
			if entropy >= s.entropyThreshold {
				// Vérifier que ce n'est pas juste un timestamp ou un nombre
				if !isNumericOrTimestamp(cleaned) {
					highEntropyStrings = append(highEntropyStrings, cleaned)
				}
			}
		}
	}

	return highEntropyStrings
}

// calculateEntropy calcule l'entropie de Shannon d'une string
func calculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	freq := make(map[rune]int)
	for _, c := range s {
		freq[c]++
	}

	var entropy float64
	length := float64(len(s))

	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}

	return entropy
}

// isNumericOrTimestamp vérifie si une string est purement numérique
func isNumericOrTimestamp(s string) bool {
	numericChars := 0
	for _, c := range s {
		if c >= '0' && c <= '9' || c == '-' || c == ':' || c == '.' {
			numericChars++
		}
	}
	return float64(numericChars)/float64(len(s)) > 0.8
}

// redact masque partiellement un secret
func redact(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}

// truncateContext tronque le contexte pour l'affichage
func truncateContext(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// generateID génère un ID unique pour une détection
func generateID(match, filePath string, lineNumber int) string {
	data := fmt.Sprintf("%s:%s:%d", match, filePath, lineNumber)
	hash := sha256.Sum256([]byte(data))
	return fmt.Sprintf("%x", hash[:8])
}