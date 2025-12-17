package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Notifier interface pour les notifications
type Notifier interface {
	Notify(alert Alert) error
}

// Alert représente une alerte à notifier
type Alert struct {
	ID            string
	Type          string
	RedactedMatch string
	FilePath      string
	LineNumber    int
	Severity      string
	Context       string
	Timestamp     time.Time
}

// SlackNotifier envoie des notifications vers Slack
type SlackNotifier struct {
	webhookURL string
	channel    string
	username   string
	client     *http.Client
}

// NewSlackNotifier crée un nouveau notificateur Slack
func NewSlackNotifier(webhookURL, channel, username string) *SlackNotifier {
	return &SlackNotifier{
		webhookURL: webhookURL,
		channel:    channel,
		username:   username,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// Notify envoie une alerte vers Slack
func (s *SlackNotifier) Notify(alert Alert) error {
	message := s.buildMessage(alert)

	payload, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("failed to marshal slack message: %w", err)
	}

	resp, err := s.client.Post(s.webhookURL, "application/json", bytes.NewBuffer(payload))
	if err != nil {
		return fmt.Errorf("failed to send slack notification: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack API returned status %d", resp.StatusCode)
	}

	return nil
}

// buildMessage construit le message Slack
func (s *SlackNotifier) buildMessage(alert Alert) SlackMessage {
	color := s.getSeverityColor(alert.Severity)
	emoji := s.getSeverityEmoji(alert.Severity)

	return SlackMessage{
		Channel:  s.channel,
		Username: s.username,
		IconEmoji: ":shield:",
		Attachments: []SlackAttachment{
			{
				Color:      color,
				Title:      fmt.Sprintf("%s Secret Detected: %s", emoji, alert.Type),
				Text:       fmt.Sprintf("A potential secret has been detected in your logs"),
				Timestamp:  alert.Timestamp.Unix(),
				Fields: []SlackField{
					{
						Title: "Severity",
						Value: alert.Severity,
						Short: true,
					},
					{
						Title: "Type",
						Value: alert.Type,
						Short: true,
					},
					{
						Title: "File",
						Value: fmt.Sprintf("`%s` (line %d)", alert.FilePath, alert.LineNumber),
						Short: false,
					},
					{
						Title: "Secret (Redacted)",
						Value: fmt.Sprintf("`%s`", alert.RedactedMatch),
						Short: false,
					},
					{
						Title: "Context",
						Value: fmt.Sprintf("```%s```", alert.Context),
						Short: false,
					},
				},
				Footer: "SecureLogWatcher",
				FooterIcon: "https://platform.slack-edge.com/img/default_application_icon.png",
			},
		},
	}
}

// getSeverityColor retourne la couleur selon la sévérité
func (s *SlackNotifier) getSeverityColor(severity string) string {
	colors := map[string]string{
		"CRITICAL": "#FF0000", // Rouge
		"HIGH":     "#FF6B00", // Orange
		"MEDIUM":   "#FFB800", // Jaune
		"LOW":      "#00B8FF", // Bleu
	}

	if color, ok := colors[severity]; ok {
		return color
	}
	return "#808080" // Gris par défaut
}

// getSeverityEmoji retourne l'emoji selon la sévérité
func (s *SlackNotifier) getSeverityEmoji(severity string) string {
	emojis := map[string]string{
		"CRITICAL": "🚨",
		"HIGH":     "⚠️",
		"MEDIUM":   "⚡",
		"LOW":      "ℹ️",
	}

	if emoji, ok := emojis[severity]; ok {
		return emoji
	}
	return "🔔"
}

// SlackMessage représente un message Slack
type SlackMessage struct {
	Channel     string             `json:"channel,omitempty"`
	Username    string             `json:"username,omitempty"`
	IconEmoji   string             `json:"icon_emoji,omitempty"`
	Text        string             `json:"text,omitempty"`
	Attachments []SlackAttachment  `json:"attachments,omitempty"`
}

// SlackAttachment représente une pièce jointe Slack
type SlackAttachment struct {
	Color      string       `json:"color,omitempty"`
	Title      string       `json:"title,omitempty"`
	Text       string       `json:"text,omitempty"`
	Fields     []SlackField `json:"fields,omitempty"`
	Footer     string       `json:"footer,omitempty"`
	FooterIcon string       `json:"footer_icon,omitempty"`
	Timestamp  int64        `json:"ts,omitempty"`
}

// SlackField représente un champ Slack
type SlackField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

// MultiNotifier permet d'envoyer vers plusieurs destinations
type MultiNotifier struct {
	notifiers []Notifier
}

// NewMultiNotifier crée un notificateur multiple
func NewMultiNotifier(notifiers ...Notifier) *MultiNotifier {
	return &MultiNotifier{
		notifiers: notifiers,
	}
}

// Notify envoie vers tous les notificateurs
func (m *MultiNotifier) Notify(alert Alert) error {
	for _, notifier := range m.notifiers {
		if err := notifier.Notify(alert); err != nil {
			// Log l'erreur mais continue avec les autres
			fmt.Printf("Notification failed: %v\n", err)
		}
	}
	return nil
}

// WebhookNotifier envoie vers un webhook générique
type WebhookNotifier struct {
	url    string
	client *http.Client
}

// NewWebhookNotifier crée un notificateur webhook
func NewWebhookNotifier(url string) *WebhookNotifier {
	return &WebhookNotifier{
		url: url,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// Notify envoie l'alerte au webhook
func (w *WebhookNotifier) Notify(alert Alert) error {
	payload, err := json.Marshal(alert)
	if err != nil {
		return err
	}

	resp, err := w.client.Post(w.url, "application/json", bytes.NewBuffer(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}