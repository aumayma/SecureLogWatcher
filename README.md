# Secure Log Watcher 🔐

Secure Log Watcher est un service backend développé en Go permettant de surveiller des fichiers de logs et de détecter automatiquement des secrets sensibles (API keys, tokens, credentials…).

## 🚀 Fonctionnalités
- Surveillance de logs en temps réel
- Détection automatique de secrets sensibles
- Stockage des alertes en base locale
- Envoi de notifications via Slack (Webhook)
- Exposition d’une API REST pour consulter les alertes

## 🛠️ Technologies
- Go (Golang)
- API REST
- SQLite
- Slack Webhook

## 📌 Objectif
Projet réalisé dans un contexte **DevSecOps**, visant à prévenir les fuites de secrets dans les environnements applicatifs.

## ▶️ Lancer le projet
```bash
go run cmd/server/main.go
