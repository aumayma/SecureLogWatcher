#!/bin/bash

# Script pour générer des logs de test avec des secrets

LOG_FILE="${1:-test-logs/app.log}"
mkdir -p "$(dirname "$LOG_FILE")"

echo "Generating test logs to: $LOG_FILE"
echo "Press Ctrl+C to stop"

# Couleurs pour l'affichage
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Fonction pour générer un log normal
generate_normal_log() {
    local level=$1
    local message=$2
    echo "$(date '+%Y-%m-%d %H:%M:%S') [$level] $message" >> "$LOG_FILE"
    echo -e "${GREEN}[NORMAL]${NC} $message"
}

# Fonction pour générer un secret AWS
generate_aws_secret() {
    local key="AKIAIOSFODNN7EXAMPLE"
    local secret="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    echo "$(date '+%Y-%m-%d %H:%M:%S') [ERROR] Failed to connect to S3, AWS_ACCESS_KEY_ID=$key" >> "$LOG_FILE"
    echo -e "${RED}[SECRET]${NC} AWS Access Key leaked!"
}

# Fonction pour générer un JWT
generate_jwt() {
    local jwt="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    echo "$(date '+%Y-%m-%d %H:%M:%S') [WARN] Authentication token: $jwt" >> "$LOG_FILE"
    echo -e "${RED}[SECRET]${NC} JWT Token leaked!"
}

# Fonction pour générer une clé API
generate_api_key() {
    local apikey="sk-proj-$(cat /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 48 | head -n 1)"
    echo "$(date '+%Y-%m-%d %H:%M:%S') [DEBUG] API_KEY=$apikey" >> "$LOG_FILE"
    echo -e "${RED}[SECRET]${NC} API Key leaked!"
}

# Fonction pour générer un GitHub token
generate_github_token() {
    local token="ghp_$(cat /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 36 | head -n 1)"
    echo "$(date '+%Y-%m-%d %H:%M:%S') [ERROR] GitHub authentication failed with token: $token" >> "$LOG_FILE"
    echo -e "${RED}[SECRET]${NC} GitHub Token leaked!"
}

# Fonction pour générer un mot de passe
generate_password() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') [ERROR] Database connection failed: password='MySecretP@ssw0rd123'" >> "$LOG_FILE"
    echo -e "${RED}[SECRET]${NC} Password leaked!"
}

# Fonction pour générer une connexion DB
generate_db_url() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') [INFO] Connecting to postgresql://admin:SuperSecret123@db.example.com:5432/mydb" >> "$LOG_FILE"
    echo -e "${RED}[SECRET]${NC} Database URL leaked!"
}

# Fonction pour générer une clé privée
generate_private_key() {
    cat >> "$LOG_FILE" << EOF
$(date '+%Y-%m-%d %H:%M:%S') [DEBUG] Loading private key:
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAyVTTuk5RjvGDFxn0kq6k8z3W0w9R3V8kF5sN+x/HnDLqUwqY
-----END RSA PRIVATE KEY-----
EOF
    echo -e "${RED}[SECRET]${NC} Private Key leaked!"
}

# Messages normaux pour varier
NORMAL_MESSAGES=(
    "Application started successfully"
    "Processing request from user 12345"
    "Cache hit for key: session_abc123"
    "Database query executed in 45ms"
    "Request completed with status 200"
    "Background job completed successfully"
    "Health check passed"
    "Memory usage: 512MB / 2GB"
    "API rate limit: 450/1000 requests"
    "User authentication successful"
)

# Boucle principale
counter=0
while true; do
    counter=$((counter + 1))
    
    # Générer un log normal toutes les 3 secondes
    sleep 3
    message=${NORMAL_MESSAGES[$RANDOM % ${#NORMAL_MESSAGES[@]}]}
    level=("INFO" "DEBUG" "WARN")
    generate_normal_log "${level[$RANDOM % ${#level[@]}]}" "$message"
    
    # Toutes les 10 itérations, injecter un secret aléatoire
    if [ $((counter % 10)) -eq 0 ]; then
        sleep 2
        case $((RANDOM % 7)) in
            0) generate_aws_secret ;;
            1) generate_jwt ;;
            2) generate_api_key ;;
            3) generate_github_token ;;
            4) generate_password ;;
            5) generate_db_url ;;
            6) generate_private_key ;;
        esac
    fi
done