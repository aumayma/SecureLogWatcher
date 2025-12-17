package watcher

import "regexp"

var (
    awsKey   = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
    jwtToken = regexp.MustCompile(`eyJ[a-zA-Z0-9_-]+`)
    password = regexp.MustCompile(`(?i)password\s*=\s*\S+`)
)

func IsSensitive(line string) bool {
    return awsKey.MatchString(line) ||
        jwtToken.MatchString(line) ||
        password.MatchString(line)
}
