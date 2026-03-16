//go:build windows

package loot

// Credential represents a harvested credential.
type Credential struct {
	Source   string // e.g. "chrome", "credman", "ssh"
	URL      string
	Username string
	Password string
	Note     string
}
