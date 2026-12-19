package model

// Target is one thing the user explicitly asked to scan.
type Target struct {
	// Value is a path for the code, deps and files scanners, and a host[:port]
	// or @file for the tls and ssh scanners.
	Value string
}
