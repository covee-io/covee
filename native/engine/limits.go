//go:build !ios

package main

// maxNetworks is how many networks a device connects to at once: as many as
// the apps remember. An iPhone's extension has less memory (memory_ios.go).
const maxNetworks = 8
