//go:build ios

package main

import "runtime/debug"

// iosMemoryLimit is a soft limit on the Go runtime's memory in the iPhone
// network extension. Apple ends an extension that uses more than about 50 MB,
// which drops the connection; near this limit Go collects garbage sooner
// instead of growing toward Apple's, leaving room for the rest of the process.
const iosMemoryLimit = 32 << 20

func init() { debug.SetMemoryLimit(iosMemoryLimit) }

// maxNetworks is how many networks an iPhone connects to at once. Each one
// has its own engine in the extension; two fit in its memory with room to
// spare, and more have not been measured on a phone.
const maxNetworks = 2
