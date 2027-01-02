//go:build (linux && !android) || freebsd

package server

import "github.com/jezek/xgb"

// drainX11Events discards the events and errors of conn until it closes. A
// connection that handles no events still receives some, such as MappingNotify,
// and xgb stops delivering replies once its queue of them is full.
func drainX11Events(conn *xgb.Conn) {
	for {
		if ev, err := conn.WaitForEvent(); ev == nil && err == nil {
			return
		}
	}
}
