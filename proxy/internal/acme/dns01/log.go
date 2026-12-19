package dns01

import (
	"fmt"
	"strings"
	"sync"

	legolog "github.com/go-acme/lego/v4/log"
	log "github.com/sirupsen/logrus"
)

var routeLegoLogOnce sync.Once

// routeLegoLog sends lego's package-level log output to logger at debug
// level. lego logs domain names at info level through a process-wide
// logger, so the first issuer constructed in a process wins.
func routeLegoLog(logger *log.Logger) {
	routeLegoLogOnce.Do(func() {
		legolog.Logger = &legoLogger{entry: logger.WithField("component", "lego")}
	})
}

// legoLogger implements lego's log.StdLogger on top of logrus.
type legoLogger struct {
	entry *log.Entry
}

func (l *legoLogger) Fatal(args ...any) {
	l.entry.Fatal(args...)
}

func (l *legoLogger) Fatalln(args ...any) {
	l.entry.Fatal(strings.TrimSpace(fmt.Sprintln(args...)))
}

func (l *legoLogger) Fatalf(format string, args ...any) {
	l.entry.Fatalf(format, args...)
}

func (l *legoLogger) Print(args ...any) {
	l.entry.Debug(args...)
}

func (l *legoLogger) Println(args ...any) {
	l.entry.Debug(strings.TrimSpace(fmt.Sprintln(args...)))
}

func (l *legoLogger) Printf(format string, args ...any) {
	l.entry.Debugf(format, args...)
}
