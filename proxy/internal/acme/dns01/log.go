package dns01

import (
	"fmt"
	"strings"
	"sync"

	legolog "github.com/go-acme/lego/v4/log"
	log "github.com/sirupsen/logrus"
)

var routeLegoLogOnce sync.Once

// legoWarnPrefix starts every format lego's log.Warnf passes to Printf.
const legoWarnPrefix = "[WARN]"

// routeLegoLog sends lego's package-level log output to logger: warnings at
// warn level and everything else at debug level, since lego logs domain
// names at info level. lego's logger is process-wide, so the first issuer
// constructed in a process wins.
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

// Printf logs at warn level for lego's log.Warnf, which prefixes the format
// with legoWarnPrefix, and at debug level otherwise.
func (l *legoLogger) Printf(format string, args ...any) {
	if strings.HasPrefix(format, legoWarnPrefix) {
		l.entry.Warnf(format, args...)
		return
	}
	l.entry.Debugf(format, args...)
}
