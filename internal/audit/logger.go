// Package audit provides structured audit logging.
package audit

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"
)

type EventType string

const (
	EvIdentityReq  EventType = "identity_request"
	EvIdentityOK   EventType = "identity_resolved"
	EvIdentityDeny EventType = "identity_denied"
	EvAttestOK     EventType = "attest_success"
	EvAttestFail   EventType = "attest_failed"
)

// Event is a single audit entry.
type Event struct {
	Timestamp time.Time `json:"timestamp"`
	Type      EventType `json:"type"`
	RequestID string    `json:"request_id,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	VMName    string    `json:"vm_name,omitempty"`
	Rule      string    `json:"policy_rule,omitempty"`
	Level     int       `json:"attestation_level,omitempty"`
	Outcome   string    `json:"outcome"`
	Reason    string    `json:"reason,omitempty"`
}

// Logger writes audit events to a file/stdout and keeps recent events in memory.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	f      *os.File
	slog   *slog.Logger
	ring   []Event
	maxRing int
}

func NewLogger(path string, slogger *slog.Logger) (*Logger, error) {
	l := &Logger{slog: slogger, maxRing: 500, ring: make([]Event, 0, 500)}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		l.f = f
		l.w = f
	} else {
		l.w = os.Stdout
	}
	return l, nil
}

func (l *Logger) Log(ev Event) {
	ev.Timestamp = time.Now()
	data, _ := json.Marshal(ev)
	l.mu.Lock()
	l.w.Write(append(data, '\n'))
	if len(l.ring) >= l.maxRing {
		l.ring = l.ring[1:]
	}
	l.ring = append(l.ring, ev)
	l.mu.Unlock()
}

func (l *Logger) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]Event, n)
	copy(out, l.ring[len(l.ring)-n:])
	return out
}

func (l *Logger) Close() error {
	if l.f != nil {
		return l.f.Close()
	}
	return nil
}
