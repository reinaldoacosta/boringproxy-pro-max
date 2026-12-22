package main

import (
	"sync"
	"time"
)

// ActivityEvent is a human-readable recent event shown on the admin dashboard.
type ActivityEvent struct {
	Time    time.Time
	Message string
	Kind    string
}

// ActivityLog is a small in-memory ring buffer of recent events.
type ActivityLog struct {
	mu     sync.Mutex
	events []ActivityEvent
	max    int
}

func NewActivityLog(max int) *ActivityLog {
	if max <= 0 {
		max = 50
	}
	return &ActivityLog{max: max}
}

func (l *ActivityLog) Add(message, kind string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ActivityEvent{
		Time:    time.Now(),
		Message: message,
		Kind:    kind,
	})
	if len(l.events) > l.max {
		l.events = append([]ActivityEvent(nil), l.events[len(l.events)-l.max:]...)
	}
}

func (l *ActivityLog) Recent(limit int) []ActivityEvent {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(l.events) {
		limit = len(l.events)
	}
	out := make([]ActivityEvent, 0, limit)
	for i := len(l.events) - 1; i >= len(l.events)-limit; i-- {
		out = append(out, l.events[i])
	}
	return out
}
