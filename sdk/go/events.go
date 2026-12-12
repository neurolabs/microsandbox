package microsandbox

import (
	"context"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// EventCategory identifies sandbox events to record or read.
type EventCategory string

const (
	// EventCategoryNetwork includes network policy decisions.
	EventCategoryNetwork EventCategory = "network"
)

func eventCategoryNames(categories []EventCategory) []string {
	names := make([]string, len(categories))
	for i, category := range categories {
		names[i] = string(category)
	}
	return names
}

// EventStreamOptions controls replay and following for policy events.
type EventStreamOptions struct {
	// Categories filters the stream. An empty list includes all recorded categories.
	Categories []EventCategory
	Since      time.Time
	Until      time.Time
	FromCursor string
	Follow     bool
}

// SandboxEvent is a structured event recorded by the host runtime.
type SandboxEvent struct {
	Version     uint8               `json:"version"`
	Sandbox     string              `json:"sandbox"`
	RunID       *int32              `json:"run_id,omitempty"`
	Category    EventCategory       `json:"category"`
	Kind        string              `json:"kind"`
	Outcome     string              `json:"outcome"`
	Details     NetworkEventDetails `json:"details"`
	TimestampMs int64               `json:"timestamp_ms"`
	Cursor      string              `json:"cursor"`
}

// NetworkEventDetails holds the fields specific to a network policy decision.
type NetworkEventDetails struct {
	Destination   string  `json:"destination"`
	Direction     string  `json:"direction"`
	Protocol      string  `json:"protocol"`
	Reason        *string `json:"reason,omitempty"`
	Peer          *string `json:"peer,omitempty"`
	GuestDst      *string `json:"guest_dst,omitempty"`
	SecretEnvVar  *string `json:"secret_env_var,omitempty"`
	Location      *string `json:"location,omitempty"`
	Field         *string `json:"field,omitempty"`
	Method        *string `json:"method,omitempty"`
	Path          *string `json:"path,omitempty"`
	Http2StreamID *uint32 `json:"http2_stream_id,omitempty"`
}

// EventStreamHandle receives network policy decisions.
type EventStreamHandle struct {
	inner *ffi.LogStreamHandle
}

// EventStream opens the recorded policy events for a local sandbox.
func (s *Sandbox) EventStream(ctx context.Context, opts EventStreamOptions) (*EventStreamHandle, error) {
	streamOpts := LogStreamOptions{
		Since: opts.Since, Until: opts.Until, FromCursor: opts.FromCursor, Follow: opts.Follow,
	}
	ffiOpts := logStreamOptionsToFFI(streamOpts)
	ffiOpts.Categories = eventCategoryNames(opts.Categories)
	stream, err := s.inner.EventStream(ctx, ffiOpts)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &EventStreamHandle{inner: stream}, nil
}

// Recv receives the next event, or nil when the stream ends.
func (h *EventStreamHandle) Recv(ctx context.Context) (*SandboxEvent, error) {
	var event SandboxEvent
	more, err := h.inner.RecvEvent(ctx, &event)
	if err != nil || !more {
		return nil, wrapFFI(err)
	}
	return &event, nil
}

// Close stops the stream and releases its resources.
func (h *EventStreamHandle) Close() error {
	return wrapFFI(h.inner.Close())
}
