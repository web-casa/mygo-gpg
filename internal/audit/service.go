package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	defaultLimit      = 50
	maxLimit          = 10000
	maxAuditLineBytes = 1 << 20 // 1 MiB
)

type Event struct {
	Timestamp time.Time         `json:"timestamp"`
	VaultID   string            `json:"vault_id,omitempty"`
	Account   string            `json:"account"`
	Action    string            `json:"action"`
	Status    string            `json:"status"`
	Details   map[string]string `json:"details,omitempty"`
}

type ListResult struct {
	Events       []Event `json:"events"`
	SkippedLines int     `json:"skipped_lines"`
}

type Logger struct {
	Path string
}

func New(path string) Logger {
	return Logger{Path: path}
}

func (l Logger) Append(vaultID, account, action, status string, details map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(Event{
		Timestamp: time.Now().UTC(),
		VaultID:   vaultID,
		Account:   account,
		Action:    action,
		Status:    status,
		Details:   details,
	})
	if err != nil {
		_ = f.Close()
		return err
	}
	_, writeErr := f.Write(append(payload, '\n'))
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func (l Logger) List(limit int) (ListResult, error) {
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	f, err := os.Open(l.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ListResult{}, nil
		}
		return ListResult{}, err
	}
	defer func() { _ = f.Close() }()

	reader := bufio.NewReaderSize(f, 64*1024)
	ring := make([]Event, limit)
	count := 0
	next := 0
	skipped := 0

	for {
		line, tooLong, readErr := readLineBounded(reader, maxAuditLineBytes)
		if tooLong {
			skipped++
		} else if len(line) > 0 {
			var ev Event
			if err := json.Unmarshal(line, &ev); err != nil {
				skipped++
			} else {
				ring[next] = ev
				next = (next + 1) % limit
				if count < limit {
					count++
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return ListResult{}, readErr
		}
	}

	events := make([]Event, 0, count)
	if count > 0 {
		start := 0
		if count == limit {
			start = next
		}
		for i := range count {
			events = append(events, ring[(start+i)%limit])
		}
	}
	return ListResult{Events: events, SkippedLines: skipped}, nil
}

func readLineBounded(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		chunk, sliceErr := r.ReadSlice('\n')
		if len(buf)+len(chunk) > maxBytes {
			if errors.Is(sliceErr, bufio.ErrBufferFull) {
				if drainErr := drainLine(r); drainErr != nil {
					return nil, true, drainErr
				}
				return nil, true, nil
			}
			return nil, true, sliceErr
		}
		buf = append(buf, chunk...)
		if sliceErr == nil {
			break
		}
		if errors.Is(sliceErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(sliceErr, io.EOF) {
			return bytes.TrimSpace(buf), false, io.EOF
		}
		return nil, false, sliceErr
	}
	return bytes.TrimSpace(buf), false, nil
}

func drainLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadSlice('\n')
		if err == nil {
			return nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return err
	}
}

func FormatDetails(details map[string]string) string {
	if len(details) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(details))
	for k := range details {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+details[k])
	}
	return strings.Join(parts, " ")
}
