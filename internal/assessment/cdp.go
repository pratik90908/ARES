package assessment

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// cdpClient speaks Chrome DevTools Protocol over --remote-debugging-pipe.
// Chrome reads null-terminated JSON from fd 3 and writes responses/events to
// fd 4. Using the pipe avoids exposing an unauthenticated local debug port.
type cdpClient struct {
	cmd      *exec.Cmd
	in       *os.File
	out      *os.File
	seq      atomic.Int64
	writeMu  sync.Mutex
	mu       sync.Mutex
	pending  map[int64]chan cdpMessage
	watchers map[string]map[uint64]chan cdpEvent
	watchSeq uint64
	closed   chan struct{}
	closeOne sync.Once
}

type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type cdpEvent struct {
	Method string
	Params json.RawMessage
}

func startCDP(executable, dataDir string) (*cdpClient, error) {
	if executable == "" {
		return nil, fmt.Errorf("browser executable not found")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	args := []string{
		"--headless=new",
		"--remote-debugging-pipe",
		"--user-data-dir=" + filepath.Clean(dataDir),
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-breakpad",
		"--disable-default-apps",
		"--metrics-recording-only",
		"--password-store=basic",
		"--use-mock-keychain",
		"about:blank",
	}
	process, err := newCDPProcess(executable, args)
	if err != nil {
		return nil, err
	}
	process.cmd.Stdout = io.Discard
	process.cmd.Stderr = io.Discard
	if err := process.cmd.Start(); err != nil {
		process.closeAll()
		return nil, err
	}
	process.closeChildren()
	c := &cdpClient{
		cmd: process.cmd, in: process.in, out: process.out,
		pending: map[int64]chan cdpMessage{}, watchers: map[string]map[uint64]chan cdpEvent{},
		closed: make(chan struct{}),
	}
	go c.readLoop()
	ctx, cancel := context.WithTimeout(context.Background(), browserStartupTimeout)
	defer cancel()
	var version struct {
		Product string `json:"product"`
	}
	if err := c.call(ctx, "", "Browser.getVersion", nil, &version); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("browser CDP startup: %w", err)
	}
	return c, nil
}

type cdpProcess struct {
	cmd      *exec.Cmd
	in       *os.File
	out      *os.File
	children []*os.File
}

func (p *cdpProcess) closeChildren() {
	for _, f := range p.children {
		if f != nil {
			_ = f.Close()
		}
	}
	p.children = nil
}

func (p *cdpProcess) closeAll() {
	p.closeChildren()
	if p.in != nil {
		_ = p.in.Close()
	}
	if p.out != nil {
		_ = p.out.Close()
	}
}

func (c *cdpClient) call(ctx context.Context, sessionID, method string, params any, out any) error {
	if c == nil {
		return fmt.Errorf("CDP client is nil")
	}
	id := c.seq.Add(1)
	payload := map[string]any{"id": id, "method": method}
	if sessionID != "" {
		payload["sessionId"] = sessionID
	}
	if params != nil {
		payload["params"] = params
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ch := make(chan cdpMessage, 1)
	c.mu.Lock()
	select {
	case <-c.closed:
		c.mu.Unlock()
		return fmt.Errorf("CDP client closed")
	default:
	}
	c.pending[id] = ch
	c.mu.Unlock()

	c.writeMu.Lock()
	_, err = c.in.Write(append(b, 0))
	c.writeMu.Unlock()
	if err != nil {
		c.removePending(id)
		return err
	}
	select {
	case <-ctx.Done():
		c.removePending(id)
		return ctx.Err()
	case <-c.closed:
		return fmt.Errorf("CDP client closed")
	case msg := <-ch:
		if msg.Error != nil {
			return fmt.Errorf("CDP %s (%d): %s", method, msg.Error.Code, msg.Error.Message)
		}
		if out != nil && len(msg.Result) > 0 {
			if err := json.Unmarshal(msg.Result, out); err != nil {
				return fmt.Errorf("decode CDP %s: %w", method, err)
			}
		}
		return nil
	}
}

func (c *cdpClient) subscribe(sessionID string, buffer int) (<-chan cdpEvent, func()) {
	if buffer < 1 {
		buffer = 256
	}
	ch := make(chan cdpEvent, buffer)
	c.mu.Lock()
	c.watchSeq++
	id := c.watchSeq
	if c.watchers[sessionID] == nil {
		c.watchers[sessionID] = map[uint64]chan cdpEvent{}
	}
	c.watchers[sessionID][id] = ch
	c.mu.Unlock()
	return ch, func() {
		c.mu.Lock()
		if group := c.watchers[sessionID]; group != nil {
			delete(group, id)
			if len(group) == 0 {
				delete(c.watchers, sessionID)
			}
		}
		c.mu.Unlock()
	}
}

func (c *cdpClient) readLoop() {
	r := bufio.NewReaderSize(c.out, 64*1024)
	for {
		frame, err := r.ReadBytes(0)
		if len(frame) > 1 {
			frame = frame[:len(frame)-1]
			var msg cdpMessage
			if json.Unmarshal(frame, &msg) == nil {
				c.dispatch(msg)
			}
		}
		if err != nil {
			c.shutdown(err)
			return
		}
	}
}

func (c *cdpClient) dispatch(msg cdpMessage) {
	if msg.ID != 0 {
		c.mu.Lock()
		ch := c.pending[msg.ID]
		delete(c.pending, msg.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- msg
		}
		return
	}
	if msg.Method == "" {
		return
	}
	c.mu.Lock()
	var sinks []chan cdpEvent
	for _, ch := range c.watchers[msg.SessionID] {
		sinks = append(sinks, ch)
	}
	c.mu.Unlock()
	event := cdpEvent{Method: msg.Method, Params: msg.Params}
	for _, ch := range sinks {
		select {
		case ch <- event:
		default:
		}
	}
}

func (c *cdpClient) removePending(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func (c *cdpClient) shutdown(_ error) {
	c.closeOne.Do(func() {
		close(c.closed)
		c.mu.Lock()
		for id := range c.pending {
			delete(c.pending, id)
		}
		c.watchers = map[string]map[uint64]chan cdpEvent{}
		c.mu.Unlock()
	})
}

func (c *cdpClient) Close() error {
	if c == nil {
		return nil
	}
	_ = c.in.Close()
	_ = c.out.Close()
	var err error
	if c.cmd != nil && c.cmd.Process != nil {
		err = c.cmd.Process.Kill()
		if errors.Is(err, os.ErrProcessDone) {
			err = nil
		}
		_, _ = c.cmd.Process.Wait()
	}
	c.shutdown(io.EOF)
	return err
}
