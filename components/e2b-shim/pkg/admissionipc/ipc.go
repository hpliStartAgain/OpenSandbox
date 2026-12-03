// Copyright 2026 The OpenSandbox Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0

// Package admissionipc controls a single router through private local IPC.
// It stores no recoverable admission data and never transports native credentials.
package admissionipc

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/alibaba/opensandbox/e2b-shim/pkg/adapter"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/config"
	"github.com/alibaba/opensandbox/e2b-shim/pkg/rules"
)

const Budget = 5 * time.Second
const maxMessage = 4096

var ErrUnavailable = errors.New("admission IPC unavailable or unconfirmed")

type Controller interface {
	adapter.AdmissionController
	CloseAndDrain(context.Context, string) error
}

// Scope binds configuration of one deployment. The MAC is not an envd token or
// native API credential. Directory isolation and peer identity remain mandatory.
func Scope(c *config.Config) string {
	b, _ := json.Marshal(struct {
		Native, Adapter, KeyVersion, Domain string
		Templates                           []config.TemplateMapping
	}{c.NativeAPIURL, c.AdapterID, c.HMACKeyVersion, c.Domain, c.Templates})
	h := hmac.New(sha256.New, []byte(c.HMACKey.Reveal()))
	h.Write([]byte("e2b-shim/local-admission/v1\x00"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

type message struct {
	Version             int
	Scope, Boot, Op, ID string
	Deadline            time.Time
	Record              adapter.AdmissionRecord
}
type reply struct {
	Boot     string
	OK, Open bool
}
type transition struct {
	closed  bool
	opening bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// Server lives in the router process. Revocation fences are retained until
// router exit: Gate 1a has no explicit reopen of a closed incarnation.
type Server struct {
	ln          *net.UnixListener
	lock        *os.File
	owner       Controller
	scope, boot string
	mu          sync.Mutex
	states      map[string]*transition
	wg          sync.WaitGroup
	mutations   chan struct{}
}

func Listen(dir, scope string, owner Controller) (*Server, error) {
	if owner == nil || len(scope) != 64 || secureDir(dir, true) != nil {
		return nil, ErrUnavailable
	}
	lock, err := lockDirectory(dir)
	if err != nil {
		return nil, ErrUnavailable
	}
	fail := func() (*Server, error) { lock.Close(); return nil, ErrUnavailable }
	path := filepath.Join(dir, "admission.sock")
	if _, err := os.Lstat(path); err == nil {
		// The exclusive instance lock proves that no cooperating router owns
		// this socket. Only an owned, private socket may be reclaimed.
		if secureSocket(path) != nil || os.Remove(path) != nil {
			return fail()
		}
	} else if !os.IsNotExist(err) {
		return fail()
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return fail()
	}
	if os.Chmod(path, 0600) != nil {
		ln.Close()
		return fail()
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		ln.Close()
		return fail()
	}
	return &Server{ln: ln, lock: lock, owner: owner, scope: scope,
		boot: hex.EncodeToString(nonce[:]), states: make(map[string]*transition), mutations: make(chan struct{}, 1)}, nil
}

// Serve stops admission RPCs on context cancellation; its caller must also
// shut down the router owner and data listener if either listener fails.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { s.ln.Close() })
	defer stop()
	defer s.wg.Wait()
	// Bound concurrent local connections; no unbounded accept goroutines.
	slots := make(chan struct{}, 64)
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			cancel()
			return ErrUnavailable
		}
		select {
		case slots <- struct{}{}:
			s.wg.Add(1)
			go func() { defer s.wg.Done(); defer func() { <-slots }(); s.handle(ctx, conn) }()
		default:
			conn.Close()
		}
	}
}

// Close releases the instance lock. Call only before Serve or after it returns.
func (s *Server) Close() { s.ln.Close(); s.lock.Close() }

func (s *Server) handle(parent context.Context, c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(Budget))
	if sameUID(c) != nil {
		return
	}
	reader := bufio.NewReaderSize(c, maxMessage)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	var m message
	if json.Unmarshal(line, &m) != nil || m.Version != 1 || m.Scope != s.scope {
		return
	}
	left := time.Until(m.Deadline)
	if left <= 0 || left > Budget || (m.Op != "hello" && m.Boot != s.boot) {
		return
	}
	ctx, cancel := context.WithDeadline(parent, m.Deadline)
	defer cancel()
	// Disconnect and unexpected extra data cancel an in-progress Open. The
	// client leaves its write half open while waiting for confirmation.
	go func() { _, _ = reader.ReadByte(); cancel() }()
	r := reply{Boot: s.boot}
	switch m.Op {
	case "hello":
		r.OK = true
	case "open", "close", "is-open":
		if !rules.ValidSandboxID(m.ID) {
			break
		}
		r.OK, r.Open = s.apply(ctx, m)
	}
	if err := json.NewEncoder(c).Encode(r); err != nil && m.Op == "open" && r.OK {
		// A failed acknowledgement cannot leave this transition usable.
		ctx, stop := context.WithTimeout(context.Background(), Budget)
		defer stop()
		s.apply(ctx, message{Op: "close", ID: m.ID})
	}
}

func (s *Server) apply(ctx context.Context, m message) (bool, bool) {
	s.mu.Lock()
	t := s.states[m.ID]
	if t == nil {
		t = &transition{}
		s.states[m.ID] = t
	}
	switch m.Op {
	case "open":
		if t.closed || t.opening || ctx.Err() != nil || m.Record.SandboxID != m.ID {
			s.mu.Unlock()
			return false, false
		}
		openCtx, cancel := context.WithCancel(ctx)
		t.opening, t.cancel, t.done = true, cancel, make(chan struct{})
		s.mu.Unlock()
		err := s.mutate(openCtx, func() error { return s.owner.Open(openCtx, m.Record) })
		s.mu.Lock()
		ok := err == nil && openCtx.Err() == nil && !t.closed
		if !ok {
			t.closed = true
		}
		t.opening = false
		close(t.done)
		cancel()
		s.mu.Unlock()
		if !ok {
			cleanup, stop := context.WithTimeout(context.Background(), Budget)
			defer stop()
			_ = s.closeOwner(cleanup, m.ID)
		}
		return ok, false
	case "close":
		t.closed = true // terminal even when confirmation times out
		var pending <-chan struct{}
		if t.opening {
			t.cancel()
			pending = t.done
		}
		s.mu.Unlock()
		err := s.closeOwner(ctx, m.ID)
		if pending != nil {
			select {
			case <-pending:
			case <-ctx.Done():
				return false, false
			}
		}
		return err == nil && ctx.Err() == nil, false
	case "is-open":
		closed := t.closed
		s.mu.Unlock()
		if closed {
			return true, false
		}
		open, err := s.owner.IsOpen(ctx, m.ID)
		s.mu.Lock()
		defer s.mu.Unlock()
		return err == nil && ctx.Err() == nil, open && !t.closed
	}
	s.mu.Unlock()
	return false, false
}

// The dependency router uses a global observation epoch. Serialize local
// mutations so concurrent independent Open/Close calls do not invalidate each
// other's fresh reads. Queue time counts against the caller's RPC budget.
func (s *Server) mutate(ctx context.Context, f func() error) error {
	select {
	case s.mutations <- struct{}{}:
		defer func() { <-s.mutations }()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return f()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) closeOwner(ctx context.Context, id string) error {
	err := s.mutate(ctx, func() error { return s.owner.CloseAndDrain(ctx, id) })
	if ctx.Err() != nil {
		// Revocation must still take effect when waiting for the mutation queue
		// exhausts the budget. The router closes first, then honors timeout.
		_ = s.owner.CloseAndDrain(ctx, id)
	}
	return err
}

// Client pins a router boot at startup. It never retries or adopts a new boot
// during a lifecycle attempt; restart the adapter after a router restart.
type Client struct{ dir, scope, boot string }

func NewClient(ctx context.Context, dir, scope string) (*Client, error) {
	c := &Client{dir: dir, scope: scope}
	r, err := c.call(ctx, message{Op: "hello"})
	if err != nil || len(r.Boot) != 64 {
		return nil, ErrUnavailable
	}
	c.boot = r.Boot
	return c, nil
}

func (c *Client) Open(ctx context.Context, rec adapter.AdmissionRecord) error {
	_, err := c.call(ctx, message{Op: "open", ID: rec.SandboxID, Record: rec})
	return err
}
func (c *Client) Close(ctx context.Context, id string) error { return c.CloseAndDrain(ctx, id) }
func (c *Client) CloseAndDrain(ctx context.Context, id string) error {
	_, err := c.call(ctx, message{Op: "close", ID: id})
	return err
}
func (c *Client) IsOpen(ctx context.Context, id string) (bool, error) {
	r, err := c.call(ctx, message{Op: "is-open", ID: id})
	return r.Open && err == nil, err
}
func (c *Client) call(ctx context.Context, m message) (reply, error) {
	var r reply
	if secureDir(c.dir, false) != nil || secureSocket(filepath.Join(c.dir, "admission.sock")) != nil {
		return r, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(c.dir, "admission.sock"))
	if err != nil {
		return r, ErrUnavailable
	}
	defer conn.Close()
	if sameUID(conn.(*net.UnixConn)) != nil {
		return r, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	m.Version, m.Scope, m.Boot = 1, c.scope, c.boot
	m.Deadline, _ = ctx.Deadline()
	_ = conn.SetDeadline(m.Deadline)
	if json.NewEncoder(conn).Encode(m) != nil {
		return r, ErrUnavailable
	}
	line, err := bufio.NewReaderSize(conn, maxMessage).ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &r) != nil || !r.OK || (c.boot != "" && r.Boot != c.boot) || ctx.Err() != nil {
		return reply{}, ErrUnavailable
	}
	return r, nil
}
