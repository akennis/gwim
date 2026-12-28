// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// syncBuffer is a bytes.Buffer safe for the concurrent writes the test makes
// possible, should the wrapper ever log outside its lock again.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Handshakes racing across a rotation must not log a change back to the old
// certificate: rotate-certs.ps1 requires the log to show exactly the old
// certificate, then the renewal.
func TestLogServedCertificate_OrderUnderConcurrentHandshakes(t *testing.T) {
	old := &tls.Certificate{Certificate: [][]byte{[]byte("old certificate")}}
	renewal := &tls.Certificate{Certificate: [][]byte{[]byte("renewal")}}
	thumb := func(c *tls.Certificate) string {
		return strings.ToUpper(fmt.Sprintf("%x", sha1.Sum(c.Certificate[0])))
	}

	const (
		workers  = 16
		calls    = 200
		switchAt = workers * calls / 4
	)
	var n atomic.Int64
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		c := old
		if n.Add(1) > switchAt {
			c = renewal
		}
		// Give another handshake the chance to get the renewal and log it
		// before this one returns the old certificate.
		runtime.Gosched()
		return c, nil
	}

	var log syncBuffer
	wrapped := logServedCertificate(getCert, &log)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range calls {
				if _, err := wrapped(&tls.ClientHelloInfo{}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()

	var got []string
	for _, m := range regexp.MustCompile(`serving certificate ([0-9A-F]+)`).FindAllStringSubmatch(log.String(), -1) {
		got = append(got, m[1])
	}
	want := []string{thumb(old), thumb(renewal)}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("logged %v, want the old certificate then the renewal %v\n%s", got, want, log.String())
	}
}
