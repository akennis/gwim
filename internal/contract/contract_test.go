// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package contract

import (
	"errors"
	"strings"
	"testing"
)

// catch runs f and returns the *Violation it raised, or nil.
func catch(f func()) (v *Violation) {
	defer func() { v = AsViolation(recover()) }()
	f()
	return nil
}

func TestChecksPassWhenConditionHolds(t *testing.T) {
	for name, f := range map[string]func(){
		"Require":    func() { Require(true, "x") },
		"Requiref":   func() { Requiref(true, "x %d", 1) },
		"Ensure":     func() { Ensure(true, "x") },
		"Ensuref":    func() { Ensuref(true, "x %d", 1) },
		"Invariant":  func() { Invariant(true, "x") },
		"Invariantf": func() { Invariantf(true, "x %d", 1) },
	} {
		if v := catch(f); v != nil {
			t.Errorf("%s(true) raised %v", name, v)
		}
	}
}

func TestChecksRaiseViolation(t *testing.T) {
	tests := []struct {
		name string
		f    func()
		kind Kind
		msg  string
	}{
		{"Require", func() { Require(false, "need x") }, KindPrecondition, "need x"},
		{"Requiref", func() { Requiref(false, "need %s", "y") }, KindPrecondition, "need y"},
		{"Ensure", func() { Ensure(false, "gave x") }, KindPostcondition, "gave x"},
		{"Ensuref", func() { Ensuref(false, "gave %d", 2) }, KindPostcondition, "gave 2"},
		{"Invariant", func() { Invariant(false, "kept x") }, KindInvariant, "kept x"},
		{"Invariantf", func() { Invariantf(false, "kept %v", true) }, KindInvariant, "kept true"},
	}
	for _, tt := range tests {
		v := catch(tt.f)
		if v == nil {
			t.Errorf("%s(false) raised nothing", tt.name)
			continue
		}
		if v.Kind != tt.kind || v.Message != tt.msg {
			t.Errorf("%s: got %s %q, want %s %q", tt.name, v.Kind, v.Message, tt.kind, tt.msg)
		}
		// The location is the line of the check, in this file.
		if !strings.HasPrefix(v.Where, "contract/contract_test.go:") {
			t.Errorf("%s: Where = %q, want this test file", tt.name, v.Where)
		}
		if !strings.Contains(v.Error(), string(tt.kind)) || !strings.Contains(v.Error(), tt.msg) {
			t.Errorf("%s: Error() = %q lacks kind or message", tt.name, v.Error())
		}
	}
}

func TestAsViolationRepanicsForeignValues(t *testing.T) {
	sentinel := errors.New("not a contract violation")
	defer func() {
		if p := recover(); p != sentinel {
			t.Fatalf("recovered %v, want the original panic value", p)
		}
	}()
	catch(func() { panic(sentinel) })
	t.Fatal("foreign panic was swallowed")
}

func TestAsViolationNil(t *testing.T) {
	if v := AsViolation(nil); v != nil {
		t.Fatalf("AsViolation(nil) = %v", v)
	}
}

func TestRecoverTurnsViolationIntoError(t *testing.T) {
	f := func() (err error) {
		defer Recover(&err)
		Invariant(false, "broken")
		return nil
	}
	err := f()
	var v *Violation
	if !errors.As(err, &v) || v.Message != "broken" {
		t.Fatalf("err = %v, want the violation", err)
	}
}

func TestRecoverLeavesErrorAloneWithoutViolation(t *testing.T) {
	want := errors.New("ordinary")
	f := func() (err error) {
		defer Recover(&err)
		return want
	}
	if err := f(); err != want {
		t.Fatalf("err = %v, want %v", err, want)
	}
}
