// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package contract states and checks the design-by-contract conditions the
// library relies on: the preconditions a function demands of its caller, the
// postconditions it promises in return, and the invariants a value keeps
// between calls.
//
// A failed check is a bug in this library, never bad input from outside it:
// data that arrives over the network, from Windows or from the directory is
// validated with ordinary errors, and a misused public API is reported with
// an ordinary error wherever the API can return one. A check panics with a
// *Violation, which every request-serving and background path of the library
// recovers and turns into a refusal - the request fails closed, and a
// violation never reaches next.ServeHTTP or crashes the host process.
//
// The checks in Require, Ensure and Invariant are always on: they are nil,
// length and flag tests, far cheaper than the SSPI and LDAP calls around
// them. Checks that cost real work - re-deriving a result to compare it with
// the one computed, walking a whole collection - are guarded by Expensive,
// which is true only in builds tagged gwim_contracts:
//
//	go test -tags gwim_contracts ./...
package contract

import (
	"fmt"
	"runtime"
	"strconv"
)

// Kind names the sort of condition that failed.
type Kind string

const (
	// KindPrecondition is a condition the caller of a function must establish.
	KindPrecondition Kind = "precondition"
	// KindPostcondition is a condition a function promises on return.
	KindPostcondition Kind = "postcondition"
	// KindInvariant is a condition that holds throughout a computation or for the
	// lifetime of a value.
	KindInvariant Kind = "invariant"
)

// Violation is the panic value of a failed check.
type Violation struct {
	Kind    Kind
	Message string
	// Where is the file:line of the failed check.
	Where string
}

func (v *Violation) Error() string {
	return "gwim: internal " + string(v.Kind) + " violated at " + v.Where + ": " + v.Message
}

// Require checks a precondition: something the caller must have ensured.
func Require(cond bool, msg string) {
	if !cond {
		fail(KindPrecondition, msg)
	}
}

// Requiref is Require with a formatted message. Its arguments are evaluated
// even when cond holds, so keep it off hot paths.
func Requiref(cond bool, format string, args ...any) {
	if !cond {
		fail(KindPrecondition, fmt.Sprintf(format, args...))
	}
}

// Ensure checks a postcondition: something the function promises its caller.
func Ensure(cond bool, msg string) {
	if !cond {
		fail(KindPostcondition, msg)
	}
}

// Ensuref is Ensure with a formatted message; see Requiref.
func Ensuref(cond bool, format string, args ...any) {
	if !cond {
		fail(KindPostcondition, fmt.Sprintf(format, args...))
	}
}

// Invariant checks a condition that must hold at this point of a computation
// or for a value's whole life.
func Invariant(cond bool, msg string) {
	if !cond {
		fail(KindInvariant, msg)
	}
}

// Invariantf is Invariant with a formatted message; see Requiref.
func Invariantf(cond bool, format string, args ...any) {
	if !cond {
		fail(KindInvariant, fmt.Sprintf(format, args...))
	}
}

func fail(kind Kind, msg string) {
	where := "unknown"
	// 0 is fail, 1 the exported check, 2 the code that called it.
	if _, file, line, ok := runtime.Caller(2); ok {
		where = shortFile(file) + ":" + strconv.Itoa(line)
	}
	panic(&Violation{Kind: kind, Message: msg, Where: where})
}

// shortFile trims a path to its package directory and file name.
func shortFile(path string) string {
	slashes := 0
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			if slashes++; slashes == 2 {
				return path[i+1:]
			}
		}
	}
	return path
}

// AsViolation classifies a value returned by recover. It returns nil for nil,
// the *Violation for a contract violation, and re-panics anything else: only
// contract violations are this library's to handle.
//
// recover must be called directly by the deferred function, so the pattern is
//
//	defer func() {
//		if v := contract.AsViolation(recover()); v != nil {
//			// refuse, fail, or report v
//		}
//	}()
func AsViolation(p any) *Violation {
	if p == nil {
		return nil
	}
	if v, ok := p.(*Violation); ok {
		return v
	}
	panic(p)
}

// Recover is a deferred helper for functions that return an error: a
// contract violation raised below it becomes the returned error.
//
//	func f() (err error) {
//		defer contract.Recover(&err)
//		...
//	}
func Recover(errp *error) {
	if v := AsViolation(recover()); v != nil {
		*errp = v
	}
}
