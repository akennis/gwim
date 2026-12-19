// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build gwim_contracts

package contract

// Expensive reports whether checks that cost real work are compiled in. This
// build carries the gwim_contracts tag, so they are.
const Expensive = true
