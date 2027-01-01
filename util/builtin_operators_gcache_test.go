// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package util

import "testing"

func TestGenerateGFunctionCacheKeyNoNullByteCollision(t *testing.T) {
	t.Run("2-arg_split", func(t *testing.T) {
		g := GenerateGFunction(nil, true)

		// With rm == nil, g(a, b) returns a == b.
		allowed, err := g("a\x00b", "a\x00b")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if allowed != true {
			t.Fatalf("expected true for identical strings, got %v", allowed)
		}

		// Under "\x00"-delimited keys, ("a", "b\x00a\x00b") collides with ("a\x00b", "a\x00b").
		denied, err := g("a", "b\x00a\x00b")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if denied != false {
			t.Fatalf("cache key collision: expected false for (\"a\", \"b\\x00a\\x00b\"), got %v", denied)
		}
	})

	t.Run("2-arg_vs_3-arg", func(t *testing.T) {
		g := GenerateGFunction(nil, true)

		// With rm == nil, g(a, b, ...) returns a == b.
		allowed, err := g("alice\x00alice", "alice\x00alice")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if allowed != true {
			t.Fatalf("expected true for identical 2-arg call, got %v", allowed)
		}

		// Under "\x00"-delimited keys, ("alice", "alice\x00alice", "alice") collides with ("alice\x00alice", "alice\x00alice").
		denied, err := g("alice", "alice\x00alice", "alice")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if denied != false {
			t.Fatalf("cache key collision: expected false for 3-arg call, got %v", denied)
		}
	})
}
