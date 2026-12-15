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

package persist

// VersionedAdapter is an adapter whose storage keeps a store version: a number that
// increases with every policy change and is the same for every enforcer that reads it,
// such as a counter that is updated in the same transaction as the policy rules.
// An enforcer remembers the store version it loaded, so that a caller can make sure
// that an enforcer has loaded a change before using it, see Enforcer.EnsureStoreVersion.
type VersionedAdapter interface {
	Adapter
	// GetStoreVersion returns the current store version.
	GetStoreVersion() (uint64, error)
}
