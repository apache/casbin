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

package casbin

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/casbin/casbin/v3/persist"
)

var (
	// ErrStoreVersionUnsupported is returned when the adapter does not implement persist.VersionedAdapter.
	ErrStoreVersionUnsupported = errors.New("the adapter does not implement persist.VersionedAdapter")
	// ErrStoreVersionTooOld is returned by EnsureStoreVersion when the policy in storage is older than requested.
	ErrStoreVersionTooOld = errors.New("the store version is older than requested")
)

// readStoreVersion reads the store version before a load. The rules loaded afterwards
// include every change up to it. It returns 0 when the version is unknown.
func (e *Enforcer) readStoreVersion() uint64 {
	adapter, ok := e.adapter.(persist.VersionedAdapter)
	if !ok {
		return 0
	}
	version, err := adapter.GetStoreVersion()
	if err != nil {
		return 0
	}
	return version
}

// GetStoreVersion returns the store version of the adapter that the loaded policy includes,
// or 0 when it is unknown. Changes made through this enforcer do not change it.
func (e *Enforcer) GetStoreVersion() uint64 {
	return atomic.LoadUint64(&e.storeVersion)
}

// GetLatestStoreVersion reads the current store version from the adapter.
// Call it after a policy change and pass the result to EnsureStoreVersion of other enforcers.
func (e *Enforcer) GetLatestStoreVersion() (uint64, error) {
	adapter, ok := e.adapter.(persist.VersionedAdapter)
	if !ok {
		return 0, ErrStoreVersionUnsupported
	}
	return adapter.GetStoreVersion()
}

// EnsureStoreVersion makes sure that the loaded policy includes every change up to
// minVersion, and reloads the policy when it does not.
func (e *Enforcer) EnsureStoreVersion(minVersion uint64) error {
	return ensureStoreVersion(e, minVersion, e.LoadPolicy)
}

// EnsureStoreVersion makes sure that the loaded policy includes every change up to
// minVersion, and reloads the policy when it does not.
func (e *SyncedEnforcer) EnsureStoreVersion(minVersion uint64) error {
	return ensureStoreVersion(e.Enforcer, minVersion, e.LoadPolicy)
}

func ensureStoreVersion(e *Enforcer, minVersion uint64, loadPolicy func() error) error {
	if e.GetStoreVersion() >= minVersion {
		return nil
	}
	if _, ok := e.adapter.(persist.VersionedAdapter); !ok {
		return ErrStoreVersionUnsupported
	}
	if err := loadPolicy(); err != nil {
		return err
	}
	if version := e.GetStoreVersion(); version < minVersion {
		return fmt.Errorf("%w: loaded %d, requested %d", ErrStoreVersionTooOld, version, minVersion)
	}
	return nil
}
