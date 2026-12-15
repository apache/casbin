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
	"reflect"
	"sync"
	"testing"

	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/persist"
)

// versionedTestAdapter is an in-memory storage shared by several enforcers
// that counts every change.
type versionedTestAdapter struct {
	mu      sync.Mutex
	rules   [][]string
	version uint64
}

func (a *versionedTestAdapter) LoadPolicy(m model.Model) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, rule := range a.rules {
		if err := persist.LoadPolicyArray(rule, m); err != nil {
			return err
		}
	}
	return nil
}

func (a *versionedTestAdapter) SavePolicy(model.Model) error {
	return errors.New(notImplemented)
}

func (a *versionedTestAdapter) AddPolicy(_ string, ptype string, rule []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rules = append(a.rules, append([]string{ptype}, rule...))
	a.version++
	return nil
}

func (a *versionedTestAdapter) RemovePolicy(_ string, ptype string, rule []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	target := append([]string{ptype}, rule...)
	for i, r := range a.rules {
		if reflect.DeepEqual(r, target) {
			a.rules = append(a.rules[:i], a.rules[i+1:]...)
			a.version++
			return nil
		}
	}
	return nil
}

func (a *versionedTestAdapter) RemoveFilteredPolicy(string, string, int, ...string) error {
	return errors.New(notImplemented)
}

func (a *versionedTestAdapter) GetStoreVersion() (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.version, nil
}

func TestEnsureStoreVersion(t *testing.T) {
	adapter := &versionedTestAdapter{
		rules: [][]string{
			{"p", "alice", "data1", "read"},
			{"p", "data2_admin", "data2", "read"},
			{"g", "alice", "data2_admin"},
		},
		version: 7,
	}
	a, err := NewSyncedEnforcer("examples/rbac_model.conf", adapter)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSyncedEnforcer("examples/rbac_model.conf", adapter)
	if err != nil {
		t.Fatal(err)
	}
	if a.GetStoreVersion() != 7 || b.GetStoreVersion() != 7 {
		t.Fatalf("store versions after loading: %d, %d", a.GetStoreVersion(), b.GetStoreVersion())
	}

	if _, err = a.DeleteRoleForUser("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	version, err := a.GetLatestStoreVersion()
	if err != nil {
		t.Fatal(err)
	}
	if version != 8 || a.GetStoreVersion() != 7 {
		t.Errorf("a local change should not move the loaded store version: latest %d, loaded %d", version, a.GetStoreVersion())
	}

	if ok, _ := b.Enforce("alice", "data2", "read"); !ok {
		t.Fatalf("b has not reloaded yet and should still allow alice")
	}
	if err = b.EnsureStoreVersion(version); err != nil {
		t.Fatal(err)
	}
	evidence, err := b.EnforceWithEvidence("alice", "data2", "read")
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Allowed || evidence.StoreVersion != 8 {
		t.Errorf("b should deny alice after loading store version 8: %+v", evidence)
	}

	policyVersion := b.GetPolicyVersion()
	if err = b.EnsureStoreVersion(8); err != nil || b.GetPolicyVersion() != policyVersion {
		t.Errorf("an enforcer that is new enough should not reload: %v", err)
	}
	if err = b.EnsureStoreVersion(9); !errors.Is(err, ErrStoreVersionTooOld) {
		t.Errorf("expected ErrStoreVersionTooOld, got %v", err)
	}

	plain, err := NewEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	if err = plain.EnsureStoreVersion(1); !errors.Is(err, ErrStoreVersionUnsupported) {
		t.Errorf("expected ErrStoreVersionUnsupported, got %v", err)
	}
	if _, err = plain.GetLatestStoreVersion(); !errors.Is(err, ErrStoreVersionUnsupported) {
		t.Errorf("expected ErrStoreVersionUnsupported, got %v", err)
	}
}
