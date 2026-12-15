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
	"reflect"
	"testing"

	"github.com/casbin/casbin/v3/log"
)

func TestPolicyVersionAndHash(t *testing.T) {
	e, err := NewEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	version := e.GetPolicyVersion()
	hash := e.GetPolicyHash()
	modelHash := e.GetModelHash()
	if len(hash) != 64 || len(modelHash) != 64 {
		t.Fatalf("unexpected hash lengths: %q, %q", hash, modelHash)
	}

	if _, err = e.RemovePolicy("alice", "data1", "read"); err != nil {
		t.Fatal(err)
	}
	if e.GetPolicyVersion() <= version {
		t.Errorf("policy version did not increase after RemovePolicy")
	}
	if e.GetPolicyHash() == hash {
		t.Errorf("policy hash did not change after RemovePolicy")
	}
	if e.GetModelHash() != modelHash {
		t.Errorf("model hash changed after RemovePolicy")
	}

	if _, err = e.AddPolicy("alice", "data1", "read"); err != nil {
		t.Fatal(err)
	}
	if e.GetPolicyHash() != hash {
		t.Errorf("policy hash should not depend on rule order")
	}

	if _, err = e.AddGroupingPolicy("bob", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	if e.GetPolicyHash() == hash {
		t.Errorf("policy hash did not change after AddGroupingPolicy")
	}

	other, err := NewEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.AddGroupingPolicy("bob", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	if other.GetPolicyHash() != e.GetPolicyHash() || other.GetModelHash() != e.GetModelHash() {
		t.Errorf("enforcers with the same model and rules should have the same hashes")
	}

	if err = other.LoadPolicy(); err != nil {
		t.Fatal(err)
	}
	if other.GetPolicyHash() != hash {
		t.Errorf("policy hash after LoadPolicy should match the file")
	}

	basic, err := NewEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	if basic.GetModelHash() == modelHash {
		t.Errorf("different models should have different hashes")
	}
}

func TestEnforceWithEvidence(t *testing.T) {
	e, err := NewSyncedEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.SetInstanceID("node-1")

	evidence, err := e.EnforceWithEvidence("alice", "data2", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !evidence.Allowed {
		t.Errorf("alice should be allowed to read data2")
	}
	if len(evidence.Explain) != 3 || evidence.Explain[0] != "data2_admin" {
		t.Errorf("unexpected explain: %v", evidence.Explain)
	}
	if evidence.PolicyVersion != e.GetPolicyVersion() || evidence.PolicyHash != e.GetPolicyHash() || evidence.ModelHash != e.GetModelHash() {
		t.Errorf("evidence does not match the enforcer state")
	}
	if evidence.InstanceID != "node-1" || evidence.Time.IsZero() || len(evidence.RequestHash) != 64 {
		t.Errorf("unexpected evidence: %+v", evidence)
	}

	same, err := e.EnforceWithEvidence("alice", "data2", "read")
	if err != nil {
		t.Fatal(err)
	}
	if same.RequestHash != evidence.RequestHash {
		t.Errorf("the same request should have the same request hash")
	}

	if _, err = e.DeleteRoleForUser("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	revoked, err := e.EnforceWithEvidence("alice", "data2", "read")
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Allowed || len(revoked.Explain) != 0 {
		t.Errorf("alice should be denied after the role is removed: %+v", revoked)
	}
	if revoked.PolicyVersion <= evidence.PolicyVersion || revoked.PolicyHash == evidence.PolicyHash {
		t.Errorf("evidence after the revocation should show a new policy")
	}
}

func TestLogEntryEvidence(t *testing.T) {
	e, err := NewEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	e.SetInstanceID("node-1")

	var entries []*log.LogEntry
	logger := log.NewDefaultLogger()
	if err = logger.SetLogCallback(func(entry *log.LogEntry) error {
		entries = append(entries, entry)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.SetLogger(logger)

	if _, err = e.Enforce("alice", "data2", "read"); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicy("eve", "data3", "read"); err != nil {
		t.Fatal(err)
	}
	if err = e.LoadPolicy(); err != nil {
		t.Fatal(err)
	}

	if len(entries) != 3 {
		t.Fatalf("expected 3 log entries, got %d", len(entries))
	}
	enforceEntry, addEntry, loadEntry := entries[0], entries[1], entries[2]
	if enforceEntry.PolicyHash == "" || enforceEntry.ModelHash == "" || enforceEntry.RequestHash == "" || enforceEntry.InstanceID != "node-1" {
		t.Errorf("enforce entry is missing evidence: %+v", enforceEntry)
	}
	if len(enforceEntry.Rules) != 1 || enforceEntry.Rules[0][0] != "data2_admin" {
		t.Errorf("enforce entry should record the matched rule: %v", enforceEntry.Rules)
	}
	if addEntry.PolicyVersion <= enforceEntry.PolicyVersion || addEntry.InstanceID != "node-1" {
		t.Errorf("addPolicy entry should record the new policy version: %+v", addEntry)
	}
	if loadEntry.PolicyHash != e.GetPolicyHash() {
		t.Errorf("loadPolicy entry should record the loaded policy hash")
	}
}

func TestEnforceWithEvidenceObligations(t *testing.T) {
	e, err := NewEnforcer("examples/obligation_model.conf", "examples/obligation_policy.csv")
	if err != nil {
		t.Fatal(err)
	}

	evidence, err := e.EnforceWithEvidence("alice", "vehicle/trip", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !evidence.Allowed || !reflect.DeepEqual(evidence.Obligations, []string{"delete_after_30d", "mask_location"}) {
		t.Errorf("unexpected obligations: %+v", evidence)
	}

	evidence, err = e.EnforceWithEvidence("bob", "vehicle/trip", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !evidence.Allowed || len(evidence.Obligations) != 0 {
		t.Errorf("a rule without obligations should return none: %+v", evidence)
	}

	evidence, err = e.EnforceWithEvidence("eve", "vehicle/trip", "read")
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Allowed || len(evidence.Obligations) != 0 {
		t.Errorf("a denied request without a deciding rule should return no obligations: %+v", evidence)
	}
}
