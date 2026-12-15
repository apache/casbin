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
	"strings"
	"testing"

	"github.com/casbin/casbin/v3/model"
)

func newDiffEnforcer(t *testing.T, modelPath, policyPath string) *Enforcer {
	t.Helper()
	e, err := NewEnforcer(modelPath, policyPath)
	if err != nil {
		t.Fatal(err)
	}
	e.EnableAutoSave(false)
	return e
}

func diffRequests(changes []DecisionChange) []string {
	requests := []string{}
	for _, change := range changes {
		requests = append(requests, strings.Join(change.Request, ","))
	}
	return requests
}

func TestDiffPolicyRBAC(t *testing.T) {
	oldEnforcer := newDiffEnforcer(t, "examples/rbac_model.conf", "examples/rbac_policy.csv")
	newEnforcer := newDiffEnforcer(t, "examples/rbac_model.conf", "examples/rbac_policy.csv")
	if _, err := newEnforcer.DeleteRoleForUser("alice", "data2_admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := newEnforcer.AddPolicy("bob", "data1", "write"); err != nil {
		t.Fatal(err)
	}

	diff, err := DiffPolicy(oldEnforcer, newEnforcer)
	if err != nil {
		t.Fatal(err)
	}
	if !diff.Complete || len(diff.Unsupported) != 0 {
		t.Errorf("an RBAC model should be compared completely: %v", diff.Unsupported)
	}
	if got := diffRequests(diff.Granted); !reflect.DeepEqual(got, []string{"bob,data1,write"}) {
		t.Errorf("unexpected granted requests: %v", got)
	}
	if got := diffRequests(diff.Revoked); !reflect.DeepEqual(got, []string{"alice,data2,read", "alice,data2,write"}) {
		t.Errorf("unexpected revoked requests: %v", got)
	}
	if !reflect.DeepEqual(diff.Granted[0].Explain, []string{"bob", "data1", "write"}) {
		t.Errorf("unexpected explain: %v", diff.Granted[0].Explain)
	}

	same, err := DiffPolicy(oldEnforcer, oldEnforcer)
	if err != nil {
		t.Fatal(err)
	}
	if len(same.Granted) != 0 || len(same.Revoked) != 0 || same.Checked == 0 {
		t.Errorf("an enforcer should not differ from itself: %+v", same)
	}
}

func TestDiffPolicyMatcherChange(t *testing.T) {
	oldEnforcer := newDiffEnforcer(t, "examples/set_match_model.conf", "examples/set_match_policy.csv")
	m, err := model.NewModelFromString(strings.Replace(oldEnforcer.GetModel().ToText(), "setContains", "setIntersects", 1))
	if err != nil {
		t.Fatal(err)
	}
	newEnforcer := newDiffEnforcer(t, "examples/set_match_model.conf", "examples/set_match_policy.csv")
	newEnforcer.SetModel(m)
	if err = newEnforcer.LoadPolicy(); err != nil {
		t.Fatal(err)
	}

	diff, err := DiffPolicy(oldEnforcer, newEnforcer)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Complete || !reflect.DeepEqual(diff.Unsupported, []string{"function setContains()", "function setIntersects()"}) {
		t.Errorf("unexpected unsupported: %v", diff.Unsupported)
	}
	if got := diffRequests(diff.Granted); !reflect.DeepEqual(got, []string{"alice,vehicle_data,speed, battery, location"}) {
		t.Errorf("unexpected granted requests: %v", got)
	}
}

func TestDiffPolicyErrors(t *testing.T) {
	rbac := newDiffEnforcer(t, "examples/rbac_model.conf", "examples/rbac_policy.csv")
	if _, err := DiffPolicy(rbac, rbac, DiffOptions{MaxRequests: 10}); err == nil {
		t.Errorf("expected an error when there are too many requests")
	}
	domains := newDiffEnforcer(t, "examples/rbac_with_domains_model.conf", "examples/rbac_with_domains_policy.csv")
	if _, err := DiffPolicy(rbac, domains); err == nil {
		t.Errorf("expected an error when the request definitions differ")
	}
}
