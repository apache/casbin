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
	"testing"

	"github.com/casbin/casbin/v3/effector"
	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/util"
)

const matchingFuncModel = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
`

const domainMatchingFuncModel = `
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act
`

const jsonRequestModel = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
`

type denyAllEffector struct{}

func (denyAllEffector) MergeEffects(_ string, _ []effector.Effect, _ []float64, policyIndex int, policyLength int) (effector.Effect, int, error) {
	if policyIndex == policyLength-1 {
		return effector.Deny, -1, nil
	}
	return effector.Indeterminate, -1, nil
}

func TestAddNamedMatchingFuncAfterEnforce(t *testing.T) {
	t.Run("enforcer", func(t *testing.T) {
		m, err := model.NewModelFromString(matchingFuncModel)
		if err != nil {
			t.Fatal(err)
		}
		e, err := NewEnforcer(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.AddPolicy("alice_*", "data1", "read"); err != nil {
			t.Fatal(err)
		}
		if ok, err := e.Enforce("alice_1", "data1", "read"); err != nil || ok {
			t.Fatalf("before matching func: %v %v", ok, err)
		}
		if !e.AddNamedMatchingFunc("g", "KeyMatch", util.KeyMatch) {
			t.Fatal("AddNamedMatchingFunc returned false")
		}
		if ok, err := e.Enforce("alice_1", "data1", "read"); err != nil || !ok {
			t.Fatalf("after matching func: %v %v", ok, err)
		}
	})

	t.Run("cached enforcer", func(t *testing.T) {
		m, err := model.NewModelFromString(matchingFuncModel)
		if err != nil {
			t.Fatal(err)
		}
		e, err := NewCachedEnforcer(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.AddPolicy("alice_*", "data1", "read"); err != nil {
			t.Fatal(err)
		}
		if ok, err := e.Enforce("alice_1", "data1", "read"); err != nil || ok {
			t.Fatalf("before matching func: %v %v", ok, err)
		}
		if !e.AddNamedMatchingFunc("g", "KeyMatch", util.KeyMatch) {
			t.Fatal("AddNamedMatchingFunc returned false")
		}
		if ok, err := e.Enforce("alice_1", "data1", "read"); err != nil || !ok {
			t.Fatalf("after matching func: %v %v", ok, err)
		}
	})
}

func TestAddNamedDomainMatchingFuncAfterEnforce(t *testing.T) {
	m, err := model.NewModelFromString(domainMatchingFuncModel)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewCachedEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicy("admin", "domain1", "data1", "read"); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddGroupingPolicy("alice", "admin", "*"); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || ok {
		t.Fatalf("before domain matching func: %v %v", ok, err)
	}
	if !e.AddNamedDomainMatchingFunc("g", "KeyMatch", util.KeyMatch) {
		t.Fatal("AddNamedDomainMatchingFunc returned false")
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || !ok {
		t.Fatalf("after domain matching func: %v %v", ok, err)
	}
}

func TestAddNamedLinkConditionFuncAfterEnforce(t *testing.T) {
	m, err := model.NewModelFromFile("examples/rbac_with_temporal_roles_model.conf")
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewCachedEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicies([][]string{{"admin", "data1", "read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddGroupingPolicies([][]string{{"alice", "admin", "_", "_"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || !ok {
		t.Fatalf("before link condition: %v %v", ok, err)
	}
	if !e.AddNamedLinkConditionFunc("g", "alice", "admin", func(args ...string) (bool, error) {
		return false, nil
	}) {
		t.Fatal("AddNamedLinkConditionFunc returned false")
	}
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || ok {
		t.Fatalf("after link condition: %v %v", ok, err)
	}
}

func TestSetNamedLinkConditionFuncParamsAfterEnforce(t *testing.T) {
	m, err := model.NewModelFromFile("examples/rbac_with_temporal_roles_model.conf")
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewCachedEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicies([][]string{{"admin", "data1", "read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddGroupingPolicies([][]string{{"alice", "admin", "_", "_"}}); err != nil {
		t.Fatal(err)
	}
	if !e.AddNamedLinkConditionFunc("g", "alice", "admin", func(args ...string) (bool, error) {
		return len(args) > 0 && args[0] == "true", nil
	}) {
		t.Fatal("AddNamedLinkConditionFunc returned false")
	}
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || ok {
		t.Fatalf("before link condition params: %v %v", ok, err)
	}
	if !e.SetNamedLinkConditionFuncParams("g", "alice", "admin", "true") {
		t.Fatal("SetNamedLinkConditionFuncParams returned false")
	}
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || !ok {
		t.Fatalf("after link condition params true: %v %v", ok, err)
	}
	if !e.SetNamedLinkConditionFuncParams("g", "alice", "admin", "false") {
		t.Fatal("SetNamedLinkConditionFuncParams returned false")
	}
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || ok {
		t.Fatalf("after link condition params false: %v %v", ok, err)
	}
}

func TestAddNamedDomainLinkConditionFuncAfterEnforce(t *testing.T) {
	m, err := model.NewModelFromFile("examples/rbac_with_domain_temporal_roles_model.conf")
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewCachedEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicies([][]string{{"admin", "domain1", "data1", "read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddGroupingPolicies([][]string{{"alice", "admin", "domain1", "_", "_"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || !ok {
		t.Fatalf("before domain link condition: %v %v", ok, err)
	}
	if !e.AddNamedDomainLinkConditionFunc("g", "alice", "admin", "domain1", func(args ...string) (bool, error) {
		return false, nil
	}) {
		t.Fatal("AddNamedDomainLinkConditionFunc returned false")
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || ok {
		t.Fatalf("after domain link condition: %v %v", ok, err)
	}
}

func TestSetNamedDomainLinkConditionFuncParamsAfterEnforce(t *testing.T) {
	m, err := model.NewModelFromFile("examples/rbac_with_domain_temporal_roles_model.conf")
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewCachedEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicies([][]string{{"admin", "domain1", "data1", "read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddGroupingPolicies([][]string{{"alice", "admin", "domain1", "_", "_"}}); err != nil {
		t.Fatal(err)
	}
	if !e.AddNamedDomainLinkConditionFunc("g", "alice", "admin", "domain1", func(args ...string) (bool, error) {
		return len(args) > 0 && args[0] == "true", nil
	}) {
		t.Fatal("AddNamedDomainLinkConditionFunc returned false")
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || ok {
		t.Fatalf("before domain link condition params: %v %v", ok, err)
	}
	if !e.SetNamedDomainLinkConditionFuncParams("g", "alice", "admin", "domain1", "true") {
		t.Fatal("SetNamedDomainLinkConditionFuncParams returned false")
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || !ok {
		t.Fatalf("after domain link condition params true: %v %v", ok, err)
	}
	if !e.SetNamedDomainLinkConditionFuncParams("g", "alice", "admin", "domain1", "false") {
		t.Fatal("SetNamedDomainLinkConditionFuncParams returned false")
	}
	if ok, err := e.Enforce("alice", "domain1", "data1", "read"); err != nil || ok {
		t.Fatalf("after domain link condition params false: %v %v", ok, err)
	}
}

func TestSetEffectorInvalidatesCache(t *testing.T) {
	e, err := NewCachedEnforcer("examples/basic_model.conf", "examples/basic_policy.csv")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || !ok {
		t.Fatalf("before SetEffector: %v %v", ok, err)
	}
	e.SetEffector(denyAllEffector{})
	if ok, err := e.Enforce("alice", "data1", "read"); err != nil || ok {
		t.Fatalf("after SetEffector: %v %v", ok, err)
	}
}

func TestEnableAcceptJsonRequestInvalidatesCache(t *testing.T) {
	m, err := model.NewModelFromString(jsonRequestModel)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewCachedEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicy(`{"Name":"alice"}`, "data1", "read"); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Enforce(`{"Name":"alice"}`, "data1", "read"); err != nil || !ok {
		t.Fatalf("before EnableAcceptJsonRequest: %v %v", ok, err)
	}
	e.EnableAcceptJsonRequest(true)
	if ok, err := e.Enforce(`{"Name":"alice"}`, "data1", "read"); err != nil || ok {
		t.Fatalf("after EnableAcceptJsonRequest: %v %v", ok, err)
	}
}
