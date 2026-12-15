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

	"github.com/casbin/casbin/v3/model"
)

func newReviewEnforcer(t *testing.T, effect string, rules [][]string) *Enforcer {
	t.Helper()
	m, err := model.NewModelFromString(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[policy_effect]
e = ` + effect + `

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
`)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.AddPolicies(rules); err != nil {
		t.Fatal(err)
	}
	return e
}

func testDecision(t *testing.T, e *Enforcer, sub string, decision Decision, explainEft string) {
	t.Helper()
	evidence, err := e.EnforceWithEvidence(sub, "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Decision != decision || evidence.Allowed != (decision == DecisionAllow) {
		t.Errorf("%s: decision %s, allowed %v, supposed to be %s", sub, evidence.Decision, evidence.Allowed, decision)
	}
	if explainEft != "" && (len(evidence.Explain) != 4 || evidence.Explain[3] != explainEft) {
		t.Errorf("%s: explain %v, supposed to be a %s rule", sub, evidence.Explain, explainEft)
	}
	allowed, err := e.Enforce(sub, "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if allowed != evidence.Allowed {
		t.Errorf("%s: Enforce returned %v, EnforceWithEvidence %v", sub, allowed, evidence.Allowed)
	}
}

func TestReviewEffect(t *testing.T) {
	rules := [][]string{
		{"alice", "data1", "read", "review"},
		{"bob", "data1", "read", "review"},
		{"bob", "data1", "read", "allow"},
		{"carol", "data1", "read", "review"},
		{"carol", "data1", "read", "deny"},
	}

	e := newReviewEnforcer(t, "some(where (p.eft == allow)) && !some(where (p.eft == deny))", rules)
	testDecision(t, e, "alice", DecisionReview, "review")
	testDecision(t, e, "bob", DecisionAllow, "allow")
	testDecision(t, e, "carol", DecisionDeny, "deny")
	testDecision(t, e, "dave", DecisionDeny, "")

	e = newReviewEnforcer(t, "some(where (p.eft == allow))", rules[:3])
	testDecision(t, e, "alice", DecisionReview, "review")
	testDecision(t, e, "bob", DecisionAllow, "allow")
	testDecision(t, e, "dave", DecisionDeny, "")

	e = newReviewEnforcer(t, "!some(where (p.eft == deny))", rules)
	testDecision(t, e, "alice", DecisionReview, "review")
	testDecision(t, e, "carol", DecisionDeny, "deny")
	testDecision(t, e, "dave", DecisionAllow, "")

	e = newReviewEnforcer(t, "priority(p.eft) || deny", [][]string{
		{"alice", "data1", "read", "review"},
		{"alice", "data1", "read", "allow"},
		{"bob", "data1", "read", "allow"},
		{"bob", "data1", "read", "review"},
	})
	testDecision(t, e, "alice", DecisionReview, "review")
	testDecision(t, e, "bob", DecisionAllow, "allow")
}
