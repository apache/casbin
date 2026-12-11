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
	"fmt"
	"math/rand"
	"reflect"
	"testing"

	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/casbin/v3/util"
)

const matcherIndexRequest = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _
`

func TestMatcherIndexMatchesFullScan(t *testing.T) {
	cases := []struct {
		name    string
		model   string
		domains bool
		pattern bool
		indexed bool
	}{
		{name: "rbac", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`},
		{name: "deny", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`},
		{name: "deny-override", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`},
		{name: "priority", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`},
		{name: "resource-roles", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act`},
		{name: "keymatch", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && regexMatch(r.act, p.act)`},
		{name: "equality", indexed: true, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = p.sub == r.sub && r.obj == p.obj && r.act == p.act`},
		{name: "disjunction", indexed: false, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj || r.sub == "u1"`},
		{name: "pattern", indexed: true, pattern: true, model: matcherIndexRequest + `
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act`},
		{name: "domains", indexed: true, domains: true, model: `
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act, eft

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act`},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for seed := int64(0); seed < 5; seed++ {
				testMatcherIndexSeed(t, c.model, c.domains, c.pattern, c.indexed, seed)
			}
		})
	}
}

func testMatcherIndexSeed(t *testing.T, modelText string, domains bool, pattern bool, indexed bool, seed int64) {
	m, err := model.NewModelFromString(modelText)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEnforcer(m)
	if err != nil {
		t.Fatal(err)
	}
	if pattern {
		e.AddNamedMatchingFunc("g", "KeyMatch", util.KeyMatch)
	}

	rnd := rand.New(rand.NewSource(seed))
	pick := func(prefix string, n int) string { return fmt.Sprintf("%s%d", prefix, rnd.Intn(n)) }
	subject := func() string {
		if pattern && rnd.Intn(5) == 0 {
			return "r*"
		}
		if rnd.Intn(2) == 0 {
			return pick("u", 30)
		}
		return pick("r", 20)
	}
	effects := []string{"allow", "allow", "allow", "deny", "unknown"}
	acts := []string{"read", "write", "read|write"}

	var rules [][]string
	for i := 0; i < 300; i++ {
		obj := pick("o", 10)
		if rnd.Intn(4) == 0 {
			obj = "/" + pick("o", 10) + "/*"
		}
		rule := []string{subject(), obj, acts[rnd.Intn(len(acts))], effects[rnd.Intn(len(effects))]}
		if domains {
			rule = []string{subject(), pick("d", 3), pick("o", 10), acts[rnd.Intn(2)], effects[rnd.Intn(len(effects))]}
		}
		rules = append(rules, rule)
	}
	if _, err = e.AddPolicies(rules); err != nil {
		t.Fatal(err)
	}

	var links [][]string
	for i := 0; i < 120; i++ {
		link := []string{subject(), pick("r", 20)}
		if domains {
			link = append(link, pick("d", 3))
		}
		links = append(links, link)
	}
	if _, err = e.AddGroupingPolicies(links); err != nil {
		t.Fatal(err)
	}
	if !domains {
		var objLinks [][]string
		for i := 0; i < 20; i++ {
			objLinks = append(objLinks, []string{pick("o", 10), pick("o", 10)})
		}
		if _, err = e.AddNamedGroupingPolicies("g2", objLinks); err != nil {
			t.Fatal(err)
		}
	}

	plan := e.getMatcherIndexPlan(e.model["m"]["m"].Value, "r", "p")
	if (plan != nil) != indexed {
		t.Fatalf("plan = %v, want indexed %v", plan, indexed)
	}

	for i := 0; i < 200; i++ {
		var request []interface{}
		obj := pick("o", 10)
		if rnd.Intn(3) == 0 {
			obj = "/" + pick("o", 10) + "/x"
		}
		if domains {
			request = []interface{}{subject(), pick("d", 3), obj, acts[rnd.Intn(2)]}
		} else {
			request = []interface{}{subject(), obj, acts[rnd.Intn(2)]}
		}
		if rnd.Intn(10) == 0 {
			request[0] = "nobody"
		}

		e.disableMatcherIndex = true
		want, wantExplain, wantErr := e.EnforceEx(request...)
		e.disableMatcherIndex = false
		got, gotExplain, gotErr := e.EnforceEx(request...)

		if want != got || !reflect.DeepEqual(wantExplain, gotExplain) || (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("seed %d, request %v: full scan %v %v %v, indexed %v %v %v",
				seed, request, want, wantExplain, wantErr, got, gotExplain, gotErr)
		}

		if rnd.Intn(20) == 0 {
			link := links[rnd.Intn(len(links))]
			if _, err = e.RemoveGroupingPolicy(link); err != nil {
				t.Fatal(err)
			}
		}
		if rnd.Intn(20) == 0 {
			rule := rules[rnd.Intn(len(rules))]
			if _, err = e.RemovePolicy(rule); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestSplitTopLevelConjuncts(t *testing.T) {
	cases := []struct {
		exp  string
		want []string
	}{
		{`g(r_sub, p_sub) && r_obj == p_obj`, []string{`g(r_sub, p_sub)`, `r_obj == p_obj`}},
		{`(a && b) && keyMatch(r_obj, "x&&y")`, []string{`(a && b)`, `keyMatch(r_obj, "x&&y")`}},
		{`a && b || c`, nil},
		{`a ? b : c`, nil},
		{`a && "x||y"`, []string{`a`, `"x||y"`}},
	}
	for _, c := range cases {
		got, ok := splitTopLevelConjuncts(c.exp)
		if c.want == nil {
			if ok {
				t.Errorf("%s: got %v, want not splittable", c.exp, got)
			}
			continue
		}
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v %v, want %v", c.exp, got, ok, c.want)
		}
	}
}
