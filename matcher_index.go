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
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/casbin/casbin/v3/effector"
	"github.com/casbin/casbin/v3/model"
	"github.com/casbin/govaluate"
)

var (
	matcherIndexCallRegex  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*(?:,\s*("[^"\\]*"|'[^'\\]*'|[A-Za-z0-9_]+)\s*)?\)$`)
	matcherIndexEqualRegex = regexp.MustCompile(`^([A-Za-z0-9_]+)\s*==\s*([A-Za-z0-9_]+)$`)
)

// matcherIndexTerm is a top-level conjunct of the matcher that can only be true
// for rules whose policy field holds one of a known set of names:
// g(r_x, p_y[, domain]) holds only for p_y in the roles linked to r_x, and
// r_x == p_y only for p_y equal to r_x.
type matcherIndexTerm struct {
	gName         string
	requestIndex  int
	policyIndex   int
	domainRequest int
	domainLiteral string
	hasDomain     bool
}

type matcherIndexPlan struct {
	terms []matcherIndexTerm
}

type matcherIndexKey struct {
	expString string
	rType     string
	pType     string
}

type policyValueKey struct {
	pType string
	field int
}

// policyValueIndex maps the value of one policy field to the positions of the
// rules that hold it, in policy order.
type policyValueIndex struct {
	ast     *model.Assertion
	version uint64
	length  int
	valid   bool
	buckets map[string][]int
}

// minIndexedPolicySize is the smallest policy that is filtered through the
// matcher index; scanning fewer rules costs less than finding the candidates.
const minIndexedPolicySize = 16

type linkedRoleGetter interface {
	GetLinkedRoles(name string, domains ...string) ([]string, bool)
}

func (e *Enforcer) getMatcherIndexPlan(expString string, rType string, pType string) *matcherIndexPlan {
	key := matcherIndexKey{expString: expString, rType: rType, pType: pType}
	if value, ok := e.matcherIndexPlans.Load(key); ok {
		return value.(*matcherIndexPlan)
	}
	plan := e.analyzeMatcherIndex(expString, rType, pType)
	e.matcherIndexPlans.Store(key, plan)
	return plan
}

func (e *Enforcer) analyzeMatcherIndex(expString string, rType string, pType string) *matcherIndexPlan {
	rAssertion, ok := e.model["r"][rType]
	if !ok {
		return nil
	}
	pAssertion, ok := e.model["p"][pType]
	if !ok {
		return nil
	}
	conjuncts, ok := splitTopLevelConjuncts(expString)
	if !ok {
		return nil
	}

	var terms []matcherIndexTerm
	for i := 0; i < len(conjuncts); i++ {
		conjunct := trimOuterParentheses(conjuncts[i])
		if inner, ok := splitTopLevelConjuncts(conjunct); ok && len(inner) > 1 {
			conjuncts = append(conjuncts, inner...)
			continue
		}

		if m := matcherIndexCallRegex.FindStringSubmatch(conjunct); m != nil {
			if term, ok := e.parseIndexCall(m, rAssertion.Tokens, pAssertion.Tokens); ok {
				terms = append(terms, term)
			}
			continue
		}

		if m := matcherIndexEqualRegex.FindStringSubmatch(conjunct); m != nil {
			left, right := m[1], m[2]
			requestIndex := indexOfToken(rAssertion.Tokens, left)
			policyIndex := indexOfToken(pAssertion.Tokens, right)
			if requestIndex == -1 || policyIndex == -1 {
				requestIndex = indexOfToken(rAssertion.Tokens, right)
				policyIndex = indexOfToken(pAssertion.Tokens, left)
			}
			if requestIndex == -1 || policyIndex == -1 {
				continue
			}
			terms = append(terms, matcherIndexTerm{requestIndex: requestIndex, policyIndex: policyIndex, domainRequest: -1})
		}
	}

	if len(terms) == 0 {
		return nil
	}
	return &matcherIndexPlan{terms: terms}
}

// parseIndexCall reads a g(r_x, p_y[, domain]) call matched by
// matcherIndexCallRegex.
func (e *Enforcer) parseIndexCall(m []string, rTokens []string, pTokens []string) (matcherIndexTerm, bool) {
	term := matcherIndexTerm{
		gName:         m[1],
		requestIndex:  indexOfToken(rTokens, m[2]),
		policyIndex:   indexOfToken(pTokens, m[3]),
		domainRequest: -1,
	}
	if _, ok := e.model["g"][term.gName]; !ok || term.requestIndex == -1 || term.policyIndex == -1 {
		return term, false
	}
	if m[4] == "" {
		return term, true
	}

	term.hasDomain = true
	if m[4][0] == '"' || m[4][0] == '\'' {
		term.domainLiteral = m[4][1 : len(m[4])-1]
		return term, true
	}
	term.domainRequest = indexOfToken(rTokens, m[4])
	return term, term.domainRequest != -1
}

func indexOfToken(tokens []string, token string) int {
	for i, t := range tokens {
		if t == token {
			return i
		}
	}
	return -1
}

// splitTopLevelConjuncts splits expString at the && operators outside
// parentheses and string literals. It returns false when another operator
// with a lower precedence than && appears at the top level.
func splitTopLevelConjuncts(expString string) ([]string, bool) {
	var conjuncts []string
	depth := 0
	start := 0
	for i := 0; i < len(expString); i++ {
		c := expString[i]
		switch c {
		case '"', '\'', '`':
			j := i + 1
			for j < len(expString) && expString[j] != c {
				if expString[j] == '\\' && c != '`' {
					j++
				}
				j++
			}
			if j >= len(expString) {
				return nil, false
			}
			i = j
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return nil, false
			}
		case '&':
			if depth == 0 && i+1 < len(expString) && expString[i+1] == '&' {
				conjuncts = append(conjuncts, strings.TrimSpace(expString[start:i]))
				i++
				start = i + 1
			}
		case '|':
			if depth == 0 && i+1 < len(expString) && expString[i+1] == '|' {
				return nil, false
			}
		case '?', ':':
			if depth == 0 {
				return nil, false
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	return append(conjuncts, strings.TrimSpace(expString[start:])), true
}

// trimOuterParentheses removes parentheses that enclose the whole expression.
func trimOuterParentheses(s string) string {
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		enclosed := true
		for i := 0; i < len(s)-1; i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 {
				enclosed = false
				break
			}
		}
		if !enclosed {
			return s
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func (e *Enforcer) getPolicyValueIndex(pType string, field int, ast *model.Assertion) *policyValueIndex {
	key := policyValueKey{pType: pType, field: field}
	if value, ok := e.policyValueIndexes.Load(key); ok {
		idx := value.(*policyValueIndex)
		if idx.ast == ast && idx.version == ast.PolicyVersion && idx.length == len(ast.Policy) {
			return idx
		}
	}

	e.policyValueIndexMu.Lock()
	defer e.policyValueIndexMu.Unlock()
	if value, ok := e.policyValueIndexes.Load(key); ok {
		idx := value.(*policyValueIndex)
		if idx.ast == ast && idx.version == ast.PolicyVersion && idx.length == len(ast.Policy) {
			return idx
		}
	}

	idx := &policyValueIndex{
		ast:     ast,
		version: ast.PolicyVersion,
		length:  len(ast.Policy),
		valid:   true,
		buckets: make(map[string][]int),
	}
	for i, rule := range ast.Policy {
		if len(rule) != len(ast.Tokens) {
			idx.valid = false
			idx.buckets = nil
			break
		}
		idx.buckets[rule[field]] = append(idx.buckets[rule[field]], i)
	}
	e.policyValueIndexes.Store(key, idx)
	return idx
}

// matcherIndexCandidates returns, in policy order, the rules that the matcher
// can match for this request. It returns false when every rule has to be
// evaluated.
func (e *Enforcer) matcherIndexCandidates(plan *matcherIndexPlan, pType string, rvals []interface{}) ([]int, bool) {
	ast := e.model["p"][pType]

	var bestIndex *policyValueIndex
	var bestNames []string
	bestCount := -1
	for _, term := range plan.terms {
		if term.requestIndex >= len(rvals) {
			continue
		}
		name, ok := rvals[term.requestIndex].(string)
		if !ok {
			continue
		}

		names, ok := e.linkedNames(term, name, rvals)
		if !ok {
			continue
		}

		idx := e.getPolicyValueIndex(pType, term.policyIndex, ast)
		if !idx.valid {
			return nil, false
		}
		count := 0
		for _, n := range names {
			count += len(idx.buckets[n])
		}
		if bestCount == -1 || count < bestCount {
			bestIndex, bestNames, bestCount = idx, names, count
		}
		if bestCount == 0 {
			break
		}
	}

	if bestCount == -1 {
		return nil, false
	}
	var candidates []int
	merged := false
	for _, n := range bestNames {
		list := bestIndex.buckets[n]
		switch {
		case len(list) == 0:
		case candidates == nil:
			candidates = list
		default:
			if !merged {
				candidates = append(make([]int, 0, bestCount), candidates...)
				merged = true
			}
			candidates = append(candidates, list...)
		}
	}
	if merged {
		sort.Ints(candidates)
	}
	return candidates, true
}

// linkedNames returns the policy values for which the term can be true.
func (e *Enforcer) linkedNames(term matcherIndexTerm, name string, rvals []interface{}) ([]string, bool) {
	if term.gName == "" {
		return []string{name}, true
	}

	gAssertion := e.model["g"][term.gName]
	if gAssertion == nil || gAssertion.RM == nil || gAssertion.CondRM != nil {
		return nil, false
	}
	getter, ok := gAssertion.RM.(linkedRoleGetter)
	if !ok {
		return nil, false
	}
	if !term.hasDomain {
		return getter.GetLinkedRoles(name)
	}

	domain := term.domainLiteral
	if term.domainRequest != -1 {
		if term.domainRequest >= len(rvals) {
			return nil, false
		}
		if domain, ok = rvals[term.domainRequest].(string); !ok {
			return nil, false
		}
	}
	return getter.GetLinkedRoles(name, domain)
}

func (e *Enforcer) resetMatcherIndexes() {
	e.matcherIndexPlans = sync.Map{}
	e.policyValueIndexes = sync.Map{}
}

// enforceCandidates evaluates only the candidate rules. The rules left out
// cannot match, so the default effector reaches the same decision when it
// merges the candidates as a policy of their own.
func (e *Enforcer) enforceCandidates(expression *govaluate.EvaluableExpression, parameters *enforceParameters, pType string, pTokens map[string]int, effectExpr string, candidates []int) (effector.Effect, int, error) {
	n := len(candidates)
	if n == 0 {
		return e.eft.MergeEffects(effectExpr, []effector.Effect{effector.Indeterminate}, []float64{0}, 0, 1)
	}

	policy := e.model["p"][pType].Policy
	policyEffects := make([]effector.Effect, n)
	matcherResults := make([]float64, n)
	eftIndex, hasEft := pTokens[pType+"_eft"]

	effect := effector.Indeterminate
	explainIndex := -1
	for i, policyIndex := range candidates {
		pvals := policy[policyIndex]
		policyEffects[i] = effector.Allow
		if hasEft {
			switch pvals[eftIndex] {
			case "allow":
			case "deny":
				policyEffects[i] = effector.Deny
			default:
				policyEffects[i] = effector.Indeterminate
			}
		}

		parameters.pVals = pvals
		result, err := expression.Eval(*parameters)
		if err != nil {
			return effector.Indeterminate, -1, err
		}
		switch result := result.(type) {
		case bool:
			if result {
				matcherResults[i] = 1
			}
		case float64:
			if result != 0 {
				matcherResults[i] = 1
			}
		default:
			return effector.Indeterminate, -1, errors.New("matcher result should be bool, int or float")
		}

		effect, explainIndex, err = e.eft.MergeEffects(effectExpr, policyEffects, matcherResults, i, n)
		if err != nil {
			return effector.Indeterminate, -1, err
		}
		if effect != effector.Indeterminate {
			break
		}
	}

	if explainIndex >= 0 && explainIndex < n {
		explainIndex = candidates[explainIndex]
	} else {
		explainIndex = -1
	}
	return effect, explainIndex, nil
}
