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
	"regexp"
	"strings"

	"github.com/casbin/casbin/v3/model"
)

// DefaultDiffMaxRequests is the largest number of requests DiffPolicy checks by default.
const DefaultDiffMaxRequests = 1000000

var (
	diffLiteralRegex   = regexp.MustCompile(`'[^']*'|"[^"]*"`)
	diffFunctionRegex  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	diffAttributeRegex = regexp.MustCompile(`\br_[A-Za-z0-9_]+\.[A-Za-z_]`)
	diffOperatorRegex  = regexp.MustCompile(`[<>+*/%]|=~|!~`)
)

// DiffOtherValues stand for request values that appear in neither policy nor the matcher.
var DiffOtherValues = []string{"<other value 1>", "<other value 2>"}

// DiffOptions configures DiffPolicy.
type DiffOptions struct {
	// MaxRequests is the largest number of requests to check, DefaultDiffMaxRequests if 0.
	MaxRequests int
}

// DecisionChange is a request whose decision differs between the two enforcers.
type DecisionChange struct {
	// Request holds the request values in the order of the request definition.
	Request []string
	// Explain is the rule that allows the request in the enforcer that allows it.
	Explain []string
}

// PolicyDiff is the result of DiffPolicy.
type PolicyDiff struct {
	// Granted are requests that the new enforcer allows and the old one denies.
	Granted []DecisionChange
	// Revoked are requests that the old enforcer allows and the new one denies.
	Revoked []DecisionChange
	// Checked is the number of requests checked.
	Checked int
	// Complete reports whether the checked requests cover every request,
	// which holds when the matcher only compares request and policy values
	// with == and != and calls no functions other than role functions like g().
	Complete bool
	// Unsupported lists what made the result incomplete.
	Unsupported []string
}

// DiffPolicy compares the decisions of two enforcers, usually the same model with the
// policy before and after a change, and lists the requests whose decisions differ.
// Requests are built from the values in both policies and the matcher, plus DiffOtherValues.
// Only the default request, policy and matcher types (r, p, m) are compared.
// Role managers with pattern or domain matching functions are not detected and make the result incomplete.
func DiffPolicy(oldEnforcer, newEnforcer IEnforcer, options ...DiffOptions) (*PolicyDiff, error) {
	maxRequests := DefaultDiffMaxRequests
	if len(options) > 0 && options[0].MaxRequests > 0 {
		maxRequests = options[0].MaxRequests
	}

	oldModel, newModel := oldEnforcer.GetModel(), newEnforcer.GetModel()
	oldTokens, err := diffRequestTokens(oldModel)
	if err != nil {
		return nil, err
	}
	newTokens, err := diffRequestTokens(newModel)
	if err != nil {
		return nil, err
	}
	if strings.Join(oldTokens, ",") != strings.Join(newTokens, ",") {
		return nil, fmt.Errorf("request definitions differ: %v and %v", oldTokens, newTokens)
	}

	literals := map[string]bool{}
	unsupported := diffAnalyzeMatcher(oldModel, literals)
	for reason := range diffAnalyzeMatcher(newModel, literals) {
		unsupported[reason] = true
	}

	candidates, total, err := diffCandidates(oldModel, newModel, oldTokens, literals, maxRequests)
	if err != nil {
		return nil, err
	}

	diff := &PolicyDiff{Checked: total}
	indexes := make([]int, len(candidates))
	for n := 0; n < total; n++ {
		request := make([]string, len(candidates))
		rvals := make([]interface{}, len(candidates))
		for i, index := range indexes {
			request[i] = candidates[i][index]
			rvals[i] = request[i]
		}

		oldAllowed, oldExplain, err := oldEnforcer.EnforceEx(rvals...)
		if err != nil {
			return nil, err
		}
		newAllowed, newExplain, err := newEnforcer.EnforceEx(rvals...)
		if err != nil {
			return nil, err
		}
		if newAllowed && !oldAllowed {
			diff.Granted = append(diff.Granted, DecisionChange{Request: request, Explain: newExplain})
		} else if oldAllowed && !newAllowed {
			diff.Revoked = append(diff.Revoked, DecisionChange{Request: request, Explain: oldExplain})
		}

		for i := len(indexes) - 1; i >= 0; i-- {
			indexes[i]++
			if indexes[i] < len(candidates[i]) {
				break
			}
			indexes[i] = 0
		}
	}

	diff.Unsupported = sortedKeys(unsupported)
	diff.Complete = len(diff.Unsupported) == 0
	return diff, nil
}

func diffCandidates(oldModel, newModel model.Model, tokens []string, literals map[string]bool, maxRequests int) ([][]string, int, error) {
	candidates := make([][]string, len(tokens))
	total := 1
	for i, token := range tokens {
		values := map[string]bool{}
		for value := range literals {
			values[value] = true
		}
		for value := range diffPolicyValues(oldModel, token) {
			values[value] = true
		}
		for value := range diffPolicyValues(newModel, token) {
			values[value] = true
		}
		candidates[i] = append(sortedKeys(values), DiffOtherValues...)
		if total > maxRequests/len(candidates[i]) {
			return nil, 0, fmt.Errorf("more than %d requests to check, set DiffOptions.MaxRequests to check them", maxRequests)
		}
		total *= len(candidates[i])
	}
	return candidates, total, nil
}

func diffRequestTokens(m model.Model) ([]string, error) {
	if _, ok := m["r"]["r"]; !ok {
		return nil, errors.New("the model has no request definition r")
	}
	if _, ok := m["m"]["m"]; !ok {
		return nil, errors.New("the model has no matcher m")
	}
	return m["r"]["r"].Tokens, nil
}

// diffAnalyzeMatcher adds the string literals of the matcher to literals and
// returns what in the matcher DiffPolicy cannot enumerate completely.
func diffAnalyzeMatcher(m model.Model, literals map[string]bool) map[string]bool {
	unsupported := map[string]bool{}
	matcher := m["m"]["m"].Value
	for _, literal := range diffLiteralRegex.FindAllString(matcher, -1) {
		literals[literal[1:len(literal)-1]] = true
	}
	matcher = diffLiteralRegex.ReplaceAllString(matcher, "''")

	for _, match := range diffFunctionRegex.FindAllStringSubmatch(matcher, -1) {
		if _, ok := m["g"][match[1]]; !ok && match[1] != "in" {
			unsupported[fmt.Sprintf("function %s()", match[1])] = true
		}
	}
	if diffAttributeRegex.MatchString(matcher) {
		unsupported["request attributes"] = true
	}
	if operators := diffOperatorRegex.FindAllString(matcher, -1); len(operators) > 0 {
		for _, operator := range operators {
			unsupported[fmt.Sprintf("operator %s", operator)] = true
		}
	}
	return unsupported
}

// diffPolicyValues returns the values of the policy column with the same name as the
// request token, or of every policy column if there is none, and every role value.
func diffPolicyValues(m model.Model, requestToken string) map[string]bool {
	values := map[string]bool{}
	pToken := "p_" + strings.TrimPrefix(requestToken, "r_")
	for _, ast := range m["p"] {
		column := -1
		for i, token := range ast.Tokens {
			if token == pToken {
				column = i
			}
		}
		for _, rule := range ast.Policy {
			for i, value := range rule {
				if column == -1 || i == column {
					values[value] = true
				}
			}
		}
	}
	for _, ast := range m["g"] {
		for _, rule := range ast.Policy {
			for _, value := range rule {
				values[value] = true
			}
		}
	}
	return values
}
