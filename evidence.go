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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"reflect"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/casbin/casbin/v3/effector"
)

const casbinModulePath = "github.com/casbin/casbin/v3"

// Decision is the outcome of a request.
type Decision string

// Values of Decision.
const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
	// DecisionReview means that the request is allowed only after it is approved,
	// because the rule that decided it has the eft "review". Enforce returns false for it.
	DecisionReview Decision = "review"
)

func decisionOf(effect effector.Effect) Decision {
	switch effect {
	case effector.Allow:
		return DecisionAllow
	case effector.Review:
		return DecisionReview
	case effector.Indeterminate, effector.Deny:
		return DecisionDeny
	default:
		return DecisionDeny
	}
}

// Evidence records what a decision was made from, so that it can be audited
// and linked to the policy change that produced it.
type Evidence struct {
	// Allowed is the decision, false when Decision is DecisionReview.
	Allowed bool
	// Decision is DecisionAllow, DecisionDeny or DecisionReview.
	Decision Decision
	// Explain is the policy rule that decided the request, if any.
	Explain []string
	// Obligations are the comma-separated values of the obl field of the deciding rule,
	// like "delete_after_30d, mask_location" in a policy defined as p = sub, obj, act, obl.
	// Casbin only returns them; the caller has to carry them out.
	Obligations []string
	// PolicyVersion is the value of GetPolicyVersion when the decision was made.
	PolicyVersion uint64
	// StoreVersion is the value of GetStoreVersion when the decision was made.
	StoreVersion uint64
	// PolicyHash is the value of GetPolicyHash when the decision was made.
	PolicyHash string
	// ModelHash is the value of GetModelHash when the decision was made.
	ModelHash string
	// RequestHash is the SHA-256 of the request values encoded as JSON.
	RequestHash string
	// EngineVersion is the version of the Casbin module that made the decision.
	EngineVersion string
	// InstanceID is the value set with SetInstanceID.
	InstanceID string
	// Time is when the decision was made.
	Time time.Time
}

type evidenceState struct {
	mu         sync.Mutex
	key        evidenceKey
	hasHashes  bool
	policyHash string
	modelHash  string
	instanceID string
}

type evidenceKey struct {
	version       uint64
	model         uintptr
	policyVersion uint64
	policyCount   int
}

var (
	engineVersionOnce sync.Once
	engineVersion     string
)

// GetPolicyVersion returns a counter that increases whenever the model, the policy
// or another setting that can change a decision changes in this enforcer.
// It is local to the enforcer: use GetPolicyHash to compare enforcers.
func (e *Enforcer) GetPolicyVersion() uint64 {
	return e.getPolicyVersion()
}

// GetPolicyHash returns the SHA-256 of all policy and grouping policy rules.
// Rules are hashed in sorted order, so enforcers that loaded the same rules
// return the same hash no matter in which order the rules were added.
func (e *Enforcer) GetPolicyHash() string {
	policyHash, _ := e.getHashes()
	return policyHash
}

// GetModelHash returns the SHA-256 of the model definitions.
func (e *Enforcer) GetModelHash() string {
	_, modelHash := e.getHashes()
	return modelHash
}

// SetInstanceID sets the identifier of this enforcer that is put into evidence and log entries.
func (e *Enforcer) SetInstanceID(id string) {
	e.evidence.mu.Lock()
	e.evidence.instanceID = id
	e.evidence.mu.Unlock()
}

// GetInstanceID returns the identifier set with SetInstanceID.
func (e *Enforcer) GetInstanceID() string {
	e.evidence.mu.Lock()
	defer e.evidence.mu.Unlock()
	return e.evidence.instanceID
}

// EnforceWithEvidence decides a request like Enforce and returns the decision
// together with the policy version, the hashes and the rule it was made from.
func (e *Enforcer) EnforceWithEvidence(rvals ...interface{}) (*Evidence, error) {
	evidence := e.newEvidence(rvals)
	explain := []string{}
	effect := effector.Indeterminate
	allowed, err := e.enforceWithEffect("", &explain, &effect, rvals...)
	if err != nil {
		return nil, err
	}
	evidence.Allowed = allowed
	evidence.Decision = decisionOf(effect)
	evidence.Explain = explain
	evidence.Obligations = e.getObligations(rvals, explain)
	evidence.Time = time.Now()
	return evidence, nil
}

func (e *Enforcer) getObligations(rvals []interface{}, rule []string) []string {
	pType := "p"
	if len(rvals) > 0 {
		if enforceContext, ok := rvals[0].(EnforceContext); ok {
			pType = enforceContext.PType
		}
	}
	ast, ok := e.model["p"][pType]
	if !ok {
		return nil
	}
	for i, token := range ast.Tokens {
		if token != pType+"_obl" || i >= len(rule) {
			continue
		}
		var obligations []string
		for _, obligation := range strings.Split(rule[i], ",") {
			if obligation = strings.TrimSpace(obligation); obligation != "" {
				obligations = append(obligations, obligation)
			}
		}
		return obligations
	}
	return nil
}

func (e *Enforcer) newEvidence(rvals []interface{}) *Evidence {
	policyHash, modelHash := e.getHashes()
	return &Evidence{
		PolicyVersion: e.getPolicyVersion(),
		StoreVersion:  e.GetStoreVersion(),
		PolicyHash:    policyHash,
		ModelHash:     modelHash,
		RequestHash:   hashRequest(rvals),
		EngineVersion: getEngineVersion(),
		InstanceID:    e.GetInstanceID(),
	}
}

func (e *Enforcer) currentEvidenceKey() evidenceKey {
	key := evidenceKey{version: e.getPolicyVersion()}
	if e.model == nil {
		return key
	}
	key.model = reflect.ValueOf(e.model).Pointer()
	for _, sec := range e.model {
		for _, ast := range sec {
			key.policyVersion += ast.PolicyVersion
			key.policyCount += len(ast.Policy)
		}
	}
	return key
}

func (e *Enforcer) getHashes() (string, string) {
	key := e.currentEvidenceKey()
	e.evidence.mu.Lock()
	defer e.evidence.mu.Unlock()
	if !e.evidence.hasHashes || e.evidence.key != key {
		e.evidence.policyHash = e.hashPolicy()
		e.evidence.modelHash = e.hashModel()
		e.evidence.key = key
		e.evidence.hasHashes = true
	}
	return e.evidence.policyHash, e.evidence.modelHash
}

func writeHashField(h hash.Hash, value string) {
	fmt.Fprintf(h, "%d:%s", len(value), value)
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (e *Enforcer) hashModel() string {
	h := sha256.New()
	sections := map[string]bool{}
	for sec := range e.model {
		sections[sec] = true
	}
	for _, sec := range sortedKeys(sections) {
		ptypes := map[string]bool{}
		for ptype := range e.model[sec] {
			ptypes[ptype] = true
		}
		for _, ptype := range sortedKeys(ptypes) {
			writeHashField(h, sec)
			writeHashField(h, ptype)
			writeHashField(h, e.model[sec][ptype].Value)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e *Enforcer) hashPolicy() string {
	h := sha256.New()
	for _, sec := range []string{"p", "g"} {
		ptypes := map[string]bool{}
		for ptype := range e.model[sec] {
			ptypes[ptype] = true
		}
		for _, ptype := range sortedKeys(ptypes) {
			rules := make([]string, 0, len(e.model[sec][ptype].Policy))
			for _, rule := range e.model[sec][ptype].Policy {
				fields := strings.Builder{}
				for _, field := range rule {
					fmt.Fprintf(&fields, "%d:%s", len(field), field)
				}
				rules = append(rules, fields.String())
			}
			sort.Strings(rules)
			writeHashField(h, sec)
			writeHashField(h, ptype)
			fmt.Fprintf(h, "%d:", len(rules))
			for _, rule := range rules {
				writeHashField(h, rule)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashRequest(rvals []interface{}) string {
	data, err := json.Marshal(rvals)
	if err != nil {
		data = []byte(fmt.Sprintf("%#v", rvals))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func getEngineVersion() string {
	engineVersionOnce.Do(func() {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			return
		}
		if info.Main.Path == casbinModulePath {
			engineVersion = info.Main.Version
			return
		}
		for _, dep := range info.Deps {
			if dep.Path == casbinModulePath {
				engineVersion = dep.Version
				if dep.Replace != nil && dep.Replace.Version != "" {
					engineVersion = dep.Replace.Version
				}
				return
			}
		}
	})
	return engineVersion
}
