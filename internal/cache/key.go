package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

type Input struct {
	Operation, Target, Profile, AdapterVersion, ToolVersion string
	ScopeHash, PolicyHash, WorkflowVersion, AuthContextID   string
	// ParamsHash is a hash of canonical params (never raw secrets if redacted first).
	ParamsHash string
}

func Key(in Input) (string, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ParamsHash returns a stable hash of params for cache keys.
func ParamsHash(params map[string]string) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	return Hash(params)
}
func Hash(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
