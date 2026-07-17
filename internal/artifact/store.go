package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Store struct {
	root     string
	maxBytes int64
}
type Artifact struct {
	Hash, Path string
	Size       int64
}

func New(root string, maxBytes int64) (*Store, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("artifact limit must be positive")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Join(root, "sha256"), 0700); err != nil {
		return nil, fmt.Errorf("create artifact store: %w", err)
	}
	return &Store{root, maxBytes}, nil
}
func (s *Store) Put(data []byte) (Artifact, error) {
	if int64(len(data)) > s.maxBytes {
		return Artifact{}, fmt.Errorf("artifact exceeds size limit")
	}
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	dir := filepath.Join(s.root, "sha256", h[:2])
	if err := os.MkdirAll(dir, 0700); err != nil {
		return Artifact{}, err
	}
	dst := filepath.Join(dir, h)
	if _, err := os.Stat(dst); err == nil {
		return Artifact{h, dst, int64(len(data))}, nil
	}
	tmp, err := os.CreateTemp(dir, ".artifact-")
	if err != nil {
		return Artifact{}, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return Artifact{}, err
	}
	if err = os.Rename(name, dst); err != nil {
		return Artifact{}, err
	}
	return Artifact{h, dst, int64(len(data))}, nil
}

func (s *Store) Get(hash string) ([]byte, error) {
	if !sha256Hex.MatchString(hash) {
		return nil, fmt.Errorf("invalid artifact hash")
	}
	path := filepath.Join(s.root, "sha256", hash[:2], hash)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	return b, nil
}
