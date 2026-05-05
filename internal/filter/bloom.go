package filter

import (
	"bytes"
	"encoding/gob"
	"fmt"

	"github.com/bits-and-blooms/bloom/v3"
)

// SerializedBlocklist — формат, в котором control plane стримит блок-лист на edge.
// Bloom-filter сериализуется через gob, exact-set — список доменов.
type SerializedBlocklist struct {
	ID         uint32
	Name       string
	Category   string
	BloomBytes []byte
	Domains    []string // exact list для подтверждения и subdomain-match
}

// Deserialize конвертирует payload из gRPC stream в готовый Blocklist для Pipeline.
func Deserialize(s *SerializedBlocklist) (*Blocklist, error) {
	bf := &bloom.BloomFilter{}
	if _, err := bf.ReadFrom(bytes.NewReader(s.BloomBytes)); err != nil {
		return nil, fmt.Errorf("decode bloom: %w", err)
	}
	exact := make(map[string]struct{}, len(s.Domains))
	for _, d := range s.Domains {
		exact[d] = struct{}{}
	}
	return &Blocklist{
		ID:       s.ID,
		Name:     s.Name,
		Category: s.Category,
		bloom:    bf,
		exact:    exact,
	}, nil
}

// Serialize обратная операция — на control plane при подготовке snapshot.
// Здесь дублирована логика чтобы edge мог self-test.
func Serialize(b *Blocklist) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := b.bloom.WriteTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Build строит Bloom + exact для списка доменов. Используется в тестах
// и (на control plane) для генерации SerializedBlocklist.
func Build(id uint32, name, category string, domains []string, falsePositiveRate float64) *Blocklist {
	bf := bloom.NewWithEstimates(uint(len(domains)), falsePositiveRate)
	exact := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		bf.AddString(d)
		exact[d] = struct{}{}
	}
	return &Blocklist{
		ID:       id,
		Name:     name,
		Category: category,
		bloom:    bf,
		exact:    exact,
	}
}

func init() {
	gob.Register(SerializedBlocklist{})
}
