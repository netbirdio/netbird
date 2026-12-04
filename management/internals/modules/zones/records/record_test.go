package records

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRecordValidate_TXT(t *testing.T) {
	tests := []struct {
		name    string
		record  Record
		wantErr bool
	}{
		{
			name:   "acme challenge",
			record: Record{Name: "_acme-challenge.example.com", Type: RecordTypeTXT, Content: "gfj9Xq-Rc9SV8K6", TTL: 60},
		},
		{
			name:   "external-dns ownership with spaces and quotes",
			record: Record{Name: "a-www.example.com", Type: RecordTypeTXT, Content: `heritage=external-dns "owner"`, TTL: 300},
		},
		{
			name:   "255 bytes",
			record: Record{Name: "txt.example.com", Type: RecordTypeTXT, Content: strings.Repeat("a", 255), TTL: 300},
		},
		{
			name:    "empty content",
			record:  Record{Name: "txt.example.com", Type: RecordTypeTXT, Content: "", TTL: 300},
			wantErr: true,
		},
		{
			// 128 two-byte characters fit the API's character limit but not a TXT string.
			name:    "over 255 bytes",
			record:  Record{Name: "txt.example.com", Type: RecordTypeTXT, Content: strings.Repeat("é", 128), TTL: 300},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.record.Validate()
			if tt.wantErr {
				assert.Error(t, err, "record should be rejected")
				return
			}
			assert.NoError(t, err)
		})
	}
}
