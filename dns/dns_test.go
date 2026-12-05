package dns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuoteTXT_ParsesBackToOriginalValue(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{name: "plain token", value: "abc123"},
		{name: "spaces", value: "v=spf1 include:example.com ~all"},
		{name: "external-dns ownership", value: `heritage=external-dns,external-dns/owner=default`},
		{name: "double quote", value: `say "hi"`},
		{name: "backslash", value: `C:\path\to`},
		{name: "semicolon", value: "a;b"},
		{name: "non-ascii", value: "héllo"},
		{name: "control char", value: "a\tb"},
		{name: "empty", value: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := SimpleRecord{
				Name:  "txt.example.com.",
				Type:  int(dns.TypeTXT),
				Class: DefaultClass,
				TTL:   300,
				RData: QuoteTXT(tt.value),
			}

			// The client registers records by parsing their zone presentation form.
			rr, err := dns.NewRR(record.String())
			require.NoError(t, err)
			require.IsType(t, &dns.TXT{}, rr)

			buf := make([]byte, dns.MaxMsgSize)
			end, err := dns.PackRR(rr, buf, 0, nil, false)
			require.NoError(t, err)

			wantRData := append([]byte{byte(len(tt.value))}, tt.value...)
			gotRData := buf[end-len(wantRData) : end]
			assert.Equal(t, wantRData, gotRData, "wire RDATA should be one character-string holding the value")
		})
	}
}
