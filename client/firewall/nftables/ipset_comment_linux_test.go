//go:build !android

package nftables

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"

	firewall "github.com/netbirdio/netbird/client/firewall/manager"
	"github.com/netbirdio/netbird/shared/management/domain"
)

func TestSetCommentFitsUserData(t *testing.T) {
	tests := []struct {
		name      string
		domains   domain.List
		truncated bool
	}{
		{"single domain", numberedDomains("example%d.com", 1), false},
		{"8 domains, 222 bytes", numberedDomains("app%02d.internal.example.com", 8), false},
		{"9 domains, 250 bytes", numberedDomains("app%02d.internal.example.com", 9), true},
		{"32 domains", numberedDomains("app%02d.internal.example.com", 32), true},
		// The cut falls inside a multibyte character.
		{"32 multibyte domains", numberedDomains("é%02d.example.com", 32), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := firewall.NewDomainSet(tt.domains)
			comment := setComment(set)

			assert.LessOrEqual(t, len(comment), maxSetCommentLen, "comment must fit the set's user data")
			assert.True(t, utf8.ValidString(comment), "comment must stay valid UTF-8")

			if !tt.truncated {
				assert.Equal(t, set.Comment(), comment, "a comment that fits must be kept as is")
				return
			}
			assert.True(t, strings.HasSuffix(comment, setCommentEllipsis), "a shortened comment must be marked")
			assert.True(t, strings.HasPrefix(set.Comment(), strings.TrimSuffix(comment, setCommentEllipsis)),
				"a shortened comment must be a prefix of the original")
		})
	}
}

func numberedDomains(format string, count int) domain.List {
	domains := make(domain.List, 0, count)
	for i := range count {
		domains = append(domains, domain.Domain(fmt.Sprintf(format, i)))
	}
	return domains
}
