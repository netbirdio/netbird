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
		// splitsRune marks a case whose cut point falls inside a multibyte
		// character, so the repair of the trailing bytes is exercised.
		splitsRune bool
	}{
		{"single domain", numberedDomains("example%d.com", 1), false, false},
		{"8 domains, 222 bytes", numberedDomains("app%02d.internal.example.com", 8), false, false},
		{"9 domains, 250 bytes", numberedDomains("app%02d.internal.example.com", 9), true, false},
		{"32 domains", numberedDomains("app%02d.internal.example.com", 32), true, false},
		// Each domain is 25 bytes and domains start every 27 bytes, so the
		// two-byte character of the tenth domain occupies bytes 243 and 244.
		{"32 multibyte domains", numberedDomains("é%02d.longname.example.com", 32), true, true},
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

			kept := strings.TrimSuffix(comment, setCommentEllipsis)
			assert.True(t, strings.HasPrefix(set.Comment(), kept), "a shortened comment must be a prefix of the original")

			// Only an incomplete trailing character may be dropped, at most
			// utf8.UTFMax-1 bytes.
			cut := maxSetCommentLen - len(setCommentEllipsis)
			assert.GreaterOrEqual(t, len(kept), cut-(utf8.UTFMax-1), "a shortened comment must keep the available prefix")

			if tt.splitsRune {
				assert.False(t, utf8.ValidString(set.Comment()[:cut]), "the cut must fall inside a multibyte character")
			}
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
