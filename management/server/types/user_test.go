package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/util/crypt"
)

func TestUser_EncryptSensitiveData(t *testing.T) {
	key, err := crypt.GenerateKey()
	require.NoError(t, err)

	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)

	t.Run("encrypt email and name", func(t *testing.T) {
		user := &User{
			Id:    "user-1",
			Email: "test@example.com",
			Name:  "Test User",
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.NotEqual(t, "test@example.com", user.Email, "email should be encrypted")
		assert.NotEqual(t, "Test User", user.Name, "name should be encrypted")
		assert.NotEmpty(t, user.Email, "encrypted email should not be empty")
		assert.NotEmpty(t, user.Name, "encrypted name should not be empty")
	})

	t.Run("encrypt empty email and name", func(t *testing.T) {
		user := &User{
			Id:    "user-2",
			Email: "",
			Name:  "",
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.Equal(t, "", user.Email, "empty email should remain empty")
		assert.Equal(t, "", user.Name, "empty name should remain empty")
	})

	t.Run("encrypt only email", func(t *testing.T) {
		user := &User{
			Id:    "user-3",
			Email: "test@example.com",
			Name:  "",
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.NotEqual(t, "test@example.com", user.Email, "email should be encrypted")
		assert.NotEmpty(t, user.Email, "encrypted email should not be empty")
		assert.Equal(t, "", user.Name, "empty name should remain empty")
	})

	t.Run("encrypt only name", func(t *testing.T) {
		user := &User{
			Id:    "user-4",
			Email: "",
			Name:  "Test User",
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.Equal(t, "", user.Email, "empty email should remain empty")
		assert.NotEqual(t, "Test User", user.Name, "name should be encrypted")
		assert.NotEmpty(t, user.Name, "encrypted name should not be empty")
	})

	t.Run("nil encryptor returns no error", func(t *testing.T) {
		user := &User{
			Id:    "user-5",
			Email: "test@example.com",
			Name:  "Test User",
		}

		err := user.EncryptSensitiveData(nil)
		require.NoError(t, err)

		assert.Equal(t, "test@example.com", user.Email, "email should remain unchanged with nil encryptor")
		assert.Equal(t, "Test User", user.Name, "name should remain unchanged with nil encryptor")
	})
}

func TestUser_DecryptSensitiveData(t *testing.T) {
	key, err := crypt.GenerateKey()
	require.NoError(t, err)

	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)

	t.Run("decrypt email and name", func(t *testing.T) {
		originalEmail := "test@example.com"
		originalName := "Test User"

		user := &User{
			Id:    "user-1",
			Email: originalEmail,
			Name:  originalName,
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		err = user.DecryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.Equal(t, originalEmail, user.Email, "decrypted email should match original")
		assert.Equal(t, originalName, user.Name, "decrypted name should match original")
	})

	t.Run("decrypt empty email and name", func(t *testing.T) {
		user := &User{
			Id:    "user-2",
			Email: "",
			Name:  "",
		}

		err := user.DecryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.Equal(t, "", user.Email, "empty email should remain empty")
		assert.Equal(t, "", user.Name, "empty name should remain empty")
	})

	t.Run("decrypt only email", func(t *testing.T) {
		originalEmail := "test@example.com"

		user := &User{
			Id:    "user-3",
			Email: originalEmail,
			Name:  "",
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		err = user.DecryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.Equal(t, originalEmail, user.Email, "decrypted email should match original")
		assert.Equal(t, "", user.Name, "empty name should remain empty")
	})

	t.Run("decrypt only name", func(t *testing.T) {
		originalName := "Test User"

		user := &User{
			Id:    "user-4",
			Email: "",
			Name:  originalName,
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		err = user.DecryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		assert.Equal(t, "", user.Email, "empty email should remain empty")
		assert.Equal(t, originalName, user.Name, "decrypted name should match original")
	})

	t.Run("nil encryptor returns no error", func(t *testing.T) {
		user := &User{
			Id:    "user-5",
			Email: "test@example.com",
			Name:  "Test User",
		}

		err := user.DecryptSensitiveData(nil)
		require.NoError(t, err)

		assert.Equal(t, "test@example.com", user.Email, "email should remain unchanged with nil encryptor")
		assert.Equal(t, "Test User", user.Name, "name should remain unchanged with nil encryptor")
	})

	t.Run("decrypt with invalid ciphertext returns error", func(t *testing.T) {
		user := &User{
			Id:    "user-6",
			Email: "not-valid-base64-ciphertext!!!",
			Name:  "Test User",
		}

		err := user.DecryptSensitiveData(fieldEncrypt)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "decrypt email")
	})

	t.Run("decrypt with wrong key returns error", func(t *testing.T) {
		originalEmail := "test@example.com"
		originalName := "Test User"

		user := &User{
			Id:    "user-7",
			Email: originalEmail,
			Name:  originalName,
		}

		err := user.EncryptSensitiveData(fieldEncrypt)
		require.NoError(t, err)

		differentKey, err := crypt.GenerateKey()
		require.NoError(t, err)

		differentEncrypt, err := crypt.NewFieldEncrypt(differentKey)
		require.NoError(t, err)

		err = user.DecryptSensitiveData(differentEncrypt)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "decrypt email")
	})
}

func TestUser_EncryptDecryptRoundTrip(t *testing.T) {
	key, err := crypt.GenerateKey()
	require.NoError(t, err)

	fieldEncrypt, err := crypt.NewFieldEncrypt(key)
	require.NoError(t, err)

	testCases := []struct {
		name  string
		email string
		uname string
	}{
		{
			name:  "standard email and name",
			email: "user@example.com",
			uname: "John Doe",
		},
		{
			name:  "email with special characters",
			email: "user+tag@sub.example.com",
			uname: "O'Brien, Mary-Jane",
		},
		{
			name:  "unicode characters",
			email: "user@example.com",
			uname: "Jean-Pierre Müller 日本語",
		},
		{
			name:  "long values",
			email: "very.long.email.address.that.is.quite.extended@subdomain.example.organization.com",
			uname: "A Very Long Name That Contains Many Words And Is Quite Extended For Testing Purposes",
		},
		{
			name:  "empty email only",
			email: "",
			uname: "Name Only",
		},
		{
			name:  "empty name only",
			email: "email@only.com",
			uname: "",
		},
		{
			name:  "both empty",
			email: "",
			uname: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user := &User{
				Id:    "test-user",
				Email: tc.email,
				Name:  tc.uname,
			}

			err := user.EncryptSensitiveData(fieldEncrypt)
			require.NoError(t, err)

			if tc.email != "" {
				assert.NotEqual(t, tc.email, user.Email, "email should be encrypted")
			}
			if tc.uname != "" {
				assert.NotEqual(t, tc.uname, user.Name, "name should be encrypted")
			}

			err = user.DecryptSensitiveData(fieldEncrypt)
			require.NoError(t, err)

			assert.Equal(t, tc.email, user.Email, "decrypted email should match original")
			assert.Equal(t, tc.uname, user.Name, "decrypted name should match original")
		})
	}
}

func TestUser_ToUserInfo(t *testing.T) {
	pending := true
	tests := []struct {
		name       string
		user       *User
		userData   *idp.UserData
		wantEmail  string
		wantName   string
		wantStatus UserStatus
	}{
		{
			name:       "stored values take precedence over the IdP",
			user:       &User{Id: "u1", Email: "db@example.com", Name: "DB Name"},
			userData:   &idp.UserData{ID: "u1", Email: "idp@example.com", Name: "IdP Name"},
			wantEmail:  "db@example.com",
			wantName:   "DB Name",
			wantStatus: UserStatusActive,
		},
		{
			name:       "IdP values fill empty stored ones",
			user:       &User{Id: "u1"},
			userData:   &idp.UserData{ID: "u1", Email: "idp@example.com", Name: "IdP Name"},
			wantEmail:  "idp@example.com",
			wantName:   "IdP Name",
			wantStatus: UserStatusActive,
		},
		{
			name:       "pending invite in the IdP",
			user:       &User{Id: "u1", Email: "db@example.com", Name: "DB Name"},
			userData:   &idp.UserData{ID: "u1", AppMetadata: idp.AppMetadata{WTPendingInvite: &pending}},
			wantEmail:  "db@example.com",
			wantName:   "DB Name",
			wantStatus: UserStatusInvited,
		},
		{
			name:       "stored pending invite with IdP data",
			user:       &User{Id: "u1", Email: "db@example.com", Name: "DB Name", InvitePending: true},
			userData:   &idp.UserData{ID: "u1"},
			wantEmail:  "db@example.com",
			wantName:   "DB Name",
			wantStatus: UserStatusInvited,
		},
		{
			name:       "stored pending invite without IdP data",
			user:       &User{Id: "u1", Email: "db@example.com", Name: "DB Name", InvitePending: true},
			wantEmail:  "db@example.com",
			wantName:   "DB Name",
			wantStatus: UserStatusInvited,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := tt.user.ToUserInfo(tt.userData)
			require.NoError(t, err)
			assert.Equal(t, tt.wantEmail, info.Email, "email")
			assert.Equal(t, tt.wantName, info.Name, "name")
			assert.Equal(t, string(tt.wantStatus), info.Status, "status")
		})
	}
}

func TestMaskEmail(t *testing.T) {
	testCases := []struct {
		name     string
		email    string
		expected string
	}{
		{
			name:     "ordinary address keeps the first two, the last, and the domain",
			email:    "admin@example.com",
			expected: "ad****n@example.com",
		},
		{
			name:     "four characters is the shortest local part that reveals anything",
			email:    "abcd@example.com",
			expected: "ab****d@example.com",
		},
		{
			name:     "three character local part is masked whole, since a lead and tail would be all of it",
			email:    "abc@example.com",
			expected: "****@example.com",
		},
		{
			name:     "two character local part is masked whole",
			email:    "ab@example.com",
			expected: "****@example.com",
		},
		{
			name:     "single character local part is masked whole",
			email:    "a@b.co",
			expected: "****@b.co",
		},
		{
			name:     "mask width does not report the length it stands in for",
			email:    "a.very.long.local.part@example.com",
			expected: "a.****t@example.com",
		},
		{
			name:     "a local part far longer than the mask is still reduced to three characters",
			email:    "finance.department.notifications.owner.account@example.com",
			expected: "fi****t@example.com",
		},
		{
			name:     "plus addressing is masked along with the rest of the local part",
			email:    "admin+netbird@example.com",
			expected: "ad****d@example.com",
		},
		{
			name:     "separators inside the local part are not treated specially",
			email:    "first.last-name_x@example.com",
			expected: "fi****x@example.com",
		},
		{
			name:     "case is preserved rather than normalised",
			email:    "Admin@Example.COM",
			expected: "Ad****n@Example.COM",
		},
		{
			name:     "subdomains stay intact",
			email:    "owner@mail.corp.example.com",
			expected: "ow****r@mail.corp.example.com",
		},
		{
			name:     "german umlauts count as single characters",
			email:    "müller@example.de",
			expected: "mü****r@example.de",
		},
		{
			name:     "cyrillic local part is cut on runes",
			email:    "иванов@example.ru",
			expected: "ив****в@example.ru",
		},
		{
			name:     "cjk local part of three runes is masked whole, counted in runes not bytes",
			email:    "用户名@example.cn",
			expected: "****@example.cn",
		},
		{
			name:     "cjk local part of four runes reveals the first two and the last",
			email:    "用户名字@example.cn",
			expected: "用户****字@example.cn",
		},
		{
			name:     "arabic local part is cut on runes",
			email:    "مستخدم@example.sa",
			expected: "مس****م@example.sa",
		},
		{
			name:     "two rune non-ascii local part is masked whole",
			email:    "ää@example.de",
			expected: "****@example.de",
		},
		{
			name:     "astral plane runes are not split into surrogates",
			email:    "a🎉bc@example.com",
			expected: "a🎉****c@example.com",
		},
		{
			name:     "a non-ascii domain is left alone",
			email:    "admin@münchen.example",
			expected: "ad****n@münchen.example",
		},
		{
			name:     "only the first separator splits, so a second stays in the domain",
			email:    "a@b@example.com",
			expected: "****@b@example.com",
		},
		{
			name:     "empty email has nothing to mask",
			email:    "",
			expected: "",
		},
		{
			name:     "value without a separator is not an address",
			email:    "not-an-email",
			expected: "",
		},
		{
			name:     "missing local part is not an address",
			email:    "@example.com",
			expected: "",
		},
		{
			name:     "missing domain is not an address",
			email:    "admin@",
			expected: "",
		},
		{
			name:     "a bare separator is not an address",
			email:    "@",
			expected: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, MaskEmail(tc.email))
		})
	}

}
