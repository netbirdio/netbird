package migration

import (
	"context"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/util/crypt"
)

// MigrateUserSearchHashes sets the search hashes of users saved before they existed.
func MigrateUserSearchHashes(ctx context.Context, db *gorm.DB, enc *crypt.FieldEncrypt) error {
	// without the key the hashes would be computed from the encrypted values
	if enc == nil {
		return nil
	}

	start := time.Now()
	var lastID string
	var filled, skipped int64
	for {
		var users []*types.User
		err := db.Select("id", "is_service_user", "service_user_name", "email", "name").
			Where("email_hash IS NULL AND id > ?", lastID).Order("id").Limit(500).Find(&users).Error
		if err != nil {
			return fmt.Errorf("get users without search hashes: %w", err)
		}
		if len(users) == 0 {
			break
		}
		lastID = users[len(users)-1].Id

		rows := make([]string, 0, len(users))
		args := make([]any, 0, 5*len(users))
		for _, user := range users {
			if err := user.DecryptSensitiveData(enc); err != nil {
				skipped++
				continue
			}
			user.SetSearchHashes(enc)
			rows = append(rows, "(?, CAST(? AS BIGINT), CAST(? AS BIGINT), CAST(? AS BIGINT), ?)")
			args = append(args, user.Id, user.NameHash1, user.NameHash2, user.NameHash3, user.EmailHash)
		}
		if len(rows) == 0 {
			continue
		}

		// a user saved in the meantime already has its hashes
		result := db.Exec("UPDATE users SET name_hash_1 = v.column2, name_hash_2 = v.column3, name_hash_3 = v.column4, email_hash = v.column5 "+
			"FROM (VALUES "+strings.Join(rows, ", ")+") AS v WHERE users.id = v.column1 AND users.email_hash IS NULL", args...)
		if result.Error != nil {
			return fmt.Errorf("set user search hashes: %w", result.Error)
		}
		filled += result.RowsAffected
	}

	if skipped > 0 {
		log.WithContext(ctx).Warnf("%d users could not be decrypted and are not searchable", skipped)
	}
	if filled > 0 {
		log.WithContext(ctx).Infof("Made %d existing users searchable in %s", filled, time.Since(start))
	}
	return nil
}
