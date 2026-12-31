package db

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// LockingStrength is the row lock a query holds until its transaction ends.
type LockingStrength string

const (
	LockingStrengthUpdate      LockingStrength = "UPDATE"
	LockingStrengthShare       LockingStrength = "SHARE"
	LockingStrengthNoKeyUpdate LockingStrength = "NO KEY UPDATE"
	LockingStrengthKeyShare    LockingStrength = "KEY SHARE"
	LockingStrengthNone        LockingStrength = "NONE"
)

// WithLock returns query taking lockStrength on the rows it reads.
func WithLock(query *gorm.DB, lockStrength LockingStrength) *gorm.DB {
	if lockStrength != LockingStrengthNone {
		return query.Clauses(clause.Locking{Strength: string(lockStrength)})
	}
	return query
}
