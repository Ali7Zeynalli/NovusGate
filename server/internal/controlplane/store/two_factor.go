package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/novusgate/novusgate/internal/shared/secretbox"
)

// Two-step login (migration 027). The authenticator secret is sealed with
// the master key and bound to the user's id; the API layer makes and checks
// the codes (internal/shared/totp).

var (
	// ErrNoPendingTwoFactor: enable was called without a secret set up first.
	ErrNoPendingTwoFactor = errors.New("no two-step login setup is waiting for a code")
	// ErrTwoFactorEnabled: setup or enable for a user who has it already.
	ErrTwoFactorEnabled = errors.New("two-step login is already on")
)

// TwoFactor is what a login needs to check a user's second step.
type TwoFactor struct {
	Enabled  bool
	Secret   string // "" when not enabled
	LastStep int64  // period of the last accepted code
}

// SetTwoFactorPending stores a secret the user has been shown but has not
// confirmed yet; it replaces an earlier unconfirmed one.
func (s *Store) SetTwoFactorPending(ctx context.Context, userID, secret string) error {
	sealed, err := secretbox.Seal(s.box, secret, userID)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET totp_pending_enc = $2 WHERE id = $1 AND totp_enabled_at IS NULL`, userID, sealed)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTwoFactorEnabled
	}
	return nil
}

// TwoFactorPending returns the unconfirmed secret of a user.
func (s *Store) TwoFactorPending(ctx context.Context, userID string) (string, error) {
	var sealed sql.NullString
	var enabled bool
	err := s.db.QueryRowContext(ctx, `
		SELECT totp_pending_enc, totp_enabled_at IS NOT NULL FROM users WHERE id = $1`, userID).Scan(&sealed, &enabled)
	if err != nil {
		return "", err
	}
	if enabled {
		return "", ErrTwoFactorEnabled
	}
	if !sealed.Valid || sealed.String == "" {
		return "", ErrNoPendingTwoFactor
	}
	return secretbox.Open(s.box, sealed.String, userID)
}

// EnableTwoFactor makes the pending secret the user's second step, stores
// the hashes of the recovery codes and ends the user's other sessions, all
// or nothing. step is the period of the code that confirmed the setup.
func (s *Store) EnableTwoFactor(ctx context.Context, userID string, step int64, recoveryHashes []string, now time.Time, keepSessionHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL, totp_enabled_at = $2, totp_last_step = $3
		WHERE id = $1 AND totp_enabled_at IS NULL AND totp_pending_enc IS NOT NULL`, userID, now, step)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoPendingTwoFactor
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1, $2)`, userID, h); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, keepSessionHash); err != nil {
		return err
	}
	return tx.Commit()
}

// TwoFactorOf returns a user's second step.
func (s *Store) TwoFactorOf(ctx context.Context, userID string) (TwoFactor, error) {
	var sealed sql.NullString
	var tf TwoFactor
	err := s.db.QueryRowContext(ctx, `
		SELECT totp_enabled_at IS NOT NULL, totp_secret_enc, totp_last_step FROM users WHERE id = $1`, userID).
		Scan(&tf.Enabled, &sealed, &tf.LastStep)
	if err != nil {
		return TwoFactor{}, err
	}
	if !tf.Enabled || !sealed.Valid {
		return TwoFactor{}, nil
	}
	secret, err := secretbox.Open(s.box, sealed.String, userID)
	if err != nil {
		return TwoFactor{}, err
	}
	tf.Secret = secret
	return tf, nil
}

// UseTwoFactorStep records that the code of a period was accepted. It
// reports false when that period, or a later one, was used already: the
// same code must not open two logins.
func (s *Store) UseTwoFactorStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_enabled_at IS NOT NULL AND totp_last_step < $2`, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// UseRecoveryCode spends a recovery code; false when the user has no such
// unused code.
func (s *Store) UseRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_recovery_codes SET used_at = $3 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, codeHash, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecoveryCodesLeft counts a user's unused recovery codes.
func (s *Store) RecoveryCodesLeft(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// DisableTwoFactor removes a user's second step, a pending setup and the
// recovery codes. sql.ErrNoRows when the user does not exist.
func (s *Store) DisableTwoFactor(ctx context.Context, userID string) error {
	if !knownID(userID) {
		return sql.ErrNoRows
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE users SET totp_secret_enc = NULL, totp_pending_enc = NULL, totp_enabled_at = NULL, totp_last_step = 0
		WHERE id = $1`, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// RequireTwoFactor reports whether every user must set up the second step.
func (s *Store) RequireTwoFactor(ctx context.Context) (bool, error) {
	var required bool
	err := s.db.QueryRowContext(ctx, `SELECT require_two_factor FROM security_settings WHERE id = 1`).Scan(&required)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return required, err
}

// SetRequireTwoFactor stores whether every user must set up the second step.
func (s *Store) SetRequireTwoFactor(ctx context.Context, required bool) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO security_settings (id, require_two_factor, updated_at) VALUES (1, $1, NOW())
		ON CONFLICT (id) DO UPDATE SET require_two_factor = EXCLUDED.require_two_factor, updated_at = NOW()`, required)
	return err
}
