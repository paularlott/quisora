package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Caller verification (service.StartCallVerification) codes are six digits: a person signed in to the account could
// guess one by trying codes, so wrong codes are limited per account, and an agent's starts per hour (each start puts a
// code out). Counted as the test emails are; a counter that cannot be read is an error, not a verdict.
const (
	VerifyWrongCodesPer10Min = 5
	VerifyStartsPerHour      = 60
)

// VerifyCodeTriesLeft reports whether user userID may enter another caller verification code: fewer than
// VerifyWrongCodesPer10Min wrong ones in the last ten minutes or so.
func (s *Server) VerifyCodeTriesLeft(ctx context.Context, userID string) (bool, error) {
	if s.Eph == nil {
		return true, nil
	}
	n, err := s.Eph.Incr(ctx, sshRateNS, "verify-code|"+userID, 0, 10*time.Minute)
	if err != nil {
		return false, err
	}
	return n < VerifyWrongCodesPer10Min, nil
}

// VerifyCodeWrong counts a wrong caller verification code entered by user userID.
func (s *Server) VerifyCodeWrong(ctx context.Context, userID string) {
	if s.Eph != nil {
		_, _ = s.Eph.Incr(ctx, sshRateNS, "verify-code|"+userID, 1, 10*time.Minute)
	}
}

// VerifyStartAllowed counts a caller verification started by agent userID and reports whether it is within the limit.
func (s *Server) VerifyStartAllowed(ctx context.Context, userID string) (bool, error) {
	if s.Eph == nil {
		return true, nil
	}
	n, err := s.Eph.Incr(ctx, sshRateNS, "verify-start|"+userID, 1, time.Hour)
	if err != nil {
		return false, err
	}
	return n <= VerifyStartsPerHour, nil
}

// Sender codes (service.CheckSenderCode) are six characters of 32: anyone may check one on an organization's public
// Verify a sender page, so wrong checks are limited per client address and per sender and recipient (a guesser
// aiming at one recipient gets SenderWrongPerPair tries an hour, wherever they come from), and a sender's codes made
// per hour.
const (
	SenderWrongPerIP   = 20
	SenderWrongPerPair = 5
	SenderMadePerHour  = 60
	// SenderLookupsPerHour bounds the address suggestions one person asks for (one a pause in typing), so the
	// organization's addresses cannot be paged through.
	SenderLookupsPerHour = 300
)

// senderPair is the counter key of a sender and a recipient (in any case): a hash, so the counters hold no address.
func senderPair(sender, recipient string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(sender)) + "|" + strings.ToLower(strings.TrimSpace(recipient))))
	return hex.EncodeToString(h[:12])
}

// SenderCheckTriesLeft reports whether a client at ip may check another sender code for sender and recipient: fewer
// than SenderWrongPerIP wrong checks from ip in the last ten minutes or so, and fewer than SenderWrongPerPair for the
// pair in the last hour.
func (s *Server) SenderCheckTriesLeft(ctx context.Context, ip, sender, recipient string) (bool, error) {
	if s.Eph == nil {
		return true, nil
	}
	n, err := s.Eph.Incr(ctx, sshRateNS, "sender-ip|"+ip, 0, 10*time.Minute)
	if err != nil {
		return false, err
	}
	if n >= SenderWrongPerIP {
		return false, nil
	}
	n, err = s.Eph.Incr(ctx, sshRateNS, "sender-pair|"+senderPair(sender, recipient), 0, time.Hour)
	if err != nil {
		return false, err
	}
	return n < SenderWrongPerPair, nil
}

// SenderCheckWrong counts a wrong sender code check from ip for sender and recipient.
func (s *Server) SenderCheckWrong(ctx context.Context, ip, sender, recipient string) {
	if s.Eph != nil {
		_, _ = s.Eph.Incr(ctx, sshRateNS, "sender-ip|"+ip, 1, 10*time.Minute)
		_, _ = s.Eph.Incr(ctx, sshRateNS, "sender-pair|"+senderPair(sender, recipient), 1, time.Hour)
	}
}

// SenderMakeAllowed counts a sender code made by user userID and reports whether it is within the limit.
func (s *Server) SenderMakeAllowed(ctx context.Context, userID string) (bool, error) {
	if s.Eph == nil {
		return true, nil
	}
	n, err := s.Eph.Incr(ctx, sshRateNS, "sender-make|"+userID, 1, time.Hour)
	if err != nil {
		return false, err
	}
	return n <= SenderMadePerHour, nil
}

// SenderLookupAllowed counts an address lookup (Sender codes suggestions) by userID: true while under
// SenderLookupsPerHour.
func (s *Server) SenderLookupAllowed(ctx context.Context, userID string) (bool, error) {
	if s.Eph == nil {
		return true, nil
	}
	n, err := s.Eph.Incr(ctx, sshRateNS, "sender-lookup|"+userID, 1, time.Hour)
	if err != nil {
		return false, err
	}
	return n <= SenderLookupsPerHour, nil
}
