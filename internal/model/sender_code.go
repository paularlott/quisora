package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// KindSenderCode holds sender codes (SenderCode).
const KindSenderCode Kind = "sendercode"

// The states of a sender code, as SenderCode.State gives them (not stored: they follow from its times).
const (
	SenderCodeLive    = "live"    // it waits to be checked
	SenderCodeUsed    = "used"    // it was checked: a code works once
	SenderCodeRevoked = "revoked" // its sender withdrew it
	SenderCodeExpired = "expired" // nobody checked it in time (until housekeeping removes it)
)

// SenderCodeAlphabet is the alphabet of sender codes: Crockford's base 32, without the letters read as digits (I, L,
// O) or that spell words (U). A code is SenderCodeLen of them, shown as two groups of three ("K7M-4QX").
const (
	SenderCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	SenderCodeLen      = 6
)

// SenderCode lets the person who got a message check that it came from its sender (docs/SENDER-CODES.md): the sender,
// a person of an organization that lets them, makes a code for one recipient's address, with a note of what it is
// for, and sends it with the message (or reads it out, or texts it). The recipient enters the sender's address, their
// own and the code on the organization's public Verify a sender page, which says who sent it, when, and the note. A
// code works once, for that sender and recipient only, until it runs out (OrgSettings.SenderCodeDays); only a hash of
// it is kept. It lives with the sender's organization, and is removed when it runs out.
type SenderCode struct {
	Meta
	OrgID  string `msgpack:"o" json:"org_id"`   // the sender's organization
	UserID string `msgpack:"ui" json:"user_id"` // the sender
	// SenderName, SenderEmail and SenderOrgName as they were when it was made: what the recipient is shown, and what
	// the code is bound to (SenderEmail).
	SenderName    string `msgpack:"sn" json:"sender_name"`
	SenderEmail   string `msgpack:"se" json:"sender_email"`
	SenderOrgName string `msgpack:"son" json:"sender_org_name"`
	Recipient     string `msgpack:"rc" json:"recipient"` // the recipient's address, in lower case
	Note          string `msgpack:"nt,omitempty" json:"note,omitempty"`
	// CodeKey is the hash that finds it by its sender, recipient and code (SenderCodeKey): the code itself is shown to
	// the sender once and kept nowhere.
	CodeKey   string    `msgpack:"ck" json:"-"`
	Expires   time.Time `msgpack:"ex" json:"expires"`
	UsedAt    time.Time `msgpack:"ua,omitempty" json:"used_at,omitempty"`
	RevokedAt time.Time `msgpack:"ra,omitempty" json:"revoked_at,omitempty"`
}

func (c *SenderCode) Kind() Kind { return KindSenderCode }

// State is how c stands at now: SenderCodeUsed, SenderCodeRevoked, SenderCodeExpired or SenderCodeLive.
func (c *SenderCode) State(now time.Time) string {
	switch {
	case !c.UsedAt.IsZero():
		return SenderCodeUsed
	case !c.RevokedAt.IsZero():
		return SenderCodeRevoked
	case !now.Before(c.Expires):
		return SenderCodeExpired
	}
	return SenderCodeLive
}

func (c *SenderCode) Index() Index {
	return Index{
		Scope:     c.OrgID,
		Partition: c.OrgID,
		// finds it by its sender, recipient and code for as long as it is kept: a code checked again says it was used
		Unique: []string{"sc/" + c.CodeKey},
		Fields: map[string]any{"user_id": c.UserID, "created": c.Created, "due": c.Expires},
	}
}

// NormalSenderCode is code as typed, in the form it is made in, or "" when it cannot be one: spaces and dashes
// dropped, in upper case, O read as 0 and I and L as 1 (as Crockford's base 32 reads them).
func NormalSenderCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(SenderCodeAlphabet, r) {
			return ""
		}
		b.WriteRune(r)
	}
	if b.Len() != SenderCodeLen {
		return ""
	}
	return b.String()
}

// SenderCodeKey is the CodeKey of code (NormalSenderCode's form) made by sender for recipient (addresses in any case):
// a hash, so the stored record holds neither the code nor what finds it.
func SenderCodeKey(sender, recipient, code string) string {
	h := sha256.Sum256([]byte("quisora-sender-code|" + strings.ToLower(strings.TrimSpace(sender)) + "|" +
		strings.ToLower(strings.TrimSpace(recipient)) + "|" + code))
	return hex.EncodeToString(h[:16])
}

// SenderCodeUnique is the unique value of the code SenderCodeKey names.
func SenderCodeUnique(sender, recipient, code string) string {
	return "sc/" + SenderCodeKey(sender, recipient, code)
}

// FormatSenderCode shows code as two groups of three ("K7M-4QX").
func FormatSenderCode(code string) string {
	if len(code) != SenderCodeLen {
		return code
	}
	return code[:3] + "-" + code[3:]
}
