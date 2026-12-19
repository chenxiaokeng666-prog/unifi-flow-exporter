package flow

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Client identity modes.
const (
	IdentityKeep = "keep"
	IdentityHash = "hash"
	IdentityDrop = "drop"
)

// Destination modes.
const (
	DestinationsKeep       = "keep"
	DestinationsNoDomains  = "no-domains"
	DestinationsRegionOnly = "region-only"
)

// Options select the privacy behaviour of Map.
type Options struct {
	ClientIdentity string // "keep" | "hash" | "drop"
	Destinations   string // "keep" | "no-domains" | "region-only"
	HashKey        []byte // required when ClientIdentity == "hash"
}

// Validate reports an unknown mode or a missing hash key.
func Validate(o Options) error {
	switch o.ClientIdentity {
	case IdentityKeep, IdentityDrop:
	case IdentityHash:
		if len(o.HashKey) == 0 {
			return fmt.Errorf("flow: client identity %q requires a hash key", IdentityHash)
		}
	default:
		return fmt.Errorf("flow: unknown client identity mode %q (want keep, hash or drop)", o.ClientIdentity)
	}
	switch o.Destinations {
	case DestinationsKeep, DestinationsNoDomains, DestinationsRegionOnly:
	default:
		return fmt.Errorf("flow: unknown destinations mode %q (want keep, no-domains or region-only)", o.Destinations)
	}
	return nil
}

// hashValue returns "h:" plus the first 16 hex characters of
// HMAC-SHA256(key, v), with v trimmed and lower-cased first. An empty value
// stays empty.
func hashValue(key []byte, v string) string {
	if v == "" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.ToLower(strings.TrimSpace(v))))
	return "h:" + hex.EncodeToString(m.Sum(nil))[:16]
}
