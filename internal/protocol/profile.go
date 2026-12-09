package protocol

// Account profile metadata (specification §31, module SPT-018).

import (
	"bytes"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"stillpost/server/internal/cbor"
)

const (
	OpProfilePublish uint64 = 9
	OpProfileAvatar  uint64 = 10

	ProfileVersion         uint64 = 1
	ProfileMinMaxBytes     uint64 = 4096 // floor for an advertised limit (§31.5)
	ProfileAvatarMaxBytes         = 65536
	profileMaxKeyBytes            = 64
	profileExtensionMaxLen        = 512
)

// Reasons carried in a PROFILE_REJECTED body (§31.6).
const (
	ProfileReasonSignature   = "signature"
	ProfileReasonAccount     = "account"
	ProfileReasonStale       = "stale"
	ProfileReasonInvalid     = "invalid"
	ProfileReasonUnsupported = "unsupported"
	ProfileReasonTooLarge    = "too_large"
	ProfileReasonAvatar      = "avatar"
)

// ProfileAvatar is the `avatar` core value: a commitment to image bytes
// held separately by the relay.
type ProfileAvatar struct {
	MediaType string
	Digest    []byte // SHA-384 of the image bytes
	Length    uint64
}

// Profile is a decoded profile payload. Records values are string or
// *ProfileAvatar.
type Profile struct {
	Version   uint64
	AccountID []byte
	Sequence  uint64
	IssuedAt  uint64
	Records   map[string]any
}

// ProfilePolicy is a relay's advertised profile policy (descriptor label 10).
type ProfilePolicy struct {
	AnyKey   bool     // `*`: every well-formed extension key
	Keys     []string // supported extension keys when !AnyKey
	MaxBytes uint64   // maximum profile payload size
}

// DefaultProfilePolicy applies to a descriptor without label 10.
var DefaultProfilePolicy = ProfilePolicy{MaxBytes: ProfileMinMaxBytes}

func (p *ProfilePolicy) supports(key string) bool {
	if isCoreKey(key) || p.AnyKey {
		return true
	}
	for _, k := range p.Keys {
		if k == key {
			return true
		}
	}
	return false
}

// WithRelayPrimary (SPECIFICATION-1.1 §9.3): a relay advertising the
// PRIMARY_RELAY capability accepts the relay.primary key as if it were a
// core key — the operator's extension policy does not gate it. Returns a
// copy; the receiver is unchanged.
func (p *ProfilePolicy) WithRelayPrimary() *ProfilePolicy {
	q := *p
	if !q.AnyKey && !q.supports("relay.primary") {
		q.Keys = append(append([]string{}, q.Keys...), "relay.primary")
	}
	return &q
}

func encodeProfilePolicy(p *ProfilePolicy) any {
	var keys any
	if p.AnyKey {
		keys = "*"
	} else {
		arr := make([]any, 0, len(p.Keys))
		for _, k := range p.Keys {
			arr = append(arr, k)
		}
		keys = arr
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: keys}, cbor.KV{Key: uint64(1), Val: p.MaxBytes})
}

func parseProfilePolicy(v any) (*ProfilePolicy, error) {
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, errors.New("protocol: profile policy must be a map")
	}
	p := &ProfilePolicy{}
	kv, ok := m.GetUint(0)
	if !ok {
		return nil, errors.New("protocol: profile policy missing keys")
	}
	if t, err := cbor.AsText(kv); err == nil {
		if t != "*" {
			return nil, errors.New("protocol: profile policy keys must be an array or \"*\"")
		}
		p.AnyKey = true
	} else {
		arr, err := cbor.AsArray(kv)
		if err != nil {
			return nil, errors.New("protocol: profile policy keys must be an array or \"*\"")
		}
		for _, e := range arr {
			k, err := cbor.AsText(e)
			if err != nil || !validProfileKey(k) {
				return nil, errors.New("protocol: malformed profile policy key")
			}
			p.Keys = append(p.Keys, k)
		}
	}
	if p.MaxBytes, err = emGetUint(m, 1); err != nil {
		return nil, err
	}
	if p.MaxBytes < ProfileMinMaxBytes {
		return nil, errors.New("protocol: profile size limit below the required floor")
	}
	return p, nil
}

// EncodeProfile serialises a profile payload (before COSE signing).
func EncodeProfile(p *Profile) ([]byte, error) {
	recs := make([]cbor.KV, 0, len(p.Records))
	for k, v := range p.Records {
		switch x := v.(type) {
		case string:
			recs = append(recs, cbor.KV{Key: k, Val: x})
		case *ProfileAvatar:
			recs = append(recs, cbor.KV{Key: k, Val: cbor.NewMap(
				cbor.KV{Key: uint64(0), Val: x.MediaType},
				cbor.KV{Key: uint64(1), Val: x.Digest},
				cbor.KV{Key: uint64(2), Val: x.Length},
			)})
		default:
			return nil, errors.New("protocol: unsupported profile value type")
		}
	}
	return cbor.Encode(cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: p.Version},
		cbor.KV{Key: uint64(1), Val: p.AccountID},
		cbor.KV{Key: uint64(2), Val: p.Sequence},
		cbor.KV{Key: uint64(3), Val: p.IssuedAt},
		cbor.KV{Key: uint64(4), Val: cbor.NewMap(recs...)},
	))
}

// ParseProfile decodes a profile payload strictly (§31.2): unknown top-level
// labels are rejected. Values are decoded structurally; content rules are
// checked by ValidateProfile.
func ParseProfile(payload []byte) (*Profile, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, err
	}
	for _, kv := range m.Pairs {
		l, ok := kv.Key.(uint64)
		if !ok || l > 4 {
			return nil, errors.New("protocol: unknown profile label")
		}
	}
	p := &Profile{Records: map[string]any{}}
	if p.Version, err = emGetUint(m, 0); err != nil {
		return nil, err
	}
	if p.Version != ProfileVersion {
		return nil, errors.New("protocol: unsupported profile version")
	}
	if p.AccountID, err = emGetBytes(m, 1); err != nil {
		return nil, err
	}
	if len(p.AccountID) != 48 {
		return nil, errors.New("protocol: profile account ID must be 48 octets")
	}
	if p.Sequence, err = emGetUint(m, 2); err != nil {
		return nil, err
	}
	if p.Sequence == 0 {
		return nil, errors.New("protocol: profile sequence must be at least 1")
	}
	if p.IssuedAt, err = emGetUint(m, 3); err != nil {
		return nil, err
	}
	rv, ok := m.GetUint(4)
	if !ok {
		return nil, errors.New("protocol: profile missing records")
	}
	rm, err := cbor.AsMap(rv)
	if err != nil {
		return nil, errors.New("protocol: profile records must be a map")
	}
	for _, kv := range rm.Pairs {
		key, ok := kv.Key.(string)
		if !ok {
			return nil, errors.New("protocol: profile keys must be text")
		}
		if key == "avatar" {
			am, err := cbor.AsMap(kv.Val)
			if err != nil {
				return nil, errors.New("protocol: avatar must be a map")
			}
			a := &ProfileAvatar{}
			mt, ok := am.GetUint(0)
			if !ok {
				return nil, errors.New("protocol: avatar missing media type")
			}
			if a.MediaType, err = cbor.AsText(mt); err != nil {
				return nil, err
			}
			if a.Digest, err = emGetBytes(am, 1); err != nil {
				return nil, err
			}
			if a.Length, err = emGetUint(am, 2); err != nil {
				return nil, err
			}
			if len(am.Pairs) != 3 {
				return nil, errors.New("protocol: avatar has unknown fields")
			}
			p.Records[key] = a
			continue
		}
		t, err := cbor.AsText(kv.Val)
		if err != nil {
			return nil, errors.New("protocol: profile value must be text")
		}
		p.Records[key] = t
	}
	return p, nil
}

func isCoreKey(k string) bool { return k == "name" || k == "description" || k == "avatar" }

// registered extension keys and their value syntax (§31.5).
var (
	reX        = regexp.MustCompile(`^[A-Za-z0-9_]{1,15}$`)
	reGitHub   = regexp.MustCompile(`^[A-Za-z0-9-]{1,39}$`)
	reTelegram = regexp.MustCompile(`^[A-Za-z0-9_]{5,32}$`)
	reDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reMastUser = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

var registeredExtension = map[string]func(string) bool{
	"url": func(v string) bool {
		if len(v) > 512 {
			return false
		}
		u, err := url.Parse(v)
		return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
	},
	"pronouns":     func(v string) bool { return scalars(v, 1, 32) },
	"location":     func(v string) bool { return scalars(v, 1, 64) },
	"com.x":        reX.MatchString,
	"com.github":   reGitHub.MatchString,
	"org.telegram": reTelegram.MatchString,
	"social.bsky":  dnsName,
	"org.mastodon": func(v string) bool {
		at := strings.IndexByte(v, '@')
		return at > 0 && reMastUser.MatchString(v[:at]) && dnsName(v[at+1:])
	},
	// The relay this account prefers (SPECIFICATION-1.1 §9): a 96-hex
	// server id (the designated relay's descriptor server id) at sign,
	// split on the first @, host optionally with a port. Advisory only.
	"relay.primary": relayPrimary,
}

func relayPrimary(v string) bool {
	at := strings.IndexByte(v, '@')
	if at <= 0 {
		return false
	}
	id, host := v[:at], v[at+1:]
	if len(id) != 96 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return hostWithPort(host)
}

// hostWithPort mirrors the Rust validator: a DNS name, optionally with a
// port; a port-suffixed hostname-style form is accepted so development
// relays address themselves that way.
func hostWithPort(v string) bool {
	if i := strings.LastIndexByte(v, ':'); i >= 0 {
		h, p := v[:i], v[i+1:]
		if p == "" || len(p) > 5 {
			return false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return false
			}
		}
		if dnsName(h) {
			return true
		}
		for _, l := range strings.Split(h, ".") {
			if l == "" || len(l) > 63 {
				return false
			}
			for j := 0; j < len(l); j++ {
				c := l[j]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
					return false
				}
			}
		}
		return true
	}
	return dnsName(v)
}

func dnsName(v string) bool {
	v = strings.ToLower(v)
	if len(v) > 253 || !strings.Contains(v, ".") {
		return false
	}
	for _, l := range strings.Split(v, ".") {
		if !reDNSLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func scalars(v string, min, max int) bool {
	n := utf8.RuneCountInString(v)
	return n >= min && n <= max
}

// validProfileKey: 1–64 octets of [a-z0-9.-] starting with a letter (§31.3).
func validProfileKey(k string) bool {
	if len(k) == 0 || len(k) > profileMaxKeyBytes || k[0] < 'a' || k[0] > 'z' {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// cleanText applies the text rules of §31.4: UTF-8, NFC, no controls (LF
// only when allowed), no bidirectional embedding/override/isolate controls.
func cleanText(v string, allowLF bool) bool {
	if !utf8.ValidString(v) || !norm.NFC.IsNormalString(v) {
		return false
	}
	for _, r := range v {
		if r == '\n' && allowLF {
			continue
		}
		if unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}

// ValidateProfile checks every record against §31.3–§31.5 and the relay
// policy. It returns a §31.6 reason and the offending keys, or "" if valid.
func ValidateProfile(p *Profile, payloadLen int, policy *ProfilePolicy) (reason string, bad []string) {
	if uint64(payloadLen) > policy.MaxBytes {
		return ProfileReasonTooLarge, nil
	}
	var unsupported, invalid []string
	for k, v := range p.Records {
		if !validProfileKey(k) {
			invalid = append(invalid, k)
			continue
		}
		if !policy.supports(k) {
			unsupported = append(unsupported, k)
			continue
		}
		if a, ok := v.(*ProfileAvatar); ok {
			if k != "avatar" || !validAvatar(a) {
				invalid = append(invalid, k)
			}
			continue
		}
		t, ok := v.(string)
		if !ok || !validValue(k, t) {
			invalid = append(invalid, k)
		}
	}
	if len(invalid) > 0 {
		return ProfileReasonInvalid, invalid
	}
	if len(unsupported) > 0 {
		return ProfileReasonUnsupported, unsupported
	}
	return "", nil
}

func validValue(k, v string) bool {
	switch k {
	case "name":
		return cleanText(v, false) && scalars(v, 1, 64) && len(v) <= 256
	case "description":
		return cleanText(v, true) && scalars(v, 1, 280) && len(v) <= 1024
	case "avatar":
		return false // must be the structured form
	}
	if !cleanText(v, false) || len(v) == 0 || len(v) > profileExtensionMaxLen {
		return false
	}
	if check, ok := registeredExtension[k]; ok {
		return check(v)
	}
	// Undotted keys are reserved for registered meanings (§31.3).
	return strings.Contains(k, ".")
}

var avatarTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true}

func validAvatar(a *ProfileAvatar) bool {
	return avatarTypes[a.MediaType] && len(a.Digest) == 48 && a.Length > 0 && a.Length <= ProfileAvatarMaxBytes
}

// AvatarMatchesType checks the image's leading bytes against its declared
// media type (§31.6 step 5).
func AvatarMatchesType(mediaType string, img []byte) bool {
	switch mediaType {
	case "image/png":
		return bytes.HasPrefix(img, []byte("\x89PNG\r\n\x1a\n"))
	case "image/jpeg":
		return bytes.HasPrefix(img, []byte{0xFF, 0xD8, 0xFF})
	case "image/webp":
		return len(img) >= 12 && string(img[0:4]) == "RIFF" && string(img[8:12]) == "WEBP"
	}
	return false
}

// ParseProfilePublish decodes a PROFILE_PUBLISH body.
func ParseProfilePublish(m *cbor.Map) (record, avatar []byte, err error) {
	if record, err = emGetBytes(m, 0); err != nil {
		return nil, nil, err
	}
	if v, ok := m.GetUint(1); ok {
		if avatar, err = cbor.AsBytes(v); err != nil {
			return nil, nil, err
		}
	}
	return record, avatar, nil
}

// EncodeProfilePublish builds a PROFILE_PUBLISH body.
func EncodeProfilePublish(record, avatar []byte) *cbor.Map {
	pairs := []cbor.KV{{Key: uint64(0), Val: record}}
	if avatar != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(1), Val: avatar})
	}
	return cbor.NewMap(pairs...)
}

// EncodeProfileRejected builds the PROFILE_REJECTED body.
func EncodeProfileRejected(reason string, keys []string) *cbor.Map {
	arr := make([]any, 0, len(keys))
	for _, k := range keys {
		arr = append(arr, k)
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: reason}, cbor.KV{Key: uint64(1), Val: arr})
}

// ParseProfileAvatarRequest decodes a PROFILE_AVATAR body.
func ParseProfileAvatarRequest(m *cbor.Map) (accountID, digest []byte, err error) {
	if accountID, err = emGetBytes(m, 0); err != nil {
		return nil, nil, err
	}
	if digest, err = emGetBytes(m, 1); err != nil {
		return nil, nil, err
	}
	return accountID, digest, nil
}

// ValidProfileValue reports whether a key/value pair satisfies §31.3–§31.5
// (the value rules without the record context). The §9 primary-relay
// conformance vectors use it for the rejected forms.
func ValidProfileValue(k, v string) bool { return validValue(k, v) }
