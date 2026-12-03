package api

// Attachment transfers (specification §14.5–§14.6). The relay stores
// opaque, already end-to-end encrypted chunks under a random transfer ID;
// it never sees the file key, name, type, or plaintext digest. It does see
// sizes, counts, and timing, and does not claim otherwise.

import (
	"errors"
	"time"

	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/protocol"
	"github.com/stillpost/relay/internal/store"
)

const (
	chunkPlainMax    = 1 << 20
	chunkSealedMax   = chunkPlainMax + 16 // AES-GCM tag
	transferMaxCount = 1 << 32            // the nonce's 32-bit chunk index; no smaller per-file limit
)

func (s *Server) handleTransferPut(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	tid, err := emBytes(body, 0)
	if err != nil || len(tid) != 16 {
		return protocol.StatusInvalidEnvelope, nil
	}
	index, err1 := emUint(body, 1)
	count, err2 := emUint(body, 2)
	chunk, err3 := emBytes(body, 3)
	if err1 != nil || err2 != nil || err3 != nil || count == 0 || count > transferMaxCount || index >= count ||
		len(chunk) < 16 || len(chunk) > chunkSealedMax {
		return protocol.StatusInvalidEnvelope, nil
	}
	t, err := s.st.Transfer(tid)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Optional label 4: requested retention in seconds, for durable
		// collections such as sticker packs. Absent means the queue TTL, as
		// before; a request is capped at TransferMaxTTL and floored at one
		// hour, so old clients and abusive ones both land somewhere sane.
		ttl := s.cfg.QueueTTL
		if v, ok := body.GetUint(4); ok {
			if asked, err := cbor.AsUint(v); err == nil {
				want := time.Duration(asked) * time.Second
				if want < time.Hour {
					want = time.Hour
				}
				if want > s.cfg.TransferMaxTTL {
					want = s.cfg.TransferMaxTTL
				}
				ttl = want
			}
		}
		t = &store.Transfer{ID: tid, Owner: req.dev.AccountID, ChunkCount: uint32(count), CreatedAt: now, ExpiresAt: now.Add(ttl)}
		if err := s.st.TransferCreate(t); err != nil && !errors.Is(err, store.ErrExists) {
			return protocol.StatusInternalError, nil
		}
		if t, err = s.st.Transfer(tid); err != nil {
			return protocol.StatusInternalError, nil
		}
	case err != nil:
		return protocol.StatusInternalError, nil
	}
	// Only the uploader may add to a transfer, and its shape is fixed.
	if string(t.Owner) != string(req.dev.AccountID) {
		return protocol.StatusAuthorizationFailed, nil
	}
	if uint64(t.ChunkCount) != count {
		return protocol.StatusInvalidEnvelope, nil
	}
	used, err := s.st.TransferUsage(req.dev.AccountID, now)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	if s.cfg.TransferQuota > 0 && used+int64(len(chunk)) > s.cfg.TransferQuota {
		return protocol.StatusTransferQuota, nil
	}
	// A repeated chunk (client retry) is accepted without overwriting.
	if err := s.st.ChunkPut(tid, uint32(index), chunk); err != nil && !errors.Is(err, store.ErrExists) {
		return protocol.StatusInternalError, nil
	}
	if t, err = s.st.Transfer(tid); err != nil {
		return protocol.StatusInternalError, nil
	}
	complete := uint64(0)
	if t.Complete() {
		complete = 1
	}
	return protocol.StatusOK, cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(t.Received)}, cbor.KV{Key: uint64(1), Val: complete})
}

// handleTransferGet serves one chunk of a complete transfer to any local
// account holding the transfer ID (a 128-bit capability shared only inside
// end-to-end encrypted letters).
func (s *Server) handleTransferGet(body *cbor.Map) (uint64, *cbor.Map) {
	tid, err := emBytes(body, 0)
	index, err2 := emUint(body, 1)
	if err != nil || err2 != nil || len(tid) != 16 {
		return protocol.StatusInvalidEnvelope, nil
	}
	t, err := s.st.Transfer(tid)
	if err != nil || !s.cfg.Clock.Now().Before(t.ExpiresAt) {
		return protocol.StatusTransferNotFound, nil
	}
	if !t.Complete() {
		return protocol.StatusTransferIncomplete, nil
	}
	if index >= uint64(t.ChunkCount) {
		return protocol.StatusInvalidEnvelope, nil
	}
	chunk, err := s.st.Chunk(tid, uint32(index))
	if err != nil {
		return protocol.StatusTransferNotFound, nil
	}
	return protocol.StatusOK, cbor.NewMap(cbor.KV{Key: uint64(0), Val: chunk})
}

func emBytes(m *cbor.Map, l uint64) ([]byte, error) {
	v, ok := m.GetUint(l)
	if !ok {
		return nil, errors.New("missing label")
	}
	return cbor.AsBytes(v)
}

func emUint(m *cbor.Map, l uint64) (uint64, error) {
	v, ok := m.GetUint(l)
	if !ok {
		return 0, errors.New("missing label")
	}
	return cbor.AsUint(v)
}
