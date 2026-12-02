package api_test

import (
	"bytes"
	"testing"

	"github.com/stillpost/relay/internal/api"
	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/protocol"
	"github.com/stillpost/relay/internal/testkit"
)

func putChunk(tid []byte, index, count uint64, chunk []byte) *cbor.Map {
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: tid}, cbor.KV{Key: uint64(1), Val: index}, cbor.KV{Key: uint64(2), Val: count}, cbor.KV{Key: uint64(3), Val: chunk})
}

func getChunk(tid []byte, index uint64) *cbor.Map {
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: tid}, cbor.KV{Key: uint64(1), Val: index})
}

func TestTransferLifecycle(t *testing.T) {
	h := newHarness(t)
	up, _ := testkit.NewIdentity()
	down, _ := testkit.NewIdentity()
	other, _ := testkit.NewIdentity()
	h.register(up, 0)
	h.register(down, 0)
	h.register(other, 0)
	tid := bytes.Repeat([]byte{0xAB}, 16)
	c0 := bytes.Repeat([]byte{1}, 1<<20+16)
	c1 := bytes.Repeat([]byte{2}, 40)

	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(tid, 0, 2, c0)); st != protocol.StatusOK {
		t.Fatalf("put 0: %s", protocol.StatusName(st))
	}
	// Incomplete transfers are not served.
	if st, _ := h.Do(down, protocol.OpTransferGet, getChunk(tid, 0)); st != protocol.StatusTransferIncomplete {
		t.Fatalf("incomplete get: %s", protocol.StatusName(st))
	}
	// Nobody else can add to the upload, or change its shape.
	if st, _ := h.Do(other, protocol.OpTransferPut, putChunk(tid, 1, 2, c1)); st != protocol.StatusAuthorizationFailed {
		t.Fatalf("foreign put: %s", protocol.StatusName(st))
	}
	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(tid, 1, 3, c1)); st != protocol.StatusInvalidEnvelope {
		t.Fatalf("count change: %s", protocol.StatusName(st))
	}
	st, body := h.Do(up, protocol.OpTransferPut, putChunk(tid, 1, 2, c1))
	if st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	if v, _ := body.GetUint(1); v != uint64(1) {
		t.Fatal("transfer not reported complete")
	}
	// A retried chunk is accepted and does not overwrite.
	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(tid, 1, 2, bytes.Repeat([]byte{9}, 40))); st != protocol.StatusOK {
		t.Fatalf("idempotent retry: %s", protocol.StatusName(st))
	}
	st, gb := h.Do(down, protocol.OpTransferGet, getChunk(tid, 1))
	if st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	if v, _ := gb.GetUint(0); !bytes.Equal(v.([]byte), c1) {
		t.Fatal("chunk bytes changed")
	}
	// Oversized chunks are refused before storage.
	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(bytes.Repeat([]byte{1}, 16), 0, 1, make([]byte, 1<<20+17))); st != protocol.StatusInvalidEnvelope {
		t.Fatalf("oversized chunk: %s", protocol.StatusName(st))
	}
	// Expiry after the queue TTL (§14.6).
	h.clock.Advance(8 * 24 * 60 * 60 * 1e9)
	if st, _ := h.Do(down, protocol.OpTransferGet, getChunk(tid, 1)); st != protocol.StatusTransferNotFound {
		t.Fatalf("expired transfer served: %s", protocol.StatusName(st))
	}
}

func TestTransferQuota(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.TransferQuota = 100 })
	up, _ := testkit.NewIdentity()
	h.register(up, 0)
	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(bytes.Repeat([]byte{1}, 16), 0, 2, make([]byte, 60))); st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(bytes.Repeat([]byte{1}, 16), 1, 2, make([]byte, 60))); st != protocol.StatusTransferQuota {
		t.Fatalf("quota: %s", protocol.StatusName(st))
	}
}
