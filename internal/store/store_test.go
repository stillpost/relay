package store

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var base = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func TestPrekeyReservationIsAtomic(t *testing.T) { eachStore(t, testPrekeyReservationIsAtomic) }

func testPrekeyReservationIsAtomic(t *testing.T, st Store) {
	acct := bytes48(1)
	dev := bytes16(2)
	if err := st.AddPrekey(&PrekeyRec{
		AccountID: acct, DeviceID: dev, PrekeyID: bytes16(3),
		SPKI: bytes48(4), CreatedAt: base, ExpiresAt: base.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.ReservePrekey(acct, dev, base); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("concurrent reservation succeeded %d times, want exactly 1", wins)
	}
}

func TestPrekeyExpiryNotReserved(t *testing.T) { eachStore(t, testPrekeyExpiryNotReserved) }

func testPrekeyExpiryNotReserved(t *testing.T, st Store) {
	acct := bytes48(1)
	dev := bytes16(2)
	if err := st.AddPrekey(&PrekeyRec{
		AccountID: acct, DeviceID: dev, PrekeyID: bytes16(3),
		SPKI: bytes48(4), CreatedAt: base, ExpiresAt: base.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReservePrekey(acct, dev, base.Add(2*time.Hour)); err == nil {
		t.Fatal("expired prekey was reserved")
	}
}

func TestQueueSweepAndAck(t *testing.T) { eachStore(t, testQueueSweepAndAck) }

func testQueueSweepAndAck(t *testing.T, st Store) {
	acct := bytes48(1)
	dev := bytes16(2)
	st.QueuePut(&QueueItem{
		MessageID: bytes16(10), RecipientAccountID: acct, RecipientDeviceID: dev,
		Envelope: []byte("a"), QueuedAt: base, ExpiresAt: base.Add(time.Hour),
	})
	st.QueuePut(&QueueItem{
		MessageID: bytes16(11), RecipientAccountID: acct, RecipientDeviceID: dev,
		Envelope: []byte("b"), QueuedAt: base, ExpiresAt: base.Add(3 * time.Hour),
	})
	n, err := st.QueueSweep(base.Add(2 * time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("sweep removed %d, err %v", n, err)
	}
	items, _ := st.QueueFetch(acct, dev, 0, base.Add(2*time.Hour))
	if len(items) != 1 || string(items[0].Envelope) != "b" {
		t.Fatalf("wrong item survived sweep: %+v", items)
	}
	if ok, _ := st.QueueAck(acct, dev, bytes16(11)); !ok {
		t.Fatal("ack did not delete the queued item")
	}
	if ok, _ := st.QueueAck(acct, dev, bytes16(11)); ok {
		t.Fatal("double ack succeeded")
	}
}

func TestSeenReplayWindow(t *testing.T) { eachStore(t, testSeenReplayWindow) }

func testSeenReplayWindow(t *testing.T, st Store) {
	key := bytes16(5)
	if st.Seen(key, time.Hour, base) {
		t.Fatal("first sighting reported as replay")
	}
	if !st.Seen(key, time.Hour, base.Add(time.Minute)) {
		t.Fatal("second sighting not detected")
	}
	if st.Seen(key, time.Hour, base.Add(2*time.Hour)) {
		t.Fatal("entry outlived its window")
	}
}

func TestChallengeSingleUse(t *testing.T) { eachStore(t, testChallengeSingleUse) }

func testChallengeSingleUse(t *testing.T, st Store) {
	ch := bytes48(6)
	if err := st.SaveChallenge(ch, base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	ok, _ := st.TakeChallenge(ch, base)
	if !ok {
		t.Fatal("live challenge rejected")
	}
	ok, _ = st.TakeChallenge(ch, base)
	if ok {
		t.Fatal("challenge reuse accepted")
	}
	if err := st.SaveChallenge(ch, base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	ok, _ = st.TakeChallenge(ch, base.Add(2*time.Minute))
	if ok {
		t.Fatal("expired challenge accepted")
	}
}

func bytes48(b byte) []byte { return bytesN(b, 48) }
func bytes16(b byte) []byte { return bytesN(b, 16) }

func bytesN(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// eachStore runs a test against every Store implementation.
func eachStore(t *testing.T, fn func(*testing.T, Store)) {
	t.Run("mem", func(t *testing.T) { fn(t, NewMemStore()) })
	t.Run("sqlite", func(t *testing.T) {
		st, err := OpenSQLite(filepath.Join(t.TempDir(), "relay.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		fn(t, st)
	})
}

func TestTransfers(t *testing.T) { eachStore(t, testTransfers) }

func testTransfers(t *testing.T, st Store) {
	id, owner := bytes16(9), bytes48(8)
	if err := st.TransferCreate(&Transfer{ID: id, Owner: owner, ChunkCount: 2, CreatedAt: base, ExpiresAt: base.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.TransferCreate(&Transfer{ID: id, Owner: owner, ChunkCount: 2, CreatedAt: base, ExpiresAt: base.Add(time.Hour)}); err != ErrExists {
		t.Fatalf("duplicate transfer: %v", err)
	}
	if err := st.ChunkPut(id, 0, []byte("aaaa")); err != nil {
		t.Fatal(err)
	}
	if err := st.ChunkPut(id, 0, []byte("evil")); err != ErrExists {
		t.Fatalf("chunk overwrite allowed: %v", err)
	}
	if err := st.ChunkPut(id, 2, []byte("x")); err == nil {
		t.Fatal("out-of-range chunk accepted")
	}
	tr, _ := st.Transfer(id)
	if tr.Complete() {
		t.Fatal("transfer complete with a chunk missing")
	}
	_ = st.ChunkPut(id, 1, []byte("bb"))
	if tr, _ = st.Transfer(id); !tr.Complete() || tr.Bytes != 6 {
		t.Fatalf("transfer state %+v", tr)
	}
	if c, _ := st.Chunk(id, 0); !bytes.Equal(c, []byte("aaaa")) {
		t.Fatal("chunk bytes differ")
	}
	if u, _ := st.TransferUsage(owner, base); u != 6 {
		t.Fatalf("usage %d", u)
	}
	// Expiry deletes the transfer and every chunk (§14.6).
	if _, err := st.QueueSweep(base.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Transfer(id); err != ErrNotFound {
		t.Fatal("expired transfer survived the sweep")
	}
	if _, err := st.Chunk(id, 0); err != ErrNotFound {
		t.Fatal("expired chunk survived the sweep")
	}
}

func TestQueueStatsAndOrder(t *testing.T) { eachStore(t, testQueueStatsAndOrder) }

func testQueueStatsAndOrder(t *testing.T, st Store) {
	acct, dev := bytes48(1), bytes16(2)
	for i := byte(0); i < 3; i++ {
		_ = st.QueuePut(&QueueItem{MessageID: bytes16(10 + i), SenderAccountID: bytes48(3), RecipientAccountID: acct, RecipientDeviceID: dev,
			Envelope: bytes.Repeat([]byte{i}, 10), QueuedAt: base, ExpiresAt: base.Add(time.Hour)})
	}
	// Redelivery of the same message neither duplicates nor reorders.
	_ = st.QueuePut(&QueueItem{MessageID: bytes16(10), SenderAccountID: bytes48(3), RecipientAccountID: acct, RecipientDeviceID: dev,
		Envelope: bytes.Repeat([]byte{0}, 10), QueuedAt: base, ExpiresAt: base.Add(time.Hour)})
	n, b, _ := st.QueueStats(acct, dev, base)
	if n != 3 || b != 30 {
		t.Fatalf("stats %d %d", n, b)
	}
	items, _ := st.QueueFetch(acct, dev, 0, base)
	if len(items) != 3 || items[0].MessageID[15] != 10 || items[2].MessageID[15] != 12 {
		t.Fatal("queue order not preserved")
	}
}

func TestSQLiteDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	st, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	acct, dev := bytes48(1), bytes16(2)
	_ = st.QueuePut(&QueueItem{MessageID: bytes16(7), SenderAccountID: bytes48(3), RecipientAccountID: acct, RecipientDeviceID: dev,
		Envelope: []byte("sealed"), QueuedAt: base, ExpiresAt: base.Add(time.Hour)})
	st.Close()
	// A restart keeps the queue (the point of a durable store).
	st, err = OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if items, _ := st.QueueFetch(acct, dev, 0, base); len(items) != 1 || string(items[0].Envelope) != "sealed" {
		t.Fatal("queue did not survive a restart")
	}
}
