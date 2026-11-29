package store

import (
	"sync"
	"testing"
	"time"
)

var base = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func TestPrekeyReservationIsAtomic(t *testing.T) {
	st := NewMemStore()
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

func TestPrekeyExpiryNotReserved(t *testing.T) {
	st := NewMemStore()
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

func TestQueueSweepAndAck(t *testing.T) {
	st := NewMemStore()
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

func TestSeenReplayWindow(t *testing.T) {
	st := NewMemStore()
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

func TestChallengeSingleUse(t *testing.T) {
	st := NewMemStore()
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
