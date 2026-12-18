package p2p

// Exhaustive differential conformance vs Lean step model (QuringDedup.lean):
// slot=dg -> duplicate (verify not called); miss+ok -> accepted, slot:=dg;
// miss+!ok -> rejected, slot unchanged. Alphabet {A,B,C}x{ok,!ok}, len<=7.

import (
	"bytes"
	"sync"
	"testing"
)

func TestLeanConformanceExhaustive(t *testing.T) {
	wires := map[byte][]byte{'A': bytes.Repeat([]byte("A"), 64),
		'B': bytes.Repeat([]byte("B"), 64), 'C': bytes.Repeat([]byte("C"), 64)}
	peer := bytes.Repeat([]byte{1}, 32)
	type sym struct {
		dg byte
		ok bool
	}
	syms := []sym{}
	for _, d := range []byte{'A', 'B', 'C'} {
		syms = append(syms, sym{d, true}, sym{d, false})
	}
	total := 0
	var rec func(seq []sym, depth int)
	rec = func(seq []sym, depth int) {
		total++
		d := &NodeIDSessionDedup{}
		var slot byte // 0 = empty
		for _, s := range seq {
			calls := 0
			out, _ := d.Process("sess", peer, wires[s.dg], func() string {
				calls++
				if s.ok {
					return ""
				}
				return "bad"
			})
			var want NodeIDProcessOutcome
			switch {
			case slot == s.dg:
				want = NodeIDDuplicate
			case s.ok:
				want = NodeIDAccepted
				slot = s.dg
			default:
				want = NodeIDRejected
			}
			if out != want {
				t.Fatalf("seq=%v step=%v got=%v want=%v", seq, s, out, want)
			}
			if want == NodeIDDuplicate && calls != 0 {
				t.Fatalf("seq=%v verify ran on duplicate", seq)
			}
			if want != NodeIDDuplicate && calls != 1 {
				t.Fatalf("seq=%v verify calls=%d", seq, calls)
			}
			for _, x := range []byte{'A', 'B', 'C'} {
				if d.IsDuplicate("sess", peer, wires[x]) != (slot == x) {
					t.Fatalf("seq=%v slot probe %c mismatch slot=%c", seq, x, slot)
				}
			}
		}
		if depth == 7 {
			return
		}
		for _, s := range syms {
			rec(append(seq, s), depth+1)
		}
	}
	rec(nil, 0)
	t.Logf("single-key exhaustive len<=7: %d sequences PASS", total)
}

func TestLeanConformanceConcurrency(t *testing.T) {
	peer := bytes.Repeat([]byte{1}, 32)
	wire := bytes.Repeat([]byte("A"), 64)
	for trial := 0; trial < 50; trial++ {
		d := &NodeIDSessionDedup{}
		var wg sync.WaitGroup
		outs := make(chan NodeIDProcessOutcome, 32)
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, _ := d.Process("sess", peer, wire, func() string { return "" })
				outs <- out
			}()
		}
		wg.Wait()
		close(outs)
		acc, dup := 0, 0
		for o := range outs {
			switch o {
			case NodeIDAccepted:
				acc++
			case NodeIDDuplicate:
				dup++
			}
		}
		if acc != 1 || dup != 31 {
			t.Fatalf("trial=%d acc=%d dup=%d", trial, acc, dup)
		}
	}
}
