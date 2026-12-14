package crosscheck

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"qam-node-go/internal/consensus"
	"qam-node-go/internal/crypto"
	"qam-node-go/internal/difficulty"
	"qam-node-go/internal/p2p"
	"qam-node-go/internal/reorg"
	"qam-node-go/internal/utxo"
	"qam-node-go/internal/validation"
)

//go:embed testdata/d1-golden.json
var goldenJSON []byte

// ---------------------------------------------------------------- fixture

type txRec struct {
	Body      string  `json:"body"`
	Witness   string  `json:"witness"`
	Txid      string  `json:"txid"`
	Wtxid     string  `json:"wtxid"`
	TxidField *string `json:"txid_field"`
}

type headerRec struct {
	Height        uint64 `json:"height"`
	PrevHash      string `json:"prev_hash"`
	Timestamp     uint64 `json:"timestamp"`
	Target        string `json:"target"`
	Nonce         uint64 `json:"nonce"`
	MerkleRoot    string `json:"merkle_root"`
	ExtraData     string `json:"extra_data"`
	Serialization string `json:"serialization"`
	HeaderHash    string `json:"header_hash"`
}

type spentEntry struct {
	Amount int64   `json:"amount"`
	Type   int     `json:"type"`
	Digest *string `json:"digest"`
}

type utxoEntry struct {
	Txid   string `json:"txid"`
	Index  uint32 `json:"index"`
	Amount int64  `json:"amount"`
	Type   int    `json:"type"`
	Digest string `json:"digest"`
}

type pyVerdict struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason"`
	Orphan bool   `json:"orphan"`
	Marker string `json:"marker"`
}

type diffBlock struct {
	ID             string                `json:"id"`
	Desc           string                `json:"desc"`
	BlockPayload   string                `json:"block_payload"`
	Parent         *headerRec            `json:"parent_header"`
	ExpectedTarget string                `json:"expected_target"`
	Spent          map[string]spentEntry `json:"spent_outputs"`
	HEnd           *int64                `json:"h_end"`
	TxidOverrides  map[string]string     `json:"txid_field_overrides"`
	Python         pyVerdict             `json:"python"`
}

type diffTx struct {
	ID           string                `json:"id"`
	Desc         string                `json:"desc"`
	TxPayload    string                `json:"tx_payload"`
	Spent        map[string]spentEntry `json:"spent_outputs"`
	Height       *int64                `json:"height"`
	Activation   map[string]int64      `json:"activation_heights"`
	VersionedIn  map[string]uint16     `json:"versioned_inputs"`
	VersionedOut map[string]uint16     `json:"versioned_outputs"`
	Python       struct {
		Valid      bool   `json:"valid"`
		Reason     string `json:"reason"`
		FeeQunit   int64  `json:"fee_qunit"`
		FeeChecked bool   `json:"fee_checked"`
		Marker     string `json:"marker"`
	} `json:"python"`
}

type fixture struct {
	Meta struct {
		Fingerprint string `json:"fingerprint"`
		T0          int64  `json:"t0"`
		HEnd        int64  `json:"h_end"`
	} `json:"meta"`
	Golden struct {
		Genesis struct {
			Tx     txRec     `json:"tx"`
			Header headerRec `json:"header"`
			TxRoot string    `json:"tx_root"`
		} `json:"genesis"`
		H1 struct {
			TxCoinbase   txRec     `json:"tx_coinbase"`
			Header       headerRec `json:"header"`
			HeaderHash   string    `json:"header_hash"`
			CoinbaseTxid string    `json:"coinbase_txid"`
			TxRoot       string    `json:"tx_root"`
			WtxidRoot    string    `json:"wtxid_root"`
			BlockPayload string    `json:"block_payload"`
		} `json:"h1"`
		H2 struct {
			TxCoinbase       txRec     `json:"tx_coinbase"`
			TxPayment        txRec     `json:"tx_payment"`
			PaymentMinFee    int64     `json:"payment_min_fee"`
			PaymentFeePaid   int64     `json:"payment_fee_paid"`
			Header           headerRec `json:"header"`
			HeaderHash       string    `json:"header_hash"`
			CoinbaseTxid     string    `json:"coinbase_txid"`
			PaymentTxid      string    `json:"payment_txid"`
			TxRoot           string    `json:"tx_root"`
			WtxidRoot        string    `json:"wtxid_root"`
			BlockPayload     string    `json:"block_payload"`
			TxPaymentPayload string    `json:"tx_payment_payload"`
		} `json:"h2"`
		MinerPublicKey string `json:"miner_public_key"`
		MinerDigest    string `json:"miner_digest"`
		Fingerprint    string `json:"fingerprint"`
		T0             int64  `json:"t0"`
		HEnd           int64  `json:"h_end"`
	} `json:"golden"`
	LWMA []struct {
		Height     int64   `json:"height"`
		SolveTimes []int64 `json:"solve_times"`
		PrevTarget string  `json:"prev_target"`
		Target     string  `json:"target"`
	} `json:"lwma_chain"`
	Migration struct {
		Heights []struct {
			Level   int   `json:"level"`
			HL2     int64 `json:"h_l2"`
			Single  bool  `json:"single_sig_emergency"`
			Notice  int64 `json:"notice_blocks"`
			Upgrade int64 `json:"upgrade_blocks"`
			HStart  int64 `json:"h_start"`
			HEnd    int64 `json:"h_end"`
			HCut    int64 `json:"h_cut"`
			Freeze  int64 `json:"freeze_blocks"`
		} `json:"announcement_heights"`
		Logic []struct {
			LogicID    uint16           `json:"logic_id"`
			Height     int64            `json:"height"`
			Activation map[string]int64 `json:"activation_heights"`
			Valid      bool             `json:"valid"`
			Reason     string           `json:"reason"`
		} `json:"check_versioned_logic"`
		Withdraw []struct {
			HW        int64 `json:"h_w"`
			HCut      int64 `json:"h_cut"`
			Effective bool  `json:"effective"`
		} `json:"withdraw_effective"`
		Active []struct {
			Height int64 `json:"height"`
			Active bool  `json:"active"`
		} `json:"announcement_active"`
		Conflict struct {
			ABCWinner   string `json:"abc_winner_ann_id"`
			ACWinner    string `json:"ac_winner_ann_id"`
			EmptyWinner bool   `json:"empty_winner"`
		} `json:"resolve_conflict"`
		Replacement []struct {
			Valid  bool   `json:"valid"`
			Reason string `json:"reason"`
		} `json:"replacement_valid"`
	} `json:"migration"`
	Reorg []struct {
		ForkHeight int64   `json:"fork_height"`
		Depth      int64   `json:"depth"`
		OldCW      *string `json:"old_chainwork"`
		NewCW      *string `json:"new_chainwork"`
		SameTip    bool    `json:"same_tip"`
		Event      *struct {
			ForkHeight int64 `json:"fork_height"`
			Depth      int64 `json:"depth"`
			NeedsAlert bool  `json:"needs_alert"`
		} `json:"event"`
	} `json:"reorg"`
	DiffBlocks []diffBlock `json:"diff_blocks"`
	DiffTxs    []diffTx    `json:"diff_txs"`
	UTXOSeq    []struct {
		After   string      `json:"after"`
		Height  int64       `json:"height"`
		Count   int         `json:"count"`
		Entries []utxoEntry `json:"entries"`
	} `json:"utxo_sequence"`
	ReorgSeq struct {
		H2AltPayload     string      `json:"h2_alt_block_payload"`
		H2AltPaymentTxid string      `json:"h2_alt_payment_txid"`
		AfterH1          []utxoEntry `json:"after_h1"`
		AfterH2          []utxoEntry `json:"after_h2"`
		AfterRollback    []utxoEntry `json:"after_rollback_h2"`
		AfterH2Alt       []utxoEntry `json:"after_h2_alt"`
	} `json:"reorg_sequence"`
	Gossip struct {
		PublicKey      string `json:"public_key"`
		NodeID         string `json:"node_id"`
		TxEnvelope     string `json:"tx_envelope"`
		TxPayload      string `json:"tx_payload"`
		BlockEnvelope  string `json:"block_envelope"`
		BlockPayload   string `json:"block_payload"`
		NodeIDEnvelope string `json:"nodeid_envelope"`
		SeqTx          int64  `json:"seq_tx"`
		SeqBlock       int64  `json:"seq_block"`
		SeqNodeID      int64  `json:"seq_nodeid"`
		Timestamp      int64  `json:"timestamp"`
	} `json:"gossip"`
	CrossRead struct {
		PyNodeDB string `json:"py_node_db"`
		LastSeq  struct {
			Sender  string  `json:"sender_node_id"`
			Highest int64   `json:"highest_seq"`
			Seen    []int64 `json:"seen"`
		} `json:"last_seq"`
	} `json:"crossread"`
}

func loadFixture(t *testing.T) *fixture {
	t.Helper()
	var f fixture
	if err := json.Unmarshal(goldenJSON, &f); err != nil {
		t.Fatalf("parse d1-golden.json: %v", err)
	}
	return &f
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s[:min(32, len(s))], err)
	}
	return b
}

func mustHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := mustHex(t, s)
	if len(b) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustBig(t *testing.T, s string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad decimal big int %q", s)
	}
	return n
}

func headerFromRec(t *testing.T, r headerRec) consensus.BlockHeader {
	t.Helper()
	return consensus.BlockHeader{
		Height:     r.Height,
		PrevHash:   mustHex32(t, r.PrevHash),
		Timestamp:  r.Timestamp,
		Target:     mustBig(t, r.Target),
		Nonce:      r.Nonce,
		MerkleRoot: mustHex32(t, r.MerkleRoot),
		ExtraData:  mustHex(t, r.ExtraData),
	}
}

func spentView(t *testing.T, m map[string]spentEntry) map[consensus.UTXOKey]consensus.SpentOutput {
	t.Helper()
	out := make(map[consensus.UTXOKey]consensus.SpentOutput, len(m))
	for k, e := range m {
		parts := strings.Split(k, ":")
		if len(parts) != 2 {
			t.Fatalf("bad spent key %q", k)
		}
		idx, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			t.Fatalf("bad spent index %q: %v", k, err)
		}
		so := consensus.SpentOutput{Amount: e.Amount, HasAmount: true, Type: byte(e.Type)}
		if e.Digest != nil {
			so.Digest = mustHex(t, *e.Digest)
		}
		out[consensus.UTXOKey{TxID: mustHex32(t, parts[0]), Index: uint32(idx)}] = so
	}
	return out
}

// snapshotMap renders a Go UTXO set as txid:index -> entry for comparison.
func snapshotMap(set *utxo.UtxoSet) map[string]utxoEntry {
	snap := utxo.SnapshotUtxoSet(set)
	out := make(map[string]utxoEntry, len(snap))
	for k, u := range snap {
		out[fmt.Sprintf("%x:%d", k.TxID, k.Index)] = utxoEntry{
			Txid: hex.EncodeToString(k.TxID[:]), Index: k.Index,
			Amount: u.AmountQunit, Type: int(u.TypeByte),
			Digest: hex.EncodeToString(u.OwnerDigest),
		}
	}
	return out
}

func assertSnapshot(t *testing.T, set *utxo.UtxoSet, want []utxoEntry, label string) {
	t.Helper()
	got := snapshotMap(set)
	if len(got) != len(want) {
		t.Fatalf("%s: snapshot size %d, want %d (got keys %v)", label, len(got), len(want), keysOf(got))
	}
	for _, w := range want {
		k := fmt.Sprintf("%s:%d", w.Txid, w.Index)
		g, ok := got[k]
		if !ok {
			t.Fatalf("%s: missing UTXO %s", label, k)
		}
		if g.Amount != w.Amount || g.Type != w.Type || g.Digest != w.Digest {
			t.Fatalf("%s: UTXO %s mismatch: got %+v, want %+v", label, k, g, w)
		}
	}
}

func keysOf(m map[string]utxoEntry) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

func decodeBlock(t *testing.T, payloadHex string) *validation.Block {
	t.Helper()
	blk, err := p2p.DecodeBlockPayload(mustHex(t, payloadHex), nil)
	if err != nil {
		t.Fatalf("DecodeBlockPayload: %v", err)
	}
	return blk
}

func txPayloadBytes(t *testing.T, rec txRec) []byte {
	t.Helper()
	body := mustHex(t, rec.Body)
	wit := mustHex(t, rec.Witness)
	out := make([]byte, 0, 8+len(body)+len(wit))
	var tmp [4]byte
	tmp[0] = byte(len(body))
	tmp[1] = byte(len(body) >> 8)
	tmp[2] = byte(len(body) >> 16)
	tmp[3] = byte(len(body) >> 24)
	out = append(out, tmp[:]...)
	out = append(out, body...)
	tmp[0] = byte(len(wit))
	tmp[1] = byte(len(wit) >> 8)
	tmp[2] = byte(len(wit) >> 16)
	tmp[3] = byte(len(wit) >> 24)
	out = append(out, tmp[:]...)
	out = append(out, wit...)
	return out
}

func fp(t *testing.T) []byte {
	t.Helper()
	return consensus.ChainFingerprintMainnet
}

// ---------------------------------------------------------------- 1. golden

func TestD1GoldenSerialization(t *testing.T) {
	f := loadFixture(t)
	// Genesis tx: A.5 anchor txid 262af474...; body 86 B, witness 4 B.
	genesis := f.Golden.Genesis
	if genesis.Tx.Txid != "262af474107e81b104f94346fd9ad1003188feafb965afa23e1638da6e12babe" {
		t.Fatalf("genesis txid anchor moved: %s", genesis.Tx.Txid)
	}
	genesisTx, err := p2p.DecodeTxPayload(txPayloadBytes(t, genesis.Tx), fp(t))
	if err != nil {
		t.Fatalf("decode genesis tx: %v", err)
	}
	checkTxBytes(t, genesisTx, genesis.Tx, "genesis")
	genesisHeader := headerFromRec(t, genesis.Header)
	ser, err := consensus.SerializeHeader(&genesisHeader)
	if err != nil {
		t.Fatalf("SerializeHeader genesis: %v", err)
	}
	if hex.EncodeToString(ser) != genesis.Header.Serialization {
		t.Fatalf("genesis header serialization mismatch:\n got %x\nwant %s", ser, genesis.Header.Serialization)
	}
	hh, err := consensus.HeaderHash(&genesisHeader, fp(t))
	if err != nil {
		t.Fatalf("HeaderHash genesis: %v", err)
	}
	if hex.EncodeToString(hh) != genesis.Header.HeaderHash {
		t.Fatalf("genesis header hash mismatch: got %x want %s", hh, genesis.Header.HeaderHash)
	}
	// tx_root: single leaf over the genesis txid.
	txid := mustHex(t, genesis.Tx.Txid)
	root, err := validation.ComputeTxRoot([][]byte{txid}, fp(t))
	if err != nil {
		t.Fatalf("ComputeTxRoot genesis: %v", err)
	}
	if hex.EncodeToString(root) != genesis.TxRoot {
		t.Fatalf("genesis tx_root mismatch: got %x want %s", root, genesis.TxRoot)
	}

	// h1 / h2 blocks: byte-for-byte tx + header + roots.
	for _, tc := range []struct {
		name    string
		cb      txRec
		header  headerRec
		hash    string
		txRoot  string
		wtxRoot string
		pay     *txRec
	}{
		{"h1", f.Golden.H1.TxCoinbase, f.Golden.H1.Header, f.Golden.H1.HeaderHash, f.Golden.H1.TxRoot, f.Golden.H1.WtxidRoot, nil},
		{"h2", f.Golden.H2.TxCoinbase, f.Golden.H2.Header, f.Golden.H2.HeaderHash, f.Golden.H2.TxRoot, f.Golden.H2.WtxidRoot, &f.Golden.H2.TxPayment},
	} {
		cb, err := p2p.DecodeTxPayload(txPayloadBytes(t, tc.cb), fp(t))
		if err != nil {
			t.Fatalf("%s coinbase decode: %v", tc.name, err)
		}
		checkTxBytes(t, cb, tc.cb, tc.name+" coinbase")
		hdr := headerFromRec(t, tc.header)
		ser, err := consensus.SerializeHeader(&hdr)
		if err != nil {
			t.Fatalf("%s SerializeHeader: %v", tc.name, err)
		}
		if hex.EncodeToString(ser) != tc.header.Serialization {
			t.Fatalf("%s header serialization mismatch", tc.name)
		}
		hh, err := consensus.HeaderHash(&hdr, fp(t))
		if err != nil {
			t.Fatalf("%s HeaderHash: %v", tc.name, err)
		}
		if hex.EncodeToString(hh) != tc.hash {
			t.Fatalf("%s header hash mismatch: got %x want %s", tc.name, hh, tc.hash)
		}
		// tx_root over [cb txid (+ pay txid)].
		txids := [][]byte{mustHex(t, tc.cb.Txid)}
		wtxids := [][]byte{make([]byte, 32)}
		if tc.pay != nil {
			pay, err := p2p.DecodeTxPayload(txPayloadBytes(t, *tc.pay), fp(t))
			if err != nil {
				t.Fatalf("%s payment decode: %v", tc.name, err)
			}
			checkTxBytes(t, pay, *tc.pay, tc.name+" payment")
			txids = append(txids, mustHex(t, tc.pay.Txid))
			w, err := consensus.ComputeWtxid(pay, fp(t))
			if err != nil {
				t.Fatalf("%s ComputeWtxid: %v", tc.name, err)
			}
			if hex.EncodeToString(w) != tc.pay.Wtxid {
				t.Fatalf("%s payment wtxid mismatch: got %x want %s", tc.name, w, tc.pay.Wtxid)
			}
			wtxids = append(wtxids, w)
		}
		root, err := validation.ComputeTxRoot(txids, fp(t))
		if err != nil {
			t.Fatalf("%s ComputeTxRoot: %v", tc.name, err)
		}
		if hex.EncodeToString(root) != tc.txRoot {
			t.Fatalf("%s tx_root mismatch: got %x want %s", tc.name, root, tc.txRoot)
		}
		wroot, err := validation.ComputeWtxidRoot(wtxids, fp(t))
		if err != nil {
			t.Fatalf("%s ComputeWtxidRoot: %v", tc.name, err)
		}
		if hex.EncodeToString(wroot) != tc.wtxRoot {
			t.Fatalf("%s wtxid root mismatch: got %x want %s", tc.name, wroot, tc.wtxRoot)
		}
	}
	// h2 payment fee facts (from the fixture, recomputed by Go).
	pay, err := p2p.DecodeTxPayload(txPayloadBytes(t, f.Golden.H2.TxPayment), fp(t))
	if err != nil {
		t.Fatalf("decode h2 payment: %v", err)
	}
	res := consensus.VerifyTransaction(pay, consensus.VerifyTxOptions{
		SpentOutputs: spentView(t, map[string]spentEntry{
			f.Golden.H1.CoinbaseTxid + ":0": {
				Amount: 250_000_000, Type: 0x01, Digest: &f.Golden.MinerDigest,
			},
		}),
		ChainFingerprint: fp(t),
	})
	if !res.Valid {
		t.Fatalf("golden h2 payment tx invalid in Go: %s", res.Reason)
	}
	if !res.FeeChecked || res.FeeQunit != f.Golden.H2.PaymentFeePaid {
		t.Fatalf("golden h2 payment fee: got fee=%d checked=%v, want fee=%d checked=true",
			res.FeeQunit, res.FeeChecked, f.Golden.H2.PaymentFeePaid)
	}
	if f.Golden.H2.PaymentFeePaid < f.Golden.H2.PaymentMinFee {
		t.Fatalf("fixture fee below minimum: paid %d < min %d",
			f.Golden.H2.PaymentFeePaid, f.Golden.H2.PaymentMinFee)
	}
}

func checkTxBytes(t *testing.T, tx *consensus.Transaction, rec txRec, label string) {
	t.Helper()
	body, err := consensus.SerializeTxBody(tx)
	if err != nil {
		t.Fatalf("%s SerializeTxBody: %v", label, err)
	}
	if hex.EncodeToString(body) != rec.Body {
		t.Fatalf("%s tx_body mismatch:\n got %x\nwant %s", label, body, rec.Body)
	}
	wit, err := consensus.SerializeWitness(tx)
	if err != nil {
		t.Fatalf("%s SerializeWitness: %v", label, err)
	}
	if hex.EncodeToString(wit) != rec.Witness {
		t.Fatalf("%s witness mismatch", label)
	}
	txid, err := consensus.ComputeTxid(body, fp(t))
	if err != nil {
		t.Fatalf("%s ComputeTxid: %v", label, err)
	}
	if hex.EncodeToString(txid) != rec.Txid {
		t.Fatalf("%s txid mismatch: got %x want %s", label, txid, rec.Txid)
	}
}

// ---------------------------------------------------------------- 2. LWMA

func TestD1LWMAChain(t *testing.T) {
	f := loadFixture(t)
	if len(f.LWMA) != 60 {
		t.Fatalf("lwma_chain: got %d heights, want 60 (h=61..120)", len(f.LWMA))
	}
	for _, row := range f.LWMA {
		got, err := difficulty.LWMATarget(row.SolveTimes, mustBig(t, row.PrevTarget))
		if err != nil {
			t.Fatalf("h=%d LWMATarget: %v", row.Height, err)
		}
		if got.String() != row.Target {
			t.Fatalf("h=%d LWMA target mismatch:\n got %s\nwant %s", row.Height, got.String(), row.Target)
		}
	}
}

// ---------------------------------------------------------------- 3. migration

func TestD1Migration(t *testing.T) {
	f := loadFixture(t)
	for _, h := range f.Migration.Heights {
		got, err := validation.AnnouncementHeights(h.Level, h.HL2, h.Single)
		if err != nil {
			t.Fatalf("level=%d h_l2=%d single=%v: %v", h.Level, h.HL2, h.Single, err)
		}
		if got.NoticeBlocks != h.Notice || got.UpgradeBlocks != h.Upgrade ||
			got.HStart != h.HStart || got.HEnd != h.HEnd || got.HCut != h.HCut ||
			got.FreezeBlocks != h.Freeze {
			t.Fatalf("level=%d h_l2=%d single=%v heights mismatch: got %+v want notice=%d upgrade=%d start=%d end=%d cut=%d freeze=%d",
				h.Level, h.HL2, h.Single, got, h.Notice, h.Upgrade, h.HStart, h.HEnd, h.HCut, h.Freeze)
		}
	}
	if _, err := validation.AnnouncementHeights(3, 1000, false); err == nil {
		t.Fatalf("level 3 must be rejected")
	}
	if _, err := validation.AnnouncementHeights(1, -5, false); err == nil {
		t.Fatalf("negative H_L2 must be rejected")
	}
	for _, c := range f.Migration.Logic {
		act := make(map[uint16]int64, len(c.Activation))
		for k, v := range c.Activation {
			n, err := strconv.ParseUint(k, 10, 16)
			if err != nil {
				t.Fatalf("bad logic key %q: %v", k, err)
			}
			act[uint16(n)] = v
		}
		got, reason := validation.CheckVersionedLogic(c.LogicID, c.Height, act)
		if got != c.Valid {
			t.Fatalf("logic 0x%04X h=%d: Go valid=%v (%s), Python valid=%v (%s)",
				c.LogicID, c.Height, got, reason, c.Valid, c.Reason)
		}
	}
	for _, w := range f.Migration.Withdraw {
		if got := validation.WithdrawEffective(w.HW, w.HCut); got != w.Effective {
			t.Fatalf("withdraw_effective(%d, %d): got %v want %v", w.HW, w.HCut, got, w.Effective)
		}
	}
	rec := &validation.AnnounceRecord{
		AnnID: mustHex(t, strings.Repeat("02", 32)), Layer: 0x01, Level: 1, Seq: 1,
		HL2: 1000, AnchorHash: make([]byte, 32), HStart: 127720, HEnd: 646120,
		HCut: 107560, SingleSigEmergency: false, HInc: 1500,
	}
	for _, a := range f.Migration.Active {
		if got := validation.AnnouncementActive(rec, a.Height, false); got != a.Active {
			t.Fatalf("announcement_active(h=%d): got %v want %v", a.Height, got, a.Active)
		}
	}
	a := &validation.AnnounceRecord{
		AnnID: mustHex(t, strings.Repeat("02", 32)), Layer: 0x01, Level: 1, Seq: 1,
		HL2: 1000, AnchorHash: make([]byte, 32), HStart: 127720, HEnd: 646120,
		HCut: 107560, SingleSigEmergency: false, HInc: 1500,
	}
	b := &validation.AnnounceRecord{
		AnnID: mustHex(t, strings.Repeat("01", 32)), Layer: 0x01, Level: 1, Seq: 2,
		HL2: 1000, AnchorHash: make([]byte, 32), HStart: 127720, HEnd: 646120,
		HCut: 107560, SingleSigEmergency: false, HInc: 1500,
	}
	c := &validation.AnnounceRecord{
		AnnID: make([]byte, 32), Layer: 0x01, Level: 1, Seq: 1,
		HL2: 1000, AnchorHash: make([]byte, 32), HStart: 127720, HEnd: 646120,
		HCut: 107560, SingleSigEmergency: true, HInc: 1500,
	}
	if w := validation.ResolveConflict([]*validation.AnnounceRecord{a, b, c}); w == nil || hex.EncodeToString(w.AnnID) != f.Migration.Conflict.ABCWinner {
		t.Fatalf("resolve_conflict([a,b,c]): got %v want ann_id %s", w, f.Migration.Conflict.ABCWinner)
	}
	if w := validation.ResolveConflict([]*validation.AnnounceRecord{a, c}); w == nil || hex.EncodeToString(w.AnnID) != f.Migration.Conflict.ACWinner {
		t.Fatalf("resolve_conflict([a,c]): got %v want ann_id %s", w, f.Migration.Conflict.ACWinner)
	}
	if w := validation.ResolveConflict(nil); w != nil {
		t.Fatalf("resolve_conflict([]) must be nil, got %v", w)
	}
	late := &validation.AnnounceRecord{
		AnnID: mustHex(t, strings.Repeat("03", 32)), Layer: 0x01, Level: 1, Seq: 2,
		HL2: 1000, AnchorHash: make([]byte, 32), HStart: 127720, HEnd: 646120,
		HCut: 107560, SingleSigEmergency: false, HInc: 200000,
	}
	for i, want := range []struct {
		newRec, cur *validation.AnnounceRecord
		valid       bool
	}{{b, a, f.Migration.Replacement[0].Valid}, {late, a, f.Migration.Replacement[1].Valid}} {
		got, reason := validation.ReplacementValid(want.newRec, want.cur)
		if got != want.valid {
			t.Fatalf("replacement_valid case %d: got %v (%s), want %v", i, got, reason, want.valid)
		}
	}
}

func TestD1Reorg(t *testing.T) {
	f := loadFixture(t)
	for i, c := range f.Reorg {
		var oldCW, newCW *big.Int
		if c.OldCW != nil {
			oldCW = mustBig(t, *c.OldCW)
		}
		if c.NewCW != nil {
			newCW = mustBig(t, *c.NewCW)
		}
		oldTip := mustHex(t, strings.Repeat("aa", 32))
		newTip := mustHex(t, strings.Repeat("bb", 32))
		if c.SameTip {
			newTip = oldTip
		}
		ev, err := reorg.DetectReorg(oldTip, newTip, c.ForkHeight, c.Depth, oldCW, newCW)
		if err != nil {
			t.Fatalf("case %d DetectReorg: %v", i, err)
		}
		if c.Event == nil {
			if ev != nil {
				t.Fatalf("case %d: Go returned event %+v, Python returned none", i, ev)
			}
			continue
		}
		if ev == nil {
			t.Fatalf("case %d: Go returned none, Python returned %+v", i, c.Event)
		}
		if ev.ForkHeight != c.Event.ForkHeight || ev.Depth != c.Event.Depth || ev.NeedsAlert() != c.Event.NeedsAlert {
			t.Fatalf("case %d: Go event %+v alert=%v, Python %+v", i, ev, ev.NeedsAlert(), c.Event)
		}
	}
}

// ---------------------------------------------------------------- 5. diff blocks

func TestD1DiffBlocks(t *testing.T) {
	f := loadFixture(t)
	if len(f.DiffBlocks) != 12 {
		t.Fatalf("diff_blocks: got %d, want 12", len(f.DiffBlocks))
	}
	for _, c := range f.DiffBlocks {
		t.Run(c.ID, func(t *testing.T) {
			blk := decodeBlock(t, c.BlockPayload)
			// txid field overrides (not on the wire; carried side-channel).
			for idxStr, txidHex := range c.TxidOverrides {
				idx, err := strconv.Atoi(idxStr)
				if err != nil {
					t.Fatalf("bad override index %q: %v", idxStr, err)
				}
				blk.Transactions[idx].TxID = mustHex(t, txidHex)
			}
			var parent *consensus.BlockHeader
			if c.Parent != nil {
				h := headerFromRec(t, *c.Parent)
				parent = &h
			}
			opts := validation.ValidateBlockOptions{
				ChainFingerprint: fp(t),
				SpentOutputs:     spentView(t, c.Spent),
			}
			if c.HEnd != nil {
				opts.HEnd = *c.HEnd
			}
			res := validation.ValidateBlock(blk, parent, mustBig(t, c.ExpectedTarget), opts)
			if res.Valid != c.Python.Valid {
				t.Fatalf("verdict mismatch: Go valid=%v (%s), Python valid=%v (%s)",
					res.Valid, res.Reason, c.Python.Valid, c.Python.Reason)
			}
			if res.Orphan != c.Python.Orphan {
				t.Fatalf("orphan mismatch: Go %v, Python %v", res.Orphan, c.Python.Orphan)
			}
			if !c.Python.Valid && !strings.Contains(res.Reason, c.Python.Marker) {
				t.Fatalf("reason mismatch: Go reason %q lacks Python marker %q (Python reason %q)",
					res.Reason, c.Python.Marker, c.Python.Reason)
			}
		})
	}
}

// ---------------------------------------------------------------- 6. diff txs

func TestD1DiffTxs(t *testing.T) {
	f := loadFixture(t)
	if len(f.DiffTxs) != 5 {
		t.Fatalf("diff_txs: got %d, want 5", len(f.DiffTxs))
	}
	for _, c := range f.DiffTxs {
		t.Run(c.ID, func(t *testing.T) {
			tx, err := p2p.DecodeTxPayload(mustHex(t, c.TxPayload), fp(t))
			if err != nil {
				t.Fatalf("DecodeTxPayload: %v", err)
			}
			vo := consensus.VersionedOptions{CheckLogic: validation.CheckVersionedLogic}
			if c.Height != nil {
				h := *c.Height
				vo.Height = &h
			}
			if c.Activation != nil {
				vo.ActivationHeights = make(map[uint16]int64, len(c.Activation))
				for k, v := range c.Activation {
					n, err := strconv.ParseUint(k, 10, 16)
					if err != nil {
						t.Fatalf("bad activation key %q: %v", k, err)
					}
					vo.ActivationHeights[uint16(n)] = v
				}
			}
			if c.VersionedIn != nil {
				vo.VersionedInputs = make(map[int]uint16, len(c.VersionedIn))
				for k, v := range c.VersionedIn {
					n, err := strconv.Atoi(k)
					if err != nil {
						t.Fatalf("bad versioned input key %q: %v", k, err)
					}
					vo.VersionedInputs[n] = v
				}
			}
			if c.VersionedOut != nil {
				vo.VersionedOutputs = make(map[int]uint16, len(c.VersionedOut))
				for k, v := range c.VersionedOut {
					n, err := strconv.Atoi(k)
					if err != nil {
						t.Fatalf("bad versioned output key %q: %v", k, err)
					}
					vo.VersionedOutputs[n] = v
				}
			}
			res := consensus.VerifyTransaction(tx, consensus.VerifyTxOptions{
				SpentOutputs:     spentView(t, c.Spent),
				ChainFingerprint: fp(t),
				Versioned:        vo,
			})
			if res.Valid != c.Python.Valid {
				t.Fatalf("verdict mismatch: Go valid=%v (%s), Python valid=%v (%s)",
					res.Valid, res.Reason, c.Python.Valid, c.Python.Reason)
			}
			if c.Python.Valid {
				if res.FeeQunit != c.Python.FeeQunit || res.FeeChecked != c.Python.FeeChecked {
					t.Fatalf("fee mismatch: Go fee=%d checked=%v, Python fee=%d checked=%v",
						res.FeeQunit, res.FeeChecked, c.Python.FeeQunit, c.Python.FeeChecked)
				}
			} else if !strings.Contains(res.Reason, c.Python.Marker) {
				t.Fatalf("reason mismatch: Go reason %q lacks Python marker %q (Python reason %q)",
					res.Reason, c.Python.Marker, c.Python.Reason)
			}
		})
	}
}

// ---------------------------------------------------------------- 7. UTXO

func TestD1UTXOSequence(t *testing.T) {
	f := loadFixture(t)
	set := utxo.NewUtxoSet()
	// Genesis block (rebuilt from golden header + tx; no block payload
	// is emitted for genesis — it is the fixed A.5 block).
	genesisTx, err := p2p.DecodeTxPayload(txPayloadBytes(t, f.Golden.Genesis.Tx), fp(t))
	if err != nil {
		t.Fatalf("decode genesis tx: %v", err)
	}
	genesisHeader := headerFromRec(t, f.Golden.Genesis.Header)
	genesisBlock := &validation.Block{Header: genesisHeader, Transactions: []consensus.Transaction{*genesisTx}}
	if _, err := utxo.ApplyBlockToUTXO(genesisBlock, set, fp(t)); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	assertSnapshot(t, set, f.UTXOSeq[0].Entries, "after genesis")
	// h1 / h2 via the validated path (validation + apply, real sigs).
	h1 := decodeBlock(t, f.Golden.H1.BlockPayload)
	if _, err := utxo.ApplyValidatedBlock(h1, set, &genesisHeader, consensus.TargetPow2(224),
		utxo.ApplyValidatedOptions{ChainFingerprint: fp(t)}); err != nil {
		t.Fatalf("apply_validated h1: %v", err)
	}
	assertSnapshot(t, set, f.UTXOSeq[1].Entries, "after h1")
	h2 := decodeBlock(t, f.Golden.H2.BlockPayload)
	h1Header := h1.Header
	if _, err := utxo.ApplyValidatedBlock(h2, set, &h1Header, consensus.TargetPow2(224),
		utxo.ApplyValidatedOptions{ChainFingerprint: fp(t)}); err != nil {
		t.Fatalf("apply_validated h2: %v", err)
	}
	assertSnapshot(t, set, f.UTXOSeq[2].Entries, "after h2")
}

// ---------------------------------------------------------------- 8. reorg

func TestD1ReorgSequence(t *testing.T) {
	f := loadFixture(t)
	set := utxo.NewUtxoSet()
	genesisTx, err := p2p.DecodeTxPayload(txPayloadBytes(t, f.Golden.Genesis.Tx), fp(t))
	if err != nil {
		t.Fatalf("decode genesis tx: %v", err)
	}
	genesisHeader := headerFromRec(t, f.Golden.Genesis.Header)
	genesisBlock := &validation.Block{Header: genesisHeader, Transactions: []consensus.Transaction{*genesisTx}}
	h1 := decodeBlock(t, f.Golden.H1.BlockPayload)
	h2 := decodeBlock(t, f.Golden.H2.BlockPayload)
	h2Alt := decodeBlock(t, f.ReorgSeq.H2AltPayload)
	if _, err := utxo.ApplyBlockToUTXO(genesisBlock, set, fp(t)); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	if _, err := utxo.ApplyBlockToUTXO(h1, set, fp(t)); err != nil {
		t.Fatalf("apply h1: %v", err)
	}
	assertSnapshot(t, set, f.ReorgSeq.AfterH1, "after h1 (fork point)")
	receipt, err := utxo.ApplyBlockToUTXO(h2, set, fp(t))
	if err != nil {
		t.Fatalf("apply h2: %v", err)
	}
	assertSnapshot(t, set, f.ReorgSeq.AfterH2, "after h2")
	if err := utxo.RollbackBlock(h2, set, receipt, nil); err != nil {
		t.Fatalf("rollback h2: %v", err)
	}
	assertSnapshot(t, set, f.ReorgSeq.AfterRollback, "after rollback h2")
	if _, err := utxo.ApplyBlockToUTXO(h2Alt, set, fp(t)); err != nil {
		t.Fatalf("apply h2-alt: %v", err)
	}
	assertSnapshot(t, set, f.ReorgSeq.AfterH2Alt, "after h2-alt")
	// Chain selection: h2 and h2-alt carry the same target, so the
	// same single-block work — equal work means first-seen wins, no
	// switch (Python detect_reorg returns None for new <= old).
	w2, err := consensus.Chainwork(h2.Header.Target)
	if err != nil {
		t.Fatalf("chainwork h2: %v", err)
	}
	wAlt, err := consensus.Chainwork(h2Alt.Header.Target)
	if err != nil {
		t.Fatalf("chainwork h2-alt: %v", err)
	}
	if w2.Cmp(wAlt) != 0 {
		t.Fatalf("fork work differs: h2 %v vs h2-alt %v (fixture assumes equal)", w2, wAlt)
	}
	h2Hash, err := consensus.HeaderHash(&h2.Header, fp(t))
	if err != nil {
		t.Fatalf("h2 header hash: %v", err)
	}
	h2AltHash, err := consensus.HeaderHash(&h2Alt.Header, fp(t))
	if err != nil {
		t.Fatalf("h2-alt header hash: %v", err)
	}
	ev, err := reorg.DetectReorg(h2Hash, h2AltHash, 1, 1, w2, wAlt)
	if err != nil {
		t.Fatalf("DetectReorg equal work: %v", err)
	}
	if ev != nil {
		t.Fatalf("equal-work fork must not switch (first-seen wins), got %+v", ev)
	}
	ev, err = reorg.DetectReorg(h2Hash, h2AltHash, 1, 1, w2, new(big.Int).Add(wAlt, big.NewInt(1)))
	if err != nil {
		t.Fatalf("DetectReorg more work: %v", err)
	}
	if ev == nil {
		t.Fatalf("more-work fork must switch, got nil event")
	}
}

// ---------------------------------------------------------------- 9. gossip

func TestD1GossipEnvelopes(t *testing.T) {
	f := loadFixture(t)
	pk := mustHex(t, f.Gossip.PublicKey)
	nodeID := mustHex(t, f.Gossip.NodeID)
	if got, err := p2p.NodeIDForPublicKey(pk); err != nil {
		t.Fatalf("NodeIDForPublicKey: %v", err)
	} else if hex.EncodeToString(got) != f.Gossip.NodeID {
		t.Fatalf("node_id mismatch: got %x want %s", got, f.Gossip.NodeID)
	}
	// Tx envelope: decode, verify the Python ML-DSA-65 signature, and
	// check the payload is the golden h2 payment payload, byte-for-byte.
	env, err := p2p.DecodeGossipEnvelope(mustHex(t, f.Gossip.TxEnvelope))
	if err != nil {
		t.Fatalf("decode tx envelope: %v", err)
	}
	if env.MsgType != p2p.MsgTypeTx || env.Seq != f.Gossip.SeqTx || env.Timestamp != f.Gossip.Timestamp {
		t.Fatalf("tx envelope fields: type=%d seq=%d ts=%d", env.MsgType, env.Seq, env.Timestamp)
	}
	if !hexEqual(env.SenderNodeID, nodeID) || hex.EncodeToString(env.Payload) != f.Gossip.TxPayload {
		t.Fatalf("tx envelope sender/payload mismatch")
	}
	ok, err := crypto.Verify(crypto.AlgMLDSA65, pk, env.Message, env.Signature, []byte("QAM/v6/p2p"))
	if err != nil || !ok {
		t.Fatalf("Go verification of Python gossip signature failed: ok=%v err=%v", ok, err)
	}
	tx, err := p2p.DecodeTxPayload(env.Payload, fp(t))
	if err != nil {
		t.Fatalf("decode tx payload from envelope: %v", err)
	}
	body, err := consensus.SerializeTxBody(tx)
	if err != nil {
		t.Fatalf("re-serialize tx from envelope: %v", err)
	}
	if hex.EncodeToString(body) != f.Golden.H2.TxPayment.Body {
		t.Fatalf("envelope tx body != golden h2 payment body")
	}
	// Block envelope: same, plus the decoded header hashes to h1.
	envB, err := p2p.DecodeGossipEnvelope(mustHex(t, f.Gossip.BlockEnvelope))
	if err != nil {
		t.Fatalf("decode block envelope: %v", err)
	}
	if envB.MsgType != p2p.MsgTypeBlock || envB.Seq != f.Gossip.SeqBlock {
		t.Fatalf("block envelope fields: type=%d seq=%d", envB.MsgType, envB.Seq)
	}
	ok, err = crypto.Verify(crypto.AlgMLDSA65, pk, envB.Message, envB.Signature, []byte("QAM/v6/p2p"))
	if err != nil || !ok {
		t.Fatalf("Go verification of Python block gossip signature failed: ok=%v err=%v", ok, err)
	}
	blk, err := p2p.DecodeBlockPayload(envB.Payload, fp(t))
	if err != nil {
		t.Fatalf("decode block payload from envelope: %v", err)
	}
	hh, err := consensus.HeaderHash(&blk.Header, fp(t))
	if err != nil {
		t.Fatalf("header hash of envelope block: %v", err)
	}
	if hex.EncodeToString(hh) != f.Golden.H1.HeaderHash {
		t.Fatalf("envelope block header hash mismatch: got %x want %s", hh, f.Golden.H1.HeaderHash)
	}
	// NODEID envelope: no signature, payload is the node_id itself.
	envN, err := p2p.DecodeGossipEnvelope(mustHex(t, f.Gossip.NodeIDEnvelope))
	if err != nil {
		t.Fatalf("decode nodeid envelope: %v", err)
	}
	if envN.MsgType != p2p.MsgTypeNodeID || envN.Seq != f.Gossip.SeqNodeID || len(envN.Signature) != 0 {
		t.Fatalf("nodeid envelope fields: type=%d seq=%d siglen=%d", envN.MsgType, envN.Seq, len(envN.Signature))
	}
	if !hexEqual(envN.Payload, nodeID) {
		t.Fatalf("nodeid envelope payload != node_id")
	}
}

func hexEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- 10. cross-read

func TestD1CrossReadDB(t *testing.T) {
	f := loadFixture(t)
	// (a) Go opens the PYTHON-written node.db and reads both tables.
	pyDB := filepath.Join("testdata", "py-node.db")
	if _, err := os.Stat(pyDB); err != nil {
		t.Fatalf("py-node.db missing (regenerate with scripts/gen_d1_fixtures.py): %v", err)
	}
	store, err := utxo.NewUtxoStore(pyDB)
	if err != nil {
		t.Fatalf("Go open py-node.db: %v", err)
	}
	rows, err := store.LoadAll()
	if err != nil {
		t.Fatalf("Go LoadAll py-node.db: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close py store: %v", err)
	}
	final := f.UTXOSeq[len(f.UTXOSeq)-1]
	if len(rows) != len(final.Entries) {
		t.Fatalf("py-node.db UTXO rows: Go read %d, want %d", len(rows), len(final.Entries))
	}
	for _, w := range final.Entries {
		u, ok := rows[consensus.UTXOKey{TxID: mustHex32(t, w.Txid), Index: w.Index}]
		if !ok {
			t.Fatalf("py-node.db missing UTXO %s:%d", w.Txid, w.Index)
		}
		if u.AmountQunit != w.Amount || u.TypeByte != byte(w.Type) || hex.EncodeToString(u.OwnerDigest) != w.Digest {
			t.Fatalf("py-node.db UTXO %s:%d mismatch: got %+v want %+v", w.Txid, w.Index, u, w)
		}
	}
	seq, err := p2p.NewSeqStore(pyDB)
	if err != nil {
		t.Fatalf("Go open py-node.db seq store: %v", err)
	}
	w, err := seq.Load(mustHex(t, f.CrossRead.LastSeq.Sender), fp(t))
	if err != nil {
		t.Fatalf("Go SeqStore.Load py-node.db: %v", err)
	}
	if err := seq.Close(); err != nil {
		t.Fatalf("close py seq store: %v", err)
	}
	if w == nil || w.HighestSeq == nil || *w.HighestSeq != f.CrossRead.LastSeq.Highest {
		t.Fatalf("py-node.db last_seq highest: got %v want %d", w, f.CrossRead.LastSeq.Highest)
	}
	seen := w.Seen()
	for _, s := range f.CrossRead.LastSeq.Seen {
		if _, ok := seen[s]; !ok {
			t.Fatalf("py-node.db last_seq seen missing %d (got %v)", s, seen)
		}
	}

	// (b) Go writes go-node.db (same schema, same final snapshot +
	// same last_seq row); scripts/verify_crossread.py opens it with
	// Python sqlite3 and compares. This test re-opens it too.
	outDir := filepath.Join("testdata", "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("mkdir out: %v", err)
	}
	goDB := filepath.Join(outDir, "go-node.db")
	_ = os.Remove(goDB)
	set := utxo.NewUtxoSet()
	h1 := decodeBlock(t, f.Golden.H1.BlockPayload)
	h2 := decodeBlock(t, f.Golden.H2.BlockPayload)
	genesisTx, err := p2p.DecodeTxPayload(txPayloadBytes(t, f.Golden.Genesis.Tx), fp(t))
	if err != nil {
		t.Fatalf("decode genesis tx: %v", err)
	}
	genesisHeader := headerFromRec(t, f.Golden.Genesis.Header)
	genesisBlock := &validation.Block{Header: genesisHeader, Transactions: []consensus.Transaction{*genesisTx}}
	for _, blk := range []*validation.Block{genesisBlock, h1, h2} {
		if _, err := utxo.ApplyBlockToUTXO(blk, set, fp(t)); err != nil {
			t.Fatalf("apply for go-node.db: %v", err)
		}
	}
	assertSnapshot(t, set, final.Entries, "go-node.db snapshot")
	gstore, err := utxo.NewUtxoStore(goDB)
	if err != nil {
		t.Fatalf("Go open go-node.db: %v", err)
	}
	if err := gstore.SaveAll(set); err != nil {
		t.Fatalf("Go SaveAll go-node.db: %v", err)
	}
	if err := gstore.Close(); err != nil {
		t.Fatalf("close go store: %v", err)
	}
	gseq, err := p2p.NewSeqStore(goDB)
	if err != nil {
		t.Fatalf("Go open go-node.db seq store: %v", err)
	}
	rw := p2p.NewReplayWindow(mustHex(t, f.CrossRead.LastSeq.Sender))
	seenMap := make(map[int64]struct{}, len(f.CrossRead.LastSeq.Seen))
	for _, s := range f.CrossRead.LastSeq.Seen {
		seenMap[s] = struct{}{}
	}
	if err := rw.Restore(f.CrossRead.LastSeq.Highest, seenMap); err != nil {
		t.Fatalf("Restore replay window: %v", err)
	}
	if err := gseq.Save(mustHex(t, f.CrossRead.LastSeq.Sender), fp(t), rw); err != nil {
		t.Fatalf("Go SeqStore.Save go-node.db: %v", err)
	}
	if err := gseq.Close(); err != nil {
		t.Fatalf("close go seq store: %v", err)
	}
	// Re-open and confirm round-trip.
	rstore, err := utxo.NewUtxoStore(goDB)
	if err != nil {
		t.Fatalf("reopen go-node.db: %v", err)
	}
	rrows, err := rstore.LoadAll()
	if err != nil {
		t.Fatalf("reload go-node.db: %v", err)
	}
	if err := rstore.Close(); err != nil {
		t.Fatalf("close reopened store: %v", err)
	}
	if len(rrows) != len(final.Entries) {
		t.Fatalf("go-node.db round-trip rows %d, want %d", len(rrows), len(final.Entries))
	}
	t.Logf("cross-read: py-node.db read OK (%d UTXOs, last_seq highest=%d); go-node.db written to %s",
		len(rows), f.CrossRead.LastSeq.Highest, goDB)
}
