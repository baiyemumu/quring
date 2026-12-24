// SPDX-License-Identifier: Apache-2.0
// Ethash miner for Apple GPUs. Speaks eth_getWork, so it works through getwork-bridge.py.
//   cd implementations/python/tools/gpu-miner && swiftc -O ethash-metal.swift -o ethash-metal
//   ./ethash-metal --dag qam-ethash-dag-epoch0.bin --verify
//   ./ethash-metal --dag qam-ethash-dag-epoch0.bin --url http://127.0.0.1:8545 [--max-blocks 1]
// The DAG file comes from packaging/dag-gen.c. Epoch 0 only: it refuses any other DAG, always runs the
// five-vector self-test, and stops if the work's seed hash is not epoch 0. Later epochs: use
// getwork-bridge.py with ethminer, which builds its own DAG.
import Foundation
import Metal

let source = """
#include <metal_stdlib>
using namespace metal;
constant ulong RC[24] = {
 0x0000000000000001UL,0x0000000000008082UL,0x800000000000808aUL,0x8000000080008000UL,
 0x000000000000808bUL,0x0000000080000001UL,0x8000000080008081UL,0x8000000000008009UL,
 0x000000000000008aUL,0x0000000000000088UL,0x0000000080008009UL,0x000000008000000aUL,
 0x000000008000808bUL,0x800000000000008bUL,0x8000000000008089UL,0x8000000000008003UL,
 0x8000000000008002UL,0x8000000000000080UL,0x000000000000800aUL,0x800000008000000aUL,
 0x8000000080008081UL,0x8000000000008080UL,0x0000000080000001UL,0x8000000080008008UL};
constant uint ROT[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
constant uint PIL[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
static void keccakf(thread ulong *s) {
  for (uint r = 0; r < 24; r++) {
    ulong c[5];
    for (uint i = 0; i < 5; i++) c[i] = s[i] ^ s[i+5] ^ s[i+10] ^ s[i+15] ^ s[i+20];
    for (uint i = 0; i < 5; i++) {
      ulong t = c[(i+4)%5] ^ rotate(c[(i+1)%5], 1UL);
      for (uint j = 0; j < 25; j += 5) s[j+i] ^= t;
    }
    ulong t = s[1];
    for (uint i = 0; i < 24; i++) { uint j = PIL[i]; ulong b = s[j]; s[j] = rotate(t, (ulong)ROT[i]); t = b; }
    for (uint j = 0; j < 25; j += 5) {
      ulong a0 = s[j], a1 = s[j+1], a2 = s[j+2], a3 = s[j+3], a4 = s[j+4];
      s[j] = a0 ^ (~a1 & a2); s[j+1] = a1 ^ (~a2 & a3); s[j+2] = a2 ^ (~a3 & a4);
      s[j+3] = a3 ^ (~a4 & a0); s[j+4] = a4 ^ (~a0 & a1);
    }
    s[0] ^= RC[r];
  }
}
struct Job { ulong header[4]; ulong start; ulong top; uint pages; uint all; };
struct Hit { ulong nonce; ulong mix[4]; ulong result[4]; };
static ulong bswap(ulong v) {
  v = ((v & 0x00ff00ff00ff00ffUL) << 8) | ((v >> 8) & 0x00ff00ff00ff00ffUL);
  v = ((v & 0x0000ffff0000ffffUL) << 16) | ((v >> 16) & 0x0000ffff0000ffffUL);
  return (v << 32) | (v >> 32);
}
static uint fnv(uint a, uint b) { return (a * 0x01000193u) ^ b; }
kernel void search(device const uint4 *dag [[buffer(0)]], constant Job &job [[buffer(1)]],
                   device atomic_uint *count [[buffer(2)]], device Hit *hits [[buffer(3)]],
                   uint gid [[thread_position_in_grid]]) {
  ulong nonce = job.start + gid;
  ulong s[25] = {0};
  for (uint i = 0; i < 4; i++) s[i] = job.header[i];
  s[4] = nonce; s[5] = 1; s[8] = 0x8000000000000000UL;
  keccakf(s);
  uint4 half4[4], mix[8];
  for (uint i = 0; i < 4; i++) half4[i] = uint4(as_type<uint2>(s[2*i]), as_type<uint2>(s[2*i+1]));
  for (uint i = 0; i < 8; i++) mix[i] = half4[i & 3];
  uint s0 = half4[0].x;
  for (uint i = 0; i < 64; i++) {
    uint w = i & 31;
    uint p = fnv(s0 ^ i, mix[w >> 2][w & 3]) % job.pages;
    device const uint4 *page = dag + (ulong)p * 8;
    for (uint k = 0; k < 8; k++) mix[k] = (mix[k] * 0x01000193u) ^ page[k];
  }
  uint c[8];
  for (uint j = 0; j < 8; j++) c[j] = fnv(fnv(fnv(mix[j].x, mix[j].y), mix[j].z), mix[j].w);
  ulong t[25] = {0};
  for (uint i = 0; i < 8; i++) t[i] = s[i];
  for (uint i = 0; i < 4; i++) t[8+i] = as_type<ulong>(uint2(c[2*i], c[2*i+1]));
  t[12] = 1; t[16] = 0x8000000000000000UL;
  ulong m[4] = {t[8], t[9], t[10], t[11]};
  keccakf(t);
  if (job.all || bswap(t[0]) <= job.top) {
    uint n = atomic_fetch_add_explicit(count, 1, memory_order_relaxed);
    if (n < 64) { hits[n].nonce = nonce; for (uint i = 0; i < 4; i++) { hits[n].mix[i] = m[i]; hits[n].result[i] = t[i]; } }
  }
}
"""

func die(_ s: String) -> Never { FileHandle.standardError.write((s + "\n").data(using: .utf8)!); exit(2) }
func arg(_ n: String) -> String? {
    guard let i = CommandLine.arguments.firstIndex(of: n), i + 1 < CommandLine.arguments.count else { return nil }
    return CommandLine.arguments[i + 1]
}
func unhex(_ s: String) -> [UInt8]? {
    let h = Array((s.hasPrefix("0x") ? String(s.dropFirst(2)) : s).utf8)
    guard h.count % 2 == 0 else { return nil }
    var out = [UInt8]()
    for i in stride(from: 0, to: h.count, by: 2) {
        guard let b = UInt8(String(bytes: h[i..<i + 2], encoding: .utf8)!, radix: 16) else { return nil }
        out.append(b)
    }
    return out
}
func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func words(_ b: [UInt8]) -> [UInt64] { (0..<4).map { i in (0..<8).reduce(UInt64(0)) { $0 | UInt64(b[i * 8 + $1]) << UInt64(8 * $1) } } }
func stamp() -> String { ISO8601DateFormatter().string(from: Date()) }

guard let dagPath = arg("--dag") else { die("need --dag <file>") }
guard let dev = MTLCreateSystemDefaultDevice(), let queue = dev.makeCommandQueue() else { die("no Metal GPU") }
let fd = open(dagPath, O_RDONLY)
guard fd >= 0 else { die("cannot open \(dagPath)") }
let size = Int(lseek(fd, 0, SEEK_END))
let epoch0Size = 1073739904
guard size == epoch0Size else { die("this miner supports epoch 0 only (a \(epoch0Size)-byte DAG); for later epochs use getwork-bridge.py with ethminer") }
guard let dag = dev.makeBuffer(length: size, options: .storageModeShared) else { die("not enough memory for the DAG") }
var off = 0
while off < size { let n = pread(fd, dag.contents() + off, min(size - off, 1 << 28), off_t(off)); if n <= 0 { die("short read") }; off += n }
close(fd)
let pipe: MTLComputePipelineState
do { pipe = try dev.makeComputePipelineState(function: try dev.makeLibrary(source: source, options: nil).makeFunction(name: "search")!) } catch { die("\(error)") }
let count = dev.makeBuffer(length: 4, options: .storageModeShared)!
let hits = dev.makeBuffer(length: 64 * 72, options: .storageModeShared)!

struct Hit { var nonce: UInt64; var mix: [UInt8]; var result: [UInt8] }
func run(_ header: [UInt8], _ start: UInt64, _ n: Int, _ top: UInt64, all: Bool = false) -> [Hit] {
    var job = [UInt64](words(header)) + [start, top, UInt64(size / 128) | (all ? 1 << 32 : 0)]
    count.contents().storeBytes(of: 0, as: UInt32.self)
    let cb = queue.makeCommandBuffer()!, e = cb.makeComputeCommandEncoder()!
    e.setComputePipelineState(pipe)
    e.setBuffer(dag, offset: 0, index: 0); e.setBytes(&job, length: 56, index: 1)
    e.setBuffer(count, offset: 0, index: 2); e.setBuffer(hits, offset: 0, index: 3)
    e.dispatchThreads(MTLSize(width: n, height: 1, depth: 1), threadsPerThreadgroup: MTLSize(width: min(pipe.maxTotalThreadsPerThreadgroup, 256), height: 1, depth: 1))
    e.endEncoding(); cb.commit(); cb.waitUntilCompleted()
    if let err = cb.error { die("GPU error: \(err)") }
    return (0..<min(64, Int(count.contents().load(as: UInt32.self)))).map { i in
        let p = hits.contents() + i * 72
        let bytes = [UInt8](UnsafeRawBufferPointer(start: p + 8, count: 64))
        return Hit(nonce: p.load(as: UInt64.self), mix: Array(bytes[0..<32]), result: Array(bytes[32..<64]))
    }
}

// Published vectors for epoch 0, zero header, nonces 0 to 4 (from ethash_cuda_mine.cu).
let want = ["66168636ccf123558a858e585bf81400de28947be61d503c311dbb9d09703eed",
            "cc1db6e8454bd7194c2cfb4695c21346ea355ef9134f954cd2232c5eb0cbd34c",
            "c03d9bb7fe57aeb7fc351f23cbdb5d658c5be09fcead67700354ef5da510500f",
            "a8ab313d32dbbb30a6bfd40e6fe5a35c84afd23fedf27e60fc8ba30f8d284610",
            "a719906778aa3774ea55f25f4ffcf54ec9e1b6a0198ea3aa4fc0809f2f344f2c"]
do {
    let got = run([UInt8](repeating: 0, count: 32), 0, 5, 0, all: true).sorted { $0.nonce < $1.nonce }
    guard got.map({ hex($0.result) }) == want else { die("self-test FAILED: wrong hashes") }
    print("self-test 5/5 on \(dev.name)")
}
let batch = 1 << 20
if CommandLine.arguments.contains("--verify") {
    let t = Date()
    for i in 0..<20 { _ = run([UInt8](repeating: 0, count: 32), UInt64(i * batch), batch, 0) }
    print(String(format: "%.2f MH/s", Double(20 * batch) / Date().timeIntervalSince(t) / 1e6))
    exit(0)
}

setvbuf(stdout, nil, _IOLBF, 0)
let url = URL(string: arg("--url") ?? "http://127.0.0.1:8545")!
let maxBlocks = Int(arg("--max-blocks") ?? "0") ?? 0
func rpc(_ method: String, _ params: [String]) -> Any? {
    var r = URLRequest(url: url, timeoutInterval: 60)
    r.httpMethod = "POST"; r.setValue("application/json", forHTTPHeaderField: "Content-Type")
    r.httpBody = try? JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": 1, "method": method, "params": params])
    let done = DispatchSemaphore(value: 0); var out: Any?
    URLSession.shared.dataTask(with: r) { d, _, e in
        if let d = d, let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            if let err = j["error"] { print("\(stamp()) \(method): \(err)") } else { out = j["result"] }
        } else { print("\(stamp()) \(method): \(e?.localizedDescription ?? "bad reply")") }
        done.signal()
    }.resume()
    done.wait(); return out
}
let lock = NSLock()
var work: [String]?, workAt = Date.distantPast
Thread.detachNewThread {
    while true {
        if let w = rpc("eth_getWork", []) as? [String], w.count >= 3 { lock.lock(); work = w; workAt = Date(); lock.unlock() }
        Thread.sleep(forTimeInterval: 3)
    }
}
let epoch0Seed = "0x" + String(repeating: "0", count: 64)
var header = "", nonce: UInt64 = 0, accepted = 0, hashes = 0.0, since = Date()
while true {
    lock.lock(); let w = work, age = Date().timeIntervalSince(workAt); lock.unlock()
    guard let w = w, age < 90, let h = unhex(w[0]), let t = unhex(w[2]), h.count == 32, t.count == 32 else { Thread.sleep(forTimeInterval: 0.5); continue }
    guard w[1].lowercased() == epoch0Seed else { die("seed hash \(w[1]) is not epoch 0: this DAG would mine the wrong data") }
    if w[0] != header { header = w[0]; nonce = UInt64.random(in: 0..<(1 << 63)) }
    let top = t[0..<8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
    for hit in run(h, nonce, batch, top) where hit.result.lexicographicallyPrecedes(t) {
        let ok = rpc("eth_submitWork", [String(format: "0x%016llx", hit.nonce), w[0], "0x" + hex(hit.mix)]) as? Bool ?? false
        print("\(stamp()) solution height=\(w.count > 3 ? w[3] : "?") nonce=\(hit.nonce) accepted=\(ok)")
        if ok { accepted += 1; if maxBlocks > 0 && accepted >= maxBlocks { exit(0) } }
        lock.lock(); work = nil; lock.unlock()
        break
    }
    nonce &+= UInt64(batch); hashes += Double(batch)
    if Date().timeIntervalSince(since) > 30 {
        print(String(format: "\(stamp()) %.2f MH/s height=%@", hashes / Date().timeIntervalSince(since) / 1e6, w.count > 3 ? w[3] : "?"))
        hashes = 0; since = Date()
    }
}
