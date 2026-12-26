/**
 * The network, in the browser. It must give the same integers as contracts/src/Forewarn.sol and
 * ml/forewarn/features.py; model.test.ts checks that.
 */
import trained from "../../model/model.json";

const BUCKETS = 1024;
const HIDDEN = 16;
const HASH = 0x9e3779b1;
export const MIN_CODE = 100;

export function toBytes(hex: string): Uint8Array {
  const digits = hex.replace(/^0x/, "");
  return Uint8Array.from({ length: digits.length >> 1 }, (_, i) =>
    parseInt(digits.slice(2 * i, 2 * i + 2), 16),
  );
}

const blob = toBytes(trained.blob);
const view = new DataView(blob.buffer);
const TAIL = BUCKETS * HIDDEN;
const weight = (bucket: number, unit: number) => blob[bucket * HIDDEN + unit] - 128;
const units = Array.from({ length: HIDDEN }, (_, j) => j);
const bias = units.map((j) => view.getInt32(TAIL + 4 * j));
const out = units.map((j) => view.getInt32(TAIL + 4 * (HIDDEN + j)));
const offset = view.getBigInt64(TAIL + 8 * HIDDEN);
export const threshold = view.getBigInt64(TAIL + 8 * HIDDEN + 8);

export interface Pair {
  first: number;
  second: number;
  count: number;
  /** How far this pair moves the score, compared with the average training contract. */
  push: number;
}

export interface Result {
  score: bigint;
  suspicious: boolean;
  ops: Uint8Array;
  /** For each opcode, the push of the pair that starts there. */
  heat: Float32Array;
  pairs: Pair[];
}

function withoutMetadata(code: Uint8Array): Uint8Array {
  const n = code.length;
  const size = (code[n - 2] << 8) + code[n - 1] + 2;
  return size > 2 && size < n && code[n - size] >> 4 === 0xa ? code.subarray(0, n - size) : code;
}

export function opcodes(code: Uint8Array): Uint8Array {
  const ops: number[] = [];
  for (let i = 0; i < code.length; i++) {
    const op = code[i];
    ops.push(op);
    if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
  }
  return Uint8Array.from(ops);
}

// The product needs up to 48 bits, so it is divided rather than shifted: JS shifts cut at 32.
const bucketOf = (a: number, b: number) =>
  Math.floor((((a << 8) | b) * HASH) / 65536) % BUCKETS;

/** Judge runtime bytecode. Returns null if there is too little of it. */
export function judge(code: Uint8Array): Result | null {
  if (code.length < MIN_CODE) return null;
  const ops = opcodes(withoutMetadata(code));
  const total = ops.length - 1;
  if (total < 1) return null;

  const counts = new Uint32Array(BUCKETS);
  for (let i = 0; i < total; i++) counts[bucketOf(ops[i], ops[i + 1])]++;
  // 2^24 * 24,576 is far below 2^53, and the root of a number this small is exact when floored.
  const x = Array.from(counts, (c) => Math.floor(Math.sqrt(Math.floor((c * 2 ** 24) / total))));

  const hidden = units.map((j) => x.reduce((sum, v, i) => sum + v * weight(i, j), bias[j]));
  const score = units.reduce(
    (sum, j) => (hidden[j] > 0 ? sum + BigInt(out[j]) * BigInt(hidden[j]) : sum),
    offset,
  );

  // How much one unit of each input moves the score, given which hidden units are switched on.
  const push = x.map((v, i) => {
    if (v === 0) return 0;
    const slope = units.reduce((s, j) => (hidden[j] > 0 ? s + out[j] * weight(i, j) : s), 0);
    return ((v - trained.typical[i]) * slope) / 2 ** 32;
  });

  const heat = new Float32Array(ops.length);
  const found = new Map<number, Pair>();
  for (let i = 0; i < total; i++) {
    const [first, second] = [ops[i], ops[i + 1]];
    const bucket = bucketOf(first, second);
    heat[i] = push[bucket];
    const key = (first << 8) | second;
    const pair = found.get(key) ?? { first, second, count: 0, push: 0 };
    pair.count++;
    pair.push += push[bucket] / counts[bucket]; // pairs that share a bucket share its push
    found.set(key, pair);
  }
  const pairs = [...found.values()].sort((a, b) => b.push - a.push);
  return { score, suspicious: score > threshold, ops, heat, pairs };
}
