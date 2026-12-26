import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { judge, opcodes, threshold, toBytes } from "./model";
import { opcodeName } from "./opcodes";

interface Sample {
  address: string;
  phishing: boolean;
  score: string;
  code: string;
}

const samples: Sample[] = JSON.parse(
  readFileSync(new URL("../../model/samples.json", import.meta.url), "utf8"),
);

test("gives the same score as Python and Solidity on 40 mainnet contracts", () => {
  for (const sample of samples) {
    const result = judge(toBytes(sample.code))!;
    expect(result.score, sample.address).toBe(BigInt(sample.score));
    expect(result.suspicious).toBe(BigInt(sample.score) > threshold);
  }
});

test("skips the data that PUSH carries", () => {
  expect([...opcodes(toBytes("0x6080604052"))]).toEqual([0x60, 0x60, 0x52]);
  expect([...opcodes(toBytes("0x7f01"))]).toEqual([0x7f]);
});

test("does not judge a fragment", () => {
  expect(judge(toBytes("0x" + "60".repeat(99)))).toBeNull();
});

test("names opcodes", () => {
  expect([0x33, 0x5f, 0x73, 0x81, 0xa3, 0x0c].map(opcodeName)).toEqual([
    "CALLER",
    "PUSH0",
    "PUSH20",
    "DUP2",
    "LOG3",
    "0x0c",
  ]);
});
