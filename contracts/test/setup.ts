import { readFileSync } from "node:fs";
import { network } from "hardhat";

export interface Sample {
  address: string;
  phishing: boolean;
  score: string;
  code: string;
}

const read = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../model/${name}`, import.meta.url), "utf8"));

export const model: string = read("model.json").blob;
export const samples: Sample[] = read("samples.json");

export const Verdict = { Unscanned: 0n, NoCode: 1n, TooShort: 2n, Clear: 3n, Suspicious: 4n };

export const { ethers, networkHelpers } = await network.create();

export async function deployForewarn() {
  const forewarn = await ethers.deployContract("Forewarn", [model]);
  const threshold = BigInt.asIntN(64, BigInt("0x" + model.slice(-16)));
  return { forewarn, threshold };
}

/** Put real mainnet bytecode at a fresh local address. */
export async function plant(code: string) {
  const address = ethers.Wallet.createRandom().address;
  await networkHelpers.setCode(address, code);
  return address;
}

export const minimalProxy = (target: string) =>
  "0x363d3d373d3d3d363d73" + target.slice(2).toLowerCase() + "5af43d82803e903d91602b57fd5bf3";
