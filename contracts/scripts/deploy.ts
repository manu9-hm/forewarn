/** Deploy everything and tell the web app where it is. */
import { readFileSync, writeFileSync } from "node:fs";
import { network } from "hardhat";

const read = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

const { ethers, provider } = await network.create();
const chainId = (await ethers.provider.getNetwork()).chainId;
const model: string = read("../../model/model.json").blob;

async function deploy(name: string, args: unknown[] = []) {
  const contract = await ethers.deployContract(name, args);
  await contract.waitForDeployment();
  const address = await contract.getAddress();
  console.log(`${name.padEnd(22)}${address}`);
  return address;
}

const forewarn = await deploy("Forewarn", [model]);
const deployment: Record<string, unknown> = {
  forewarn,
  factory: await deploy("GuardedWalletFactory", [forewarn]),
  token: await deploy("DemoToken"),
};

// On the local chain, also place two real mainnet contracts to try the wallet on. The phishing one
// stays local: this script never puts it on a public network.
if (chainId === 31337n) {
  const [phishing, honest] = read("../../model/examples.json");
  for (const { address, code } of [phishing, honest]) {
    await provider.request({ method: "hardhat_setCode", params: [address, code] });
  }
  const checksum = (address: string) => ethers.getAddress(address);
  deployment.examples = {
    phishing: checksum(phishing.address),
    honest: checksum(honest.address),
  };
}

const file = new URL("../../web/src/deployments.json", import.meta.url);
const all = JSON.parse(readFileSync(file, "utf8"));
all[String(chainId)] = deployment;
writeFileSync(file, JSON.stringify(all, null, 2) + "\n");
console.log("saved to web/src/deployments.json");
