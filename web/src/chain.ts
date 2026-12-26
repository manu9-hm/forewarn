import {
  BrowserProvider,
  Contract,
  type ContractRunner,
  type Eip1193Provider,
  JsonRpcProvider,
  type Signer,
  getAddress,
} from "ethers";
import deployments from "./deployments.json";

declare global {
  interface Window {
    ethereum?: Eip1193Provider;
  }
}

export interface Deployment {
  forewarn: string;
  factory: string;
  token: string;
  examples?: { phishing: string; honest: string };
}

export const NETWORKS = [
  { chainId: 1, name: "Ethereum", rpc: "https://ethereum-rpc.publicnode.com" },
  { chainId: 11155111, name: "Sepolia", rpc: "https://ethereum-sepolia-rpc.publicnode.com" },
  ...(import.meta.env.DEV
    ? [{ chainId: 31337, name: "Local chain", rpc: "http://127.0.0.1:8545" }]
    : []),
];
export type Network = (typeof NETWORKS)[number];

export const deploymentOn = (chainId: number): Deployment | undefined =>
  (deployments as Record<string, Deployment>)[String(chainId)];

export const reader = (network: Network) =>
  new JsonRpcProvider(network.rpc, network.chainId, { staticNetwork: true });

export async function connect(network: Network): Promise<Signer> {
  // The local chain has unlocked test accounts, so trying the app needs no browser wallet.
  if (network.chainId === 31337) return reader(network).getSigner(0);
  if (!window.ethereum) throw new Error("No wallet found. Install MetaMask, then reload.");
  const chainId = `0x${network.chainId.toString(16)}`;
  await window.ethereum.request({ method: "eth_requestAccounts" });
  await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId }] });
  return new BrowserProvider(window.ethereum).getSigner();
}

/** Fetch code, following minimal proxies and EIP-7702 accounts as the contract does. */
export async function fetchCode(provider: JsonRpcProvider, address: string) {
  let judged = getAddress(address);
  let code = await provider.getCode(judged);
  for (let hop = 0; hop < 3; hop++) {
    const target =
      /^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/.exec(code) ??
      /^0xef0100([0-9a-f]{40})$/.exec(code);
    if (!target) break;
    judged = getAddress(`0x${target[1]}`);
    code = await provider.getCode(judged);
  }
  return { judged, code };
}

const VERDICTS = ["Unscanned", "NoCode", "TooShort", "Clear", "Suspicious"];
export const verdictName = (verdict: bigint) => VERDICTS[Number(verdict)];

export const forewarnAt = (address: string, runner: ContractRunner) =>
  new Contract(
    address,
    [
      "function scoreOf(bytes code) view returns (int64 score, int64 threshold)",
      "function modelHash() view returns (bytes32)",
    ],
    runner,
  );

export const factoryAt = (address: string, runner: ContractRunner) =>
  new Contract(
    address,
    ["function walletOf(address) view returns (address)", "function create() returns (address)"],
    runner,
  );

export const walletAt = (address: string, runner: ContractRunner) =>
  new Contract(
    address,
    [
      "function execute(address target, uint256 value, bytes data) returns (bytes)",
      "error Blocked(address account, uint8 verdict, int64 score)",
      "error NotOwner()",
    ],
    runner,
  );

export const tokenAt = (address: string, runner: ContractRunner) =>
  new Contract(
    address,
    [
      "function mint(address to, uint256 amount)",
      "function approve(address spender, uint256 amount) returns (bool)",
      "function balanceOf(address) view returns (uint256)",
      "function allowance(address owner, address spender) view returns (uint256)",
    ],
    runner,
  );

/** The useful part of an ethers error, which is otherwise a page long. */
export function reason(error: unknown): string {
  const e = error as { code?: string; shortMessage?: string; message?: string };
  if (e.code === "ACTION_REJECTED") return "You declined the request in your wallet.";
  return e.shortMessage ?? e.message ?? "Something went wrong.";
}
