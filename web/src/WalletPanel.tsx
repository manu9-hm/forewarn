import { type Signer, ZeroAddress, isAddress } from "ethers";
import { useCallback, useEffect, useState } from "react";
import {
  type Deployment,
  type Network,
  connect,
  factoryAt,
  reason,
  tokenAt,
  verdictName,
  walletAt,
} from "./chain";

type Outcome = { kind: "allowed" | "blocked" | "failed"; text: string };

const WHY: Record<string, string> = {
  Suspicious: "its code reads like a phishing contract",
  NoCode: "it is a plain account, and only a person who wants your tokens needs that",
  TooShort: "it has too little code to judge",
};

export function WalletPanel(props: { network: Network; deployment: Deployment; spender: string }) {
  const { network, deployment } = props;
  const [signer, setSigner] = useState<Signer | null>(null);
  const [wallet, setWallet] = useState<string | null>(null);
  const [balance, setBalance] = useState(0n);
  const [spender, setSpender] = useState(props.spender);
  const [busy, setBusy] = useState("");
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  useEffect(() => setSpender(props.spender), [props.spender]);

  const refresh = useCallback(
    async (current: Signer) => {
      const owner = await current.getAddress();
      const address: string = await factoryAt(deployment.factory, current).walletOf(owner);
      setWallet(address === ZeroAddress ? null : address);
      if (address !== ZeroAddress) {
        setBalance(await tokenAt(deployment.token, current).balanceOf(address));
      }
    },
    [deployment],
  );

  async function run(label: string, action: () => Promise<Outcome | void>) {
    setBusy(label);
    setOutcome(null);
    try {
      setOutcome((await action()) ?? null);
    } catch (error) {
      setOutcome({ kind: "failed", text: reason(error) });
    }
    setBusy("");
  }

  const link = () =>
    run("connect", async () => {
      const current = await connect(network);
      await refresh(current);
      setSigner(current);
    });

  const create = () =>
    run("create", async () => {
      await (await factoryAt(deployment.factory, signer!).create()).wait();
      await refresh(signer!);
    });

  const mint = () =>
    run("mint", async () => {
      await (await tokenAt(deployment.token, signer!).mint(wallet, 100n * 10n ** 18n)).wait();
      await refresh(signer!);
    });

  const approve = () =>
    run("approve", async (): Promise<Outcome> => {
      const guarded = walletAt(wallet!, signer!);
      const data = tokenAt(deployment.token, signer!).interface.encodeFunctionData("approve", [
        spender,
        10n ** 18n,
      ]);
      try {
        // Try it for free first, so a blocked approval costs no gas.
        await guarded.execute.staticCall(deployment.token, 0n, data);
      } catch (error) {
        const { revert } = error as { revert?: { name: string; args: unknown[] } };
        if (revert?.name !== "Blocked") throw error;
        const why = WHY[verdictName(revert.args[1] as bigint)];
        return { kind: "blocked", text: `The wallet refused this contract: ${why}.` };
      }
      await (await guarded.execute(deployment.token, 0n, data)).wait();
      return { kind: "allowed", text: "Approved. The contract may now spend 1 DEMO." };
    });

  return (
    <section className="wallet" aria-labelledby="wallet-title">
      <h2 id="wallet-title">Let a wallet do the checking</h2>
      <p>
        A guarded wallet asks the same network, on chain, each time it is about to hand out an
        allowance. If the answer is bad, the transaction cannot go through.
      </p>
      {!signer ? (
        <button onClick={link} disabled={busy !== ""}>
          {network.chainId === 31337 ? "Use the local test account" : "Connect wallet"}
        </button>
      ) : !wallet ? (
        <button onClick={create} disabled={busy !== ""}>
          {busy === "create" ? "Creating…" : "Create a guarded wallet"}
        </button>
      ) : (
        <>
          <p className="holding">
            <code>{wallet}</code> holds {(balance / 10n ** 18n).toLocaleString("en")} DEMO{" "}
            <button className="quiet" onClick={mint} disabled={busy !== ""}>
              {busy === "mint" ? "Minting…" : "Mint 100 DEMO"}
            </button>
          </p>
          <form
            className="entry"
            onSubmit={(event) => {
              event.preventDefault();
              approve();
            }}
          >
            <label htmlFor="spender">Contract that wants to spend your DEMO</label>
            <input
              id="spender"
              value={spender}
              onChange={(event) => setSpender(event.target.value.trim())}
              placeholder="0x…"
              spellCheck={false}
            />
            <button disabled={busy !== "" || !isAddress(spender)}>
              {busy === "approve" ? "Approving…" : "Approve 1 DEMO"}
            </button>
          </form>
        </>
      )}
      {outcome && (
        <p className={`outcome ${outcome.kind}`} role="status">
          {outcome.text}
        </p>
      )}
    </section>
  );
}
