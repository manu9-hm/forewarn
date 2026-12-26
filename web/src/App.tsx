import { isAddress } from "ethers";
import { useEffect, useState } from "react";
import examples from "../../model/examples.json";
import { NETWORKS, deploymentOn, fetchCode, forewarnAt, reader, reason } from "./chain";
import { type Pair, type Result, judge, threshold, toBytes } from "./model";
import { opcodeName } from "./opcodes";
import { Scan } from "./Scan";
import { WalletPanel } from "./WalletPanel";

const EXAMPLES = [
  { label: "A phishing contract", ...examples[0] },
  { label: "An honest contract", ...examples[1] },
  { label: "A phishing contract it misses", ...examples[2] },
];

interface Judged {
  name: string;
  result: Result;
  code: string;
  truth?: boolean; // known only for the examples
}

const points = (score: bigint) => {
  const value = Number(score) / 2 ** 32;
  return `${value < 0 ? "−" : "+"}${Math.abs(value).toFixed(2)}`;
};

function verdict({ result, truth }: Judged): { title: string; detail: string } {
  const line = `Score ${points(result.score)}. It warns above ${points(threshold)}.`;
  if (result.suspicious) {
    return { title: "This looks like a phishing contract", detail: `${line} Do not approve it.` };
  }
  if (truth) {
    return {
      title: "No warning, and that is wrong",
      detail: `${line} Etherscan lists this contract as phishing. The network misses about half of new ones.`,
    };
  }
  return {
    title: "No sign of phishing",
    detail: `${line} That is not proof of safety: it misses about half of new phishing contracts.`,
  };
}

function Pairs(props: { title: string; pairs: Pair[]; kind: string; most: number }) {
  const { title, pairs, kind, most } = props;
  return (
    <div className={`pairs ${kind}`}>
      <h3>{title}</h3>
      <ol>
        {pairs.map((p) => (
          <li key={`${p.first}-${p.second}`}>
            <code>
              {opcodeName(p.first)} {opcodeName(p.second)}
            </code>
            <span className="times">
              {p.count} {p.count === 1 ? "time" : "times"}
            </span>
            <span className="bar" style={{ width: `${(100 * Math.abs(p.push)) / most}%` }} />
          </li>
        ))}
      </ol>
    </div>
  );
}

export function App() {
  const [network, setNetwork] = useState(NETWORKS[0]);
  const [text, setText] = useState("");
  const [judged, setJudged] = useState<Judged | null>(null);
  const [onChain, setOnChain] = useState("");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const deployment = deploymentOn(network.chainId);

  function show(name: string, code: string, truth?: boolean) {
    const result = judge(toBytes(code));
    setProblem(result ? "" : "There is too little code here to judge (under 100 bytes).");
    setJudged(result && { name, result, code, truth });
  }

  useEffect(() => show(EXAMPLES[0].address, EXAMPLES[0].code, true), []);

  // Where the contract is deployed, ask it as well. Both answers should be the same number.
  useEffect(() => {
    setOnChain("");
    if (!judged || !deployment) return;
    let current = true;
    forewarnAt(deployment.forewarn, reader(network))
      .scoreOf(judged.code)
      .then(([score]: [bigint]) => {
        if (!current) return;
        const same = score === judged.result.score;
        setOnChain(
          same
            ? `The contract on ${network.name} gives exactly the same score.`
            : `The contract on ${network.name} disagrees: ${points(score)}.`,
        );
      })
      .catch(() => current && setOnChain(`The contract on ${network.name} did not answer.`));
    return () => {
      current = false;
    };
  }, [judged, deployment, network]);

  async function scan(event: React.FormEvent) {
    event.preventDefault();
    const input = text.trim();
    if (isAddress(input)) {
      setBusy(true);
      try {
        const { judged: address, code } = await fetchCode(reader(network), input);
        if (code === "0x") {
          setJudged(null);
          setProblem(`There is no contract at this address on ${network.name}.`);
        } else {
          show(address, code);
        }
      } catch (error) {
        setProblem(`Could not read from ${network.name}. ${reason(error)}`);
      }
      setBusy(false);
    } else if (/^(0x)?([0-9a-f]{2})+$/i.test(input)) {
      show("Pasted bytecode", input);
    } else {
      setProblem("Enter a contract address, or its runtime bytecode in hex.");
    }
  }

  const words = judged && verdict(judged);
  const pairs = judged?.result.pairs ?? [];
  const towards = pairs.filter((p) => p.push > 0).slice(0, 6);
  const away = pairs.filter((p) => p.push < 0).slice(-6).reverse();
  const most = Math.max(...[...towards, ...away].map((p) => Math.abs(p.push)));

  return (
    <>
      <header>
        <span className="name">Forewarn</span>
        <a href="https://github.com/manu9-hm/forewarn">Code and report</a>
      </header>
      <main>
        <h1>Scan a contract before you let it touch your tokens</h1>
        <form className="entry" onSubmit={scan}>
          <label htmlFor="target">Contract address or bytecode</label>
          <input
            id="target"
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder="0x…"
            spellCheck={false}
            autoComplete="off"
          />
          <select
            aria-label="Network"
            value={network.chainId}
            onChange={(event) =>
              setNetwork(NETWORKS.find((n) => n.chainId === Number(event.target.value))!)
            }
          >
            {NETWORKS.map((n) => (
              <option key={n.chainId} value={n.chainId}>
                {n.name}
              </option>
            ))}
          </select>
          <button disabled={busy}>{busy ? "Scanning…" : "Scan"}</button>
        </form>
        <p className="examples">
          Or try one from Ethereum:{" "}
          {EXAMPLES.map((e) => (
            <button key={e.address} className="quiet" onClick={() => {
                setText("");
                show(e.address, e.code, e.phishing);
              }}>
              {e.label}
            </button>
          ))}
        </p>
        {problem && (
          <p className="outcome failed" role="alert">
            {problem}
          </p>
        )}

        {judged && words && (
          <article className={judged.result.suspicious ? "suspicious" : "passed"}>
            <Scan result={judged.result} />
            <div className="verdict" role="status">
              <h2>{words.title}</h2>
              <p>{words.detail}</p>
              <p className="subject">
                <code>{judged.name}</code> {onChain}
              </p>
            </div>
            <div className="reasons">
              <Pairs
                title="Pushed towards phishing"
                kind="phishing"
                pairs={towards}
                most={most}
              />
              <Pairs
                title="Pushed away from it"
                kind="clear"
                pairs={away}
                most={most}
              />
            </div>
          </article>
        )}

        {deployment && (
          <WalletPanel
            key={network.chainId}
            network={network}
            deployment={deployment}
            spender={deployment.examples?.phishing ?? ""}
          />
        )}
      </main>
      <footer>
        The network was trained on 1,815 Ethereum contracts and runs in this page. Looking up
        an address asks a public Ethereum node.
      </footer>
    </>
  );
}
