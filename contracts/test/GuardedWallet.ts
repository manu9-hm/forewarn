import { expect } from "chai";
import {
  deployForewarn,
  ethers,
  minimalProxy,
  networkHelpers,
  plant,
  samples,
  Verdict,
} from "./setup.js";

const { loadFixture, time } = networkHelpers;

const DAY = 24 * 60 * 60;

async function setup() {
  const [owner, stranger] = await ethers.getSigners();
  const { forewarn, threshold } = await deployForewarn();
  const factory = await ethers.deployContract("GuardedWalletFactory", [forewarn]);
  await factory.create();
  const wallet = await ethers.getContractAt("GuardedWallet", await factory.walletOf(owner));
  const token = await ethers.deployContract("DemoToken");
  await token.mint(wallet, 1000n);
  await owner.sendTransaction({ to: wallet, value: ethers.parseEther("1") });

  const bad = samples.find((s) => s.phishing && BigInt(s.score) > threshold)!;
  const good = samples.find((s) => !s.phishing && BigInt(s.score) <= threshold)!;
  const phisher = await plant(bad.code);
  const honest = await plant(good.code);
  const approve = (spender: string, amount: bigint) =>
    wallet.execute(token, 0n, token.interface.encodeFunctionData("approve", [spender, amount]));
  return { owner, stranger, forewarn, factory, wallet, token, phisher, honest, bad, approve };
}

describe("GuardedWallet", () => {
  it("allows an approval for a contract that reads as clear", async () => {
    const { wallet, token, honest, approve } = await loadFixture(setup);
    await approve(honest, 500n);
    expect(await token.allowance(wallet, honest)).to.equal(500n);
  });

  it("blocks an approval for a real phishing contract, also behind a proxy", async () => {
    const { wallet, token, phisher, bad, approve } = await loadFixture(setup);
    const proxy = await plant(minimalProxy(phisher));
    for (const spender of [phisher, proxy]) {
      await expect(approve(spender, 500n))
        .to.be.revertedWithCustomError(wallet, "Blocked")
        .withArgs(spender, Verdict.Suspicious, BigInt(bad.score));
      expect(await token.allowance(wallet, spender)).to.equal(0n);
    }
  });

  it("blocks every kind of allowance", async () => {
    const { wallet, token, phisher } = await loadFixture(setup);
    const calls = new ethers.Interface([
      "function increaseAllowance(address,uint256)",
      "function setApprovalForAll(address,bool)",
      "function approve(address,address,uint160,uint48)",
    ]);
    for (const data of [
      calls.encodeFunctionData("increaseAllowance", [phisher, 1n]),
      calls.encodeFunctionData("setApprovalForAll", [phisher, true]),
      calls.encodeFunctionData("approve(address,address,uint160,uint48)", [
        await token.getAddress(),
        phisher,
        1n,
        1n,
      ]),
    ]) {
      await expect(wallet.execute(token, 0n, data)).to.be.revertedWithCustomError(
        wallet,
        "Blocked",
      );
    }
  });

  it("blocks an approval for a plain account", async () => {
    const { wallet, stranger, approve } = await loadFixture(setup);
    await expect(approve(stranger.address, 1n))
      .to.be.revertedWithCustomError(wallet, "Blocked")
      .withArgs(stranger.address, Verdict.NoCode, 0n);
  });

  it("always lets the owner take an allowance back", async () => {
    const { wallet, token, phisher, approve } = await loadFixture(setup);
    await approve(phisher, 0n);
    expect(await token.allowance(wallet, phisher)).to.equal(0n);
  });

  it("sends ETH to people, but not to a phishing contract", async () => {
    const { wallet, stranger, phisher } = await loadFixture(setup);
    await expect(wallet.execute(stranger, 5n, "0x")).to.changeEtherBalance(ethers, stranger, 5n);
    await expect(wallet.execute(phisher, 5n, "0x")).to.be.revertedWithCustomError(
      wallet,
      "Blocked",
    );
  });

  it("lets the owner overrule the network, but only after a day", async () => {
    const { wallet, token, phisher, approve } = await loadFixture(setup);
    await wallet.requestTrust(phisher);
    await expect(approve(phisher, 1n)).to.be.revertedWithCustomError(wallet, "Blocked");
    await time.increase(DAY);
    await approve(phisher, 1n);
    expect(await token.allowance(wallet, phisher)).to.equal(1n);
    await wallet.removeTrust(phisher);
    await expect(approve(phisher, 1n)).to.be.revertedWithCustomError(wallet, "Blocked");
  });

  it("ends trust when the trusted code is swapped", async () => {
    const { wallet, phisher, bad, approve } = await loadFixture(setup);
    await wallet.requestTrust(phisher);
    await time.increase(DAY);
    expect(await wallet.isTrusted(phisher)).to.equal(true);
    await networkHelpers.setCode(phisher, bad.code + "00");
    expect(await wallet.isTrusted(phisher)).to.equal(false);
    await expect(approve(phisher, 1n)).to.be.revertedWithCustomError(wallet, "Blocked");
  });

  it("obeys only its owner", async () => {
    const { wallet, stranger, phisher } = await loadFixture(setup);
    const other = await ethers.getContractAt("GuardedWallet", await wallet.getAddress(), stranger);
    for (const call of [
      other.execute(phisher, 0n, "0x"),
      other.requestTrust(phisher),
      other.removeTrust(phisher),
    ]) {
      await expect(call).to.be.revertedWithCustomError(wallet, "NotOwner");
    }
  });

  it("passes on the reason when a call fails, and rejects cut-off calldata", async () => {
    const { wallet, token, stranger } = await loadFixture(setup);
    const tooMuch = token.interface.encodeFunctionData("transfer", [stranger.address, 10_000n]);
    await expect(wallet.execute(token, 0n, tooMuch)).to.be.revertedWithCustomError(
      token,
      "ERC20InsufficientBalance",
    );
    await expect(wallet.execute(token, 0n, "0x095ea7b3")).to.be.revertedWithCustomError(
      wallet,
      "MalformedCall",
    );
  });

  it("gives each owner one wallet", async () => {
    const { factory } = await loadFixture(setup);
    await expect(factory.create()).to.be.revertedWithCustomError(factory, "AlreadyCreated");
  });
});
