import { expect } from "chai";
import {
  deployForewarn,
  ethers,
  minimalProxy,
  model,
  networkHelpers,
  plant,
  samples,
  Verdict,
} from "./setup.js";

const { loadFixture } = networkHelpers;

describe("Forewarn", () => {
  it("gives the same score as Python, to the last bit, on 40 mainnet contracts", async () => {
    const { forewarn, threshold } = await loadFixture(deployForewarn);
    for (const sample of samples) {
      const [score, limit] = await forewarn.scoreOf(sample.code);
      expect(score, sample.address).to.equal(BigInt(sample.score));
      expect(limit).to.equal(threshold);
    }
  });

  it("judges deployed code the same way as raw bytecode", async () => {
    const { forewarn, threshold } = await loadFixture(deployForewarn);
    for (const sample of samples.slice(15, 25)) {
      const address = await plant(sample.code);
      const report = await forewarn.scan(address);
      expect(report.score).to.equal(BigInt(sample.score));
      expect(report.judged).to.equal(address);
      const expected = BigInt(sample.score) > threshold ? Verdict.Suspicious : Verdict.Clear;
      expect(report.verdict).to.equal(expected);
    }
  });

  it("handles byte strings that no compiler would produce", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    // Only data: one PUSH32 after another leaves a single repeated pair.
    await forewarn.scoreOf("0x" + "7f".repeat(400));
    // A PUSH32 whose data runs past the end.
    await forewarn.scoreOf("0x" + "01".repeat(120) + "7f");
    // The metadata length covers all but one byte, so no pair is left.
    const hollow = "0x00" + "a1" + "00".repeat(116) + "0075";
    await expect(forewarn.scoreOf(hollow)).to.be.revertedWithCustomError(forewarn, "NotJudgeable");
    await expect(forewarn.scoreOf("0x6000")).to.be.revertedWithCustomError(
      forewarn,
      "NotJudgeable",
    );
  });

  it("follows minimal proxies and EIP-7702 accounts to the code they run", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    const target = await plant(samples[30].code);
    const direct = await forewarn.scan(target);
    const proxy = await plant(minimalProxy(target));
    const proxyOfProxy = await plant(minimalProxy(proxy));
    const delegated = await plant("0xef0100" + target.slice(2).toLowerCase());
    for (const address of [proxy, proxyOfProxy, delegated]) {
      const report = await forewarn.scan(address);
      expect(report.judged).to.equal(target);
      expect(report.score).to.equal(direct.score);
    }
  });

  it("stops on proxies that point at each other", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    const [a, b] = [ethers.Wallet.createRandom().address, ethers.Wallet.createRandom().address];
    await networkHelpers.setCode(a, minimalProxy(b));
    await networkHelpers.setCode(b, minimalProxy(a));
    expect((await forewarn.scan(a)).verdict).to.equal(Verdict.TooShort);
  });

  it("does not guess about accounts without code or very short code", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    const nobody = ethers.Wallet.createRandom().address;
    expect((await forewarn.scan(nobody)).verdict).to.equal(Verdict.NoCode);
    const tiny = await plant("0x60006000f3");
    expect((await forewarn.scan(tiny)).verdict).to.equal(Verdict.TooShort);
  });

  it("remembers a verdict by code, so clones cost little", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    const [first, clone] = [await plant(samples[35].code), await plant(samples[35].code)];
    await expect(forewarn.scanAndRemember(first)).to.emit(forewarn, "Scanned");
    const again = await forewarn.scanAndRemember(clone);
    await expect(again).not.to.emit(forewarn, "Scanned");
    expect((await again.wait())!.gasUsed).to.be.lessThan(50_000n);
    expect((await forewarn.scan(clone)).score).to.equal(BigInt(samples[35].score));
  });

  it("judges an address again once its code changes", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    const address = ethers.Wallet.createRandom().address;
    await forewarn.scanAndRemember(address);
    await networkHelpers.setCode(address, samples[5].code);
    expect((await forewarn.scan(address)).score).to.equal(BigInt(samples[5].score));
    await networkHelpers.setCode(address, samples[35].code);
    expect((await forewarn.scan(address)).score).to.equal(BigInt(samples[35].score));
  });

  it("publishes the hash of its model and rejects one of the wrong size", async () => {
    const { forewarn } = await loadFixture(deployForewarn);
    expect(await forewarn.modelHash()).to.equal(ethers.keccak256(model));
    await expect(
      ethers.deployContract("Forewarn", [model + "00"]),
    ).to.be.revertedWithCustomError(forewarn, "WrongModelSize");
  });
});
