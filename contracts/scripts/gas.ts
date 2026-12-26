/** Print what a scan costs, for held-out contracts of different sizes. */
import { deployForewarn, plant, samples } from "../test/setup.js";

const { forewarn } = await deployForewarn();
const deployed = await forewarn.deploymentTransaction()!.wait();
console.log(`deploy  ${deployed!.gasUsed.toLocaleString("en")} gas`);

const bySize = [...samples].sort((a, b) => a.code.length - b.code.length);
for (const share of [0.05, 0.25, 0.5, 0.75, 1]) {
  const sample = bySize[Math.ceil(share * bySize.length) - 1];
  const address = await plant(sample.code);
  const first = await (await forewarn.scanAndRemember(address)).wait();
  const again = await (await forewarn.scanAndRemember(address)).wait();
  const bytes = (sample.code.length / 2 - 1).toLocaleString("en").padStart(6);
  console.log(
    `${bytes} bytes  first scan ${first!.gasUsed.toLocaleString("en").padStart(9)}` +
      `  remembered ${again!.gasUsed.toLocaleString("en")}`,
  );
}
