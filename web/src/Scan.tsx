import { useEffect, useRef, useState } from "react";
import type { Result } from "./model";
import { opcodeName } from "./opcodes";

const COLOURS = { phishing: [226, 104, 18], clear: [24, 108, 172], neutral: [203, 217, 224] };

/** Orange or blue for a strong push either way, fading to pale grey for none. */
function colour(push: number, strongest: number): string {
  const amount = Math.min(1, Math.abs(push) / strongest) ** 0.6;
  const target = push > 0 ? COLOURS.phishing : COLOURS.clear;
  const mix = COLOURS.neutral.map((n, i) => Math.round(n + (target[i] - n) * amount));
  return `rgb(${mix.join(" ")})`;
}

/** The whole contract as one picture. Each cell is an opcode, read down and then across. */
export function Scan({ result }: { result: Result }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [width, setWidth] = useState(0);
  const [at, setAt] = useState<number | null>(null);

  const rows = 24;
  const columns = Math.ceil(result.ops.length / rows);
  const cell = width / columns;
  const height = Math.round(Math.min(264, Math.max(132, cell * rows)));

  useEffect(() => {
    const element = canvas.current!.parentElement!;
    const observer = new ResizeObserver(() => setWidth(element.clientWidth));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!width) return;
    const ratio = window.devicePixelRatio || 1;
    const element = canvas.current!;
    element.width = width * ratio;
    element.height = height * ratio;
    const draw = element.getContext("2d")!;
    draw.scale(ratio, ratio);
    const sorted = Array.from(result.heat, Math.abs).sort((a, b) => a - b);
    const strongest = sorted[Math.floor(sorted.length * 0.98)] || 1;
    const gap = cell > 4 ? 1 : 0;
    result.heat.forEach((push, i) => {
      draw.fillStyle = colour(push, strongest);
      const x = Math.floor(i / rows) * cell;
      const y = ((i % rows) * height) / rows;
      // Without a gap, overlap a little so that no hairlines show between cells.
      draw.fillRect(x, y, cell - gap + (gap ? 0 : 0.5), height / rows - gap + (gap ? 0 : 0.5));
    });
  }, [result, width, height, cell]);

  const point = (event: React.PointerEvent) => {
    const box = canvas.current!.getBoundingClientRect();
    const column = Math.floor((event.clientX - box.left) / cell);
    const row = Math.floor(((event.clientY - box.top) / height) * rows);
    const index = column * rows + row;
    setAt(index >= 0 && index < result.ops.length - 1 ? index : null);
  };

  return (
    <figure className="scan">
      <div>
        <canvas
          ref={canvas}
          style={{ height }}
          onPointerMove={point}
          onPointerDown={point}
          onPointerLeave={() => setAt(null)}
          role="img"
          aria-label={`${result.ops.length} opcodes, coloured by how they moved the score. The strongest ones are listed below.`}
        />
      </div>
      <figcaption>
        {at === null ? (
          <>
            {result.ops.length.toLocaleString("en")} opcodes, in order.{" "}
            <b className="phishing">Orange</b> pushed the score towards phishing,{" "}
            <b className="clear">blue</b> away from it.
          </>
        ) : (
          <>
            Opcode {at.toLocaleString("en")}:{" "}
            <code>
              {opcodeName(result.ops[at])} {opcodeName(result.ops[at + 1])}
            </code>{" "}
            {result.heat[at] > 0 ? "pushes towards phishing" : "pushes away from phishing"}
          </>
        )}
      </figcaption>
    </figure>
  );
}
