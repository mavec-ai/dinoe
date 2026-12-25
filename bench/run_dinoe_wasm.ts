// Phase 0 benchmark runner for Dinoe WASM/Bun SDK (in-process, warm engine).
// Usage: bun bench/run_dinoe_wasm.ts --program PATH --arg VALUE [--iters N]
// Emits one JSON object per iteration for external aggregation.
import { readFile } from "node:fs/promises";
import { Sandbox } from "../sdk/typescript/src/index";

interface Options {
  program: string;
  args: string[];
  warmup: number;
  iters: number;
  maxSteps: number;
}

function parseArgs(argv: string[]): Options {
  const options: Options = { program: "", args: [], warmup: 2, iters: 5, maxSteps: 4_000_000_000 };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    const next = (): string => {
      const value = argv[++i];
      if (value === undefined) throw new Error(`${arg} requires a value`);
      return value;
    };
    if (arg === "--program") options.program = next();
    else if (arg === "--arg") options.args.push(next());
    else if (arg === "--warmup") options.warmup = Number.parseInt(next(), 10);
    else if (arg === "--iters") options.iters = Number.parseInt(next(), 10);
    else if (arg === "--max-steps") options.maxSteps = Number.parseInt(next(), 10);
    else throw new Error(`unknown argument ${arg}`);
  }
  if (!options.program) throw new Error("--program is required");
  if (!Number.isInteger(options.iters) || options.iters < 1) throw new Error("--iters must be >= 1");
  if (!Number.isInteger(options.warmup) || options.warmup < 0) throw new Error("--warmup must be >= 0");
  if (!Number.isInteger(options.maxSteps) || options.maxSteps < 0) throw new Error("--max-steps invalid");
  return options;
}

function nsSince(start: bigint): number {
  return Number(process.hrtime.bigint() - start);
}

function jsonString(value: string): string {
  return JSON.stringify(value);
}

const options = parseArgs(process.argv.slice(2));
const program = new Uint8Array(await readFile(options.program));
let failed = false;
for (let iteration = 0; iteration < options.warmup + options.iters; iteration++) {
  const warmup = iteration < options.warmup;
  try {
    const totalStart = process.hrtime.bigint();
    const buildStart = process.hrtime.bigint();
    let builder = Sandbox.builder().program(program).programName("/bench").maxSteps(options.maxSteps);
    for (const arg of options.args) builder = builder.arg(arg);
    const sandbox = await builder.create();
    const buildNs = nsSince(buildStart);
    const runStart = process.hrtime.bigint();
    const result = await sandbox.run();
    const runNs = nsSince(runStart);
    const totalNs = nsSince(totalStart);
    sandbox.close();
    const stdout = new TextDecoder().decode(result.stdout).trimEnd();
    const status =
      result.status === "exited" ? `exited:${result.exitCode}` : result.status;
    console.log(
      JSON.stringify({
        mode: "run",
        iteration,
        warmup,
        build_ns: buildNs,
        run_ns: runNs,
        total_ns: totalNs,
        steps: result.steps,
        status,
        stdout,
      }),
    );
    if (result.status !== "exited" || result.exitCode !== 0) {
      throw new Error(`benchmark program did not exit 0: ${status} stdout=${stdout}`);
    }
  } catch (error) {
    console.error(`error: ${error instanceof Error ? error.message : String(error)}`);
    failed = true;
    break;
  }
}
if (failed) process.exit(1);
