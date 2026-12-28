import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

function run(executable, args, label) {
  const result = spawnSync(executable, args, {
    encoding: "utf8",
    windowsHide: true,
    maxBuffer: 2 * 1024 * 1024,
  });
  if (result.error) {
    throw new Error(label + " could not be started: " + result.error.message);
  }
  if (result.status !== 0) {
    throw new Error(
      label + " failed:\n" + (result.stderr || result.stdout || "No output"),
    );
  }
  return result.stdout;
}

const openssl = process.env.PADES_OPENSSL_BIN || "openssl";
const python = process.env.PADES_PYHANKO_PYTHON || "python";
const opensslVersion = run(openssl, ["version"], "OpenSSL");
if (!/^OpenSSL\s+\d+\./m.test(opensslVersion)) {
  throw new Error("The configured OpenSSL executable did not return a valid version.");
}

run(
  python,
  ["-c", "import pyhanko, pyhanko.sign.validation, pyhanko_certvalidator"],
  "pyHanko",
);

const vitestEntrypoint = resolve("node_modules/vitest/vitest.mjs");
const result = spawnSync(
  process.execPath,
  [vitestEntrypoint, "run", "--config", "vitest.e2e.config.ts"],
  {
    env: {
      ...process.env,
      PADES_REQUIRE_INTEROP: "1",
    },
    stdio: "inherit",
    windowsHide: true,
  },
);

if (result.error) {
  throw new Error("The E2E Vitest runner could not be started: " + result.error.message);
}
process.exitCode = result.status ?? 1;
