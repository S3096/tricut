#!/usr/bin/env node
// Zero-dependency npx wrapper for Tricut prebuilt static Go binaries with SHA-256 verification.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkg = JSON.parse(
  fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8")
);
const VERSION = (process.env.TRICUT_VERSION || pkg.version).replace(/^v/i, "");
const PLATFORM_MAP = { darwin: "darwin", linux: "linux", win32: "windows" };
const ARCH_MAP = { x64: "amd64", arm64: "arm64" };

function resolveLocalBinary() {
  if (process.env.TRICUT_LOCAL_BIN) {
    return path.resolve(process.env.TRICUT_LOCAL_BIN);
  }
  const ext = process.platform === "win32" ? ".exe" : "";
  const cacheDir = path.join(os.homedir(), ".cache", "tricut", `v${VERSION}`);
  return path.join(cacheDir, "tricut" + ext);
}

async function ensureBinary() {
  const binPath = resolveLocalBinary();
  if (fs.existsSync(binPath)) return binPath;

  const goos = PLATFORM_MAP[process.platform];
  const goarch = ARCH_MAP[process.arch];
  if (!goos || !goarch) {
    throw new Error(`Unsupported platform: ${process.platform}/${process.arch}`);
  }
  const baseUrl =
    process.env.TRICUT_DOWNLOAD_BASE ||
    `https://github.com/S3096/tricut/releases/download/v${VERSION}`;
  const ext = goos === "windows" ? "zip" : "tar.gz";
  const archiveName = `tricut_${VERSION}_${goos}_${goarch}.${ext}`;
  const archiveUrl = `${baseUrl}/${archiveName}`;
  const checksumUrl = `${baseUrl}/checksums.txt`;

  console.error(`[tricut] Downloading v${VERSION} (${goos}/${goarch})...`);
  const [archRes, sumRes] = await Promise.all([fetch(archiveUrl), fetch(checksumUrl)]);
  if (!archRes.ok) throw new Error(`Download failed (${archRes.status}): ${archiveUrl}`);
  if (!sumRes.ok) throw new Error(`Checksum download failed (${sumRes.status}): ${checksumUrl}`);
  const buf = Buffer.from(await archRes.arrayBuffer());

  const sums = await sumRes.text();
  const expectedLine = sums.split(/\r?\n/).find((l) => l.trim().endsWith(` ${archiveName}`));
  if (!expectedLine) {
    throw new Error(`Checksum entry missing for ${archiveName}`);
  }
  const expectedHex = expectedLine.trim().split(/\s+/)[0].toLowerCase();
  const actualHex = crypto.createHash("sha256").update(buf).digest("hex").toLowerCase();
  if (actualHex !== expectedHex) {
    throw new Error(`SHA-256 mismatch for ${archiveName}: expected ${expectedHex}, got ${actualHex}`);
  }

  const outDir = path.dirname(binPath);
  fs.mkdirSync(outDir, { recursive: true });
  const stageDir = fs.mkdtempSync(path.join(outDir, ".extract-"));
  const tmpArchive = path.join(stageDir, archiveName);
  const binName = process.platform === "win32" ? "tricut.exe" : "tricut";
  const stagedBin = path.join(stageDir, binName);
  try {
    fs.writeFileSync(tmpArchive, buf);
    if (ext === "tar.gz") {
      const ex = spawnSync("tar", ["-xzf", tmpArchive, "-C", stageDir, binName], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (ex.error || ex.status !== 0 || !fs.existsSync(stagedBin)) {
        const detail = (ex.stderr && ex.stderr.toString("utf8").trim()) || (ex.error && ex.error.message) || "";
        throw new Error(`Failed extracting tricut tarball${detail ? `: ${detail}` : ""}`);
      }
      fs.chmodSync(stagedBin, 0o755);
    } else {
      const ps = spawnSync(
        "powershell",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Expand-Archive -Force -LiteralPath $env:TRICUT_ZIP -DestinationPath $env:TRICUT_OUT",
        ],
        {
          stdio: ["ignore", "pipe", "pipe"],
          env: { ...process.env, TRICUT_ZIP: tmpArchive, TRICUT_OUT: stageDir },
        }
      );
      if (ps.error || ps.status !== 0 || !fs.existsSync(stagedBin)) {
        const detail = (ps.stderr && ps.stderr.toString("utf8").trim()) || (ps.error && ps.error.message) || "";
        throw new Error(`Failed extracting Windows zip archive for v${VERSION}${detail ? `: ${detail}` : ""}; install via go install instead.`);
      }
    }
    try {
      fs.renameSync(stagedBin, binPath);
    } catch (renameErr) {
      if (!fs.existsSync(binPath)) throw renameErr;
    }
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
  return binPath;
}

ensureBinary()
  .then((binPath) => {
    const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
    if (res.error) {
      console.error(`[tricut] Failed to execute ${binPath}: ${res.error.message}`);
      process.exit(1);
    }
    if (res.signal) {
      process.kill(process.pid, res.signal);
      return;
    }
    process.exit(res.status ?? 1);
  })
  .catch((err) => {
    console.error(`[tricut] ${err.message}`);
    process.exit(1);
  });
