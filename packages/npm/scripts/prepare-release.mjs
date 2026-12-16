#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const packageDir = path.resolve(__dirname, '..');
const vendorDir = path.join(packageDir, 'vendor');
const packageJson = JSON.parse(readFileSync(path.join(packageDir, 'package.json'), 'utf8'));
const version = packageJson.version;
const tag = process.env.NOSECRETS_RELEASE_TAG || `v${version}`;
const repo = process.env.NOSECRETS_RELEASE_REPO || 'casoon/nosecrets';
const baseUrl = process.env.NOSECRETS_RELEASE_BASE_URL || `https://github.com/${repo}/releases/download/${tag}`;
const tmp = mkdtempSync(path.join(tmpdir(), 'nosecrets-release-'));

// Release archives built by dist (dist-workspace.toml): `nosecrets-cli-<target>`.
const targets = [
  ['aarch64-apple-darwin', 'npm-darwin-arm64'],
  ['x86_64-apple-darwin', 'npm-darwin-x64'],
  ['aarch64-unknown-linux-gnu', 'npm-linux-arm64'],
  ['x86_64-unknown-linux-gnu', 'npm-linux-x64'],
  ['aarch64-unknown-linux-musl', 'npm-linux-arm64-musl'],
  ['x86_64-unknown-linux-musl', 'npm-linux-x64-musl'],
  ['aarch64-pc-windows-msvc', 'npm-win32-arm64'],
  ['x86_64-pc-windows-msvc', 'npm-win32-x64'],
].map(([target, vendorDir]) => {
  const windows = target.endsWith('-windows-msvc');
  return {
    asset: `nosecrets-cli-${target}${windows ? '.zip' : '.tar.gz'}`,
    // Unix archives hold the files in a folder named like the archive; zip archives do not.
    member: windows ? 'nosecrets.exe' : `nosecrets-cli-${target}/nosecrets`,
    vendorDir,
    binaryName: windows ? 'nosecrets.exe' : 'nosecrets',
    executable: !windows,
  };
});

function run(command, args, options = {}) {
  execFileSync(command, args, {
    stdio: 'inherit',
    cwd: packageDir,
    ...options,
  });
}

function download(url, destination) {
  run('curl', ['--fail', '--location', '--silent', '--show-error', url, '--output', destination]);
}

function readChecksums() {
  const checksumPath = path.join(tmp, 'sha256.sum');
  download(`${baseUrl}/sha256.sum`, checksumPath);
  // Lines are `<hash> *<file>` (binary mode marker) or `<hash>  <file>`.
  return new Map(
    readFileSync(checksumPath, 'utf8')
      .trim()
      .split('\n')
      .map((line) => {
        const [hash, name] = line.trim().split(/\s+/, 2);
        return [name.replace(/^\*/, ''), hash];
      })
  );
}

function verifyChecksum(assetPath, expected) {
  if (!expected) {
    throw new Error(`No checksum published for ${path.basename(assetPath)}`);
  }
  const actual = createHash('sha256').update(readFileSync(assetPath)).digest('hex');
  if (actual !== expected) {
    throw new Error(`Checksum verification failed for ${path.basename(assetPath)}`);
  }
}

function ensureCleanVendorDir() {
  rmSync(vendorDir, { recursive: true, force: true });
  mkdirSync(vendorDir, { recursive: true });
}

function extractAsset(assetPath, target) {
  const destination = path.join(vendorDir, target.vendorDir);
  mkdirSync(destination, { recursive: true });

  if (assetPath.endsWith('.tar.gz')) {
    run('tar', ['-xzf', assetPath, '-C', destination, '--strip-components=1', target.member]);
  } else if (assetPath.endsWith('.zip')) {
    run('unzip', ['-o', '-j', assetPath, target.member, '-d', destination]);
  } else {
    throw new Error(`Unsupported asset format: ${assetPath}`);
  }

  const binaryPath = path.join(destination, target.binaryName);
  if (!existsSync(binaryPath)) {
    throw new Error(`Expected binary missing after extraction: ${binaryPath}`);
  }

  if (target.executable) {
    chmodSync(binaryPath, 0o755);
  }
}

function main() {
  console.log(`Preparing @casoon/nosecrets npm package from ${repo} ${tag}`);
  ensureCleanVendorDir();
  const checksums = readChecksums();

  for (const target of targets) {
    const assetPath = path.join(tmp, target.asset);
    const url = `${baseUrl}/${target.asset}`;
    console.log(`Downloading ${url}`);
    download(url, assetPath);
    verifyChecksum(assetPath, checksums.get(target.asset));
    extractAsset(assetPath, target);
  }


  console.log('Vendor directory is ready.');
}

try {
  main();
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
