# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **Install:** installers from each release for macOS and Linux (`nosecrets-cli-installer.sh`) and Windows (`nosecrets-cli-installer.ps1`); new prebuilt targets for Intel macOS and Windows arm64, also in the npm package.

### Changed

- **Install:** the installer puts `nosecrets` into `~/.local/bin` instead of `/usr/local/bin`; `NOSECRETS_CLI_UNMANAGED_INSTALL` chooses another directory. `install.sh` runs the release installer and replaces an existing writable `nosecrets` in place; `NOSECRETS_INSTALL_DIR` still works.
- **Release:** releases are built with dist: archives are named `nosecrets-cli-<target>` and hold a folder with the binary, `sha256.sum` replaces `SHA256SUMS`, and an SBOM and build provenance cover every release file.

## [0.6.0] - 2026-12-29

### Breaking

- **Library:** `RuleAllow` in `nosecrets-core` has the new public field `dictionary_words`; code that lists all fields needs `..RuleAllow::default()`. Rule files are not affected.
- **Rules:** the fingerprint of a private key covers the key itself, not only its header line, so ignoring one key no longer ignores every key of the same type. Existing `.nosecretsignore` entries for private keys have to be added again.

### Added

- **Library:** `nosecrets-core` exports `Detector::with_builtin_rules`, `Detector::scan_staged`, `list_staged_files`, `StagedFiles` and `escape_glob`.
- **Rules:** `allow.dictionary_words` makes a custom rule skip values made mostly of common words. Details: [Custom rules](https://casoon.github.io/nosecrets/docs/reference/custom-rules/).

### Changed

- **CLI:** `nosecrets scan --staged` starts faster: built-in rules are compiled only when their keyword occurs, and Git lists the staged files while the scan is prepared. Measurements: [Performance](https://casoon.github.io/nosecrets/docs/reference/performance/).
- **Pages:** the project site uses the current shared theme (0.30.4).
- **Rules:** the rules for generic API keys and secrets skip values made mostly of common words, such as `getConfigurationApiKeyFromEnvironment()` or `your-webhook-secret`. `[entropy] word_filter = false` turns this off. Details: [Configuration](https://casoon.github.io/nosecrets/docs/getting-started/configuration/).
- **Rules:** GitHub tokens with the prefix `ghp_` or `gho_` are reported only if their built-in checksum is valid, so made-up examples no longer count as critical. Details: [How it works](https://casoon.github.io/nosecrets/docs/concepts/how-it-works/).

### Fixed

- **Agents:** `nosecrets hook claude-code` also checks `git commit <path>`, ignored files staged with `git add -f`, and commits behind shell keywords or wrappers such as `then`, `env` and `command`. Details: [Coding agents](https://casoon.github.io/nosecrets/docs/guides/coding-agents/).
- **CLI:** `nosecrets scan <path>` resolves the path from the current directory. In a subdirectory it used the repository root before, and so scanned another folder or failed.
- **CLI:** entries in `.nosecretsignore` work for file names with glob characters such as `[slug].astro`, a new entry always starts on its own line, and `nosecrets ignore` rejects text that is not a fingerprint.
- **CLI:** `scan --interactive` asks on standard error, so `--format json` and `--format sarif` print valid output.
- **Docs:** the command for another install directory sets `NOSECRETS_INSTALL_DIR` for the installer; before, only `curl` saw it.
- **Entropy:** a stray quote, such as the apostrophe in `don't`, or an empty string no longer hides tokens in the lines after it, and an unclosed quote no longer makes the scan of a long line slow.
- **npm:** the wrapper exits with an error when the binary is terminated by a signal, for example after a crash; it reported success before.
- **Rules:** encrypted PEM keys and PGP private key blocks are detected.
- **Rules:** passwords are found without quotes (`.env`, YAML, properties files) and under quoted keys (JSON), API keys and secrets under quoted keys. Unquoted values and values of quoted keys need a digit, so references, labels and translations are not reported.
- **Rules:** Azure storage keys inside a connection string are detected.
- **Rules:** Google, GitLab, Replicate, Heroku and Square tokens that end in `-` are detected, as are Cloudflare tokens under names such as `cf-api-token`; a database password that merely contains the letters `test` is no longer taken for a placeholder.
- **Rules:** the Render rule no longer reports ordinary code such as `render_token_count = "…"`; the value has to be assigned to the key or token itself.
- **Scanning:** UTF-16 files with a byte order mark, as Windows tools write them, are scanned instead of being skipped as binary.
- **Scanning:** `--staged` covers a file that replaces a symbolic link.


## [0.5.3] - 2026-12-16

### Changed

- **Crates:** dependencies are updated to their latest patch releases, among them `clap` 4.6.10, `regex` 1.13.2, `toml` 1.2.3 and `sha2` 0.11.3.
- **Releases:** the build provenance attestation of the release binaries is created with `actions/attest-build-provenance` 4.2.2.
- **Pages:** the project site uses the current shared theme (0.28.0).
- **Pages:** the footer links the matching CASOON service page.

### Security

- **Crates:** `serde_json` is updated to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659) and `serde` to 1.0.230, which replaces the yanked 1.0.229.


## [0.5.2] - 2026-11-14

### Added

- **Rules:** `allow.match_patterns` for custom rules tests the whole match instead of the captured value. Details: [Custom rules](https://casoon.github.io/nosecrets/docs/reference/custom-rules/).
- **Entropy:** values that start with an encryption envelope (SOPS `ENC[`, Jasypt `ENC(`, Ansible Vault, age) are not reported. Details: [Configuration](https://casoon.github.io/nosecrets/docs/getting-started/configuration/).

### Changed

- **Entropy:** minified and generated files (`*.min.js`, `*.min.css`, `*.map`) and license, notice and changelog files are skipped by the high-entropy detector; the provider rules still run on them.
- **Rules:** the connection URI rules no longer report a URI with a loopback or `example` host or a placeholder password in capitals or brackets such as `PASSWORD` or `<password>`.
- **Pages:** the project site uses the current shared theme (0.12.14).


## [0.5.1] - 2026-11-12

### Added

- **Releases:** statically linked musl binaries for Linux x64 and arm64 (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), so nosecrets runs on Alpine and other musl-based CI containers. `install.sh` and the npm wrapper pick them automatically on musl systems.

## [0.5.0] - 2026-11-12

### Added

- **Output:** `--format sarif` prints a SARIF 2.1.0 log for GitHub code scanning. Details: [CLI reference](https://casoon.github.io/nosecrets/docs/reference/cli/).
- **Agents:** `nosecrets hook claude-code` is a Claude Code `PreToolUse` hook that blocks `git commit` (also `git -C`, `-a`/`-am` and chained `git add && git commit`) when the content to be committed contains a secret; it exits `2` with the masked findings and a remediation hint on standard error, and `0` on its own errors. Details: [Coding agents](https://casoon.github.io/nosecrets/docs/guides/coding-agents/).
- **Rules:** AI provider keys (Anthropic, OpenAI, Hugging Face, Groq, xAI, OpenRouter, Replicate, Perplexity) and developer-tool tokens (1Password, Doppler, Docker Hub, Sentry, Linear, Notion, Postman, Databricks, Shopify, Telegram bot); 75 built-in rules in total.
- **Rules:** the changed token formats of GitHub App installation tokens, Cloudflare (`cfk_`, `cfut_`, `cfat_`, `cfoat_`), Vercel, Supabase (`sb_secret_`, `sbp_`), GitLab (routable) and Slack (`xapp-`, `xoxe`) are detected. Where the vendor documents only the prefix, the rest of the token is matched loosely.
- **Rules:** `validate.checksum = "crc32-base62-suffix6"` for custom rules. Details: [Custom rules](https://casoon.github.io/nosecrets/docs/reference/custom-rules/).
- **Site:** the [Showcase](https://casoon.github.io/nosecrets/showcase/) shows eight use cases as real nosecrets runs next to the files they scan, and the start page links the most common ones.
- **README:** a recorded terminal scene and the same real examples.
- **Entropy:** `[entropy] word_filter` (default `true`) skips candidates in which common English and programming words cover at least half of the characters, such as `getUserAuthenticationTokenFromRequest`. Details: [Configuration](https://casoon.github.io/nosecrets/docs/getting-started/configuration/).
- **Docs:** [Performance](https://casoon.github.io/nosecrets/docs/reference/performance/) lists measured timings for a commit, a tracked scan and a working-tree scan, with the machine they were taken on.
- **Detection:** secrets stored base64-encoded (Kubernetes `Secret` values, `.env` values, CI variables) are found. Tokens of 24 or more base64 characters are decoded one level deep (standard and URL-safe alphabet) and matched against the rules; the finding sits at the encoded token and is marked `(base64)` in text and `"encoding": "base64"` in JSON. Disable with `[decode] base64 = false`. Details: [Configuration](https://casoon.github.io/nosecrets/docs/getting-started/configuration/).
- **Contributors:** `scripts/bench.sh` builds the release binary, generates a deterministic repository and measures the scans with hyperfine.

### Changed

- **Entropy:** `${VAR}`, `${VAR:-default}` and `${obj.prop}` interpolation, access such as `os.environ["X"]` and generic type signatures such as `Promise<Foo<boolean>>` are no longer reported; a literal token next to them still is.
- **Pages:** the project site uses the current shared theme (0.12.12).
- **Pages:** the project site uses the shared theme 0.12.10.

## [0.4.0] - 2026-11-11

### Breaking

- **CLI:** a scan that cannot run exits with status 2 instead of 1; status 1 now always means blocking findings. A path that does not exist is such an error instead of a clean result.
- **Configuration:** unknown keys in `.nosecrets.toml` and in rule files are errors, as are rules with an empty `id` or `pattern` or with `min_length` above `max_length`.
- **Inline ignores:** `@nsi` and `@nosecrets-ignore` count only as separate words; the same characters inside an e-mail address or another word no longer suppress the findings of that line.
- **Library:** the crates `nosecrets-rules`, `nosecrets-filter` and `nosecrets-report` are merged into `nosecrets-core`, which exports their types directly and returns one error type, `nosecrets_core::Error`. The three crates are no longer developed; the deprecated `collect_staged_files` is removed.

### Added

- **Configuration:** `[scan] max_file_size` skips files above a size limit (default 5 MiB) and reports how many were skipped. Details: [Configuration](https://casoon.github.io/nosecrets/docs/getting-started/configuration/).
- **Inline ignores:** `gitleaks:allow` is accepted as a marker.
- **pre-commit:** hook `nosecrets-system` runs the installed binary.
- **Rules:** optional field `generic` marks catch-all rules.

### Changed

- **Output:** when several rules match the same text, only the most severe one is reported, and a specific rule wins over a generic one; findings are sorted by path, line and column.
- **Output:** the preview reveals at most a quarter of a secret and nothing of secrets shorter than 12 characters. Fingerprints are unchanged.
- **Scanning:** ignored directories are no longer read; path scans skip them without descending.
- **Pages:** the project site uses the current shared theme (0.12.8).
- **Site:** the start page now carries a release teaser and an FAQ (theme 0.11.1).
- **Build:** building from source requires Rust 1.88 (was 1.85), as `sha2` 0.11 needs it.
- **Crates:** `nosecrets-core` and `nosecrets-cli` are published from the release workflow via Trusted Publishing, after approval in the `crates-io` environment; no local `cargo publish`.
- **Dependencies:** `toml` 1.x; `console` and `hex` are no longer used.
- **Docs:** concept, architecture and rule format are documented in one place, the [project documentation](https://casoon.github.io/nosecrets/docs/concepts/how-it-works/); `CONCEPT.md`, `ARCHITECTURE.md` and `RULES_SPEC.md` are removed. The JSON output is specified in the [CLI reference](https://casoon.github.io/nosecrets/docs/reference/cli/#json-output).
- **Contributors:** CI checks advisories and licences with `cargo-deny`, actions are pinned to commit SHAs, and Dependabot proposes weekly updates.

### Fixed

- **pre-commit:** the hook `nosecrets`, which builds the binary from source, installs again.

### Security

- **Site:** the project site builds with Astro 7.4.4 and updated dependencies, which closes the advisories for `devalue`, `vite`, `undici`, `zod`, `source-map-js`, `fast-uri` and Astro itself.
- **Crates:** `nosecrets-report` uses `sha2` 0.11, so `block-buffer` 0.10.4 (GHSA-qwgh-2vcv-g2f7) is no longer pulled in; fingerprints stay identical, existing `.nosecretsignore` entries keep working.

## [0.3.9] - 2026-10-26

### Added

- **Releases:** the binaries carry a signed build provenance attestation (verify with `gh attestation verify`).

### Changed

- **npm:** `@casoon/nosecrets` is published from the release workflow via Trusted Publishing (provenance, no stored token), after approval in the `npm` environment.
- **Contributors:** CI runs `nosecrets scan --tracked` on the repository itself; test fixtures,
  rule definitions and the synthetic entropy test token are excepted in `.nosecrets.toml`.

## [0.3.8] - 2026-09-14

### Added

- `scan --tracked` for a one-time baseline of all tracked Git-index blobs.
- Repeatable `--rules <FILE>` support for repository-specific TOML rules.
- Behavioral fixtures covering all 50 built-in rules.
- GitHub Pages documentation.

### Fixed

- `scan --staged` now reads the exact staged blobs instead of working-tree copies.
- Scan read errors now fail the command rather than being silently ignored.
- Release publishing and downloaded archive checksum verification are strict.

### Changed

- Removed unused dependencies and the vulnerable transitive `gix` dependency tree.
- Intel macOS installation now directs users to the supported Cargo build.