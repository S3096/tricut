# `tricut` (npm / npx Wrapper)

Run **Tricut** with zero manual installation:

```bash
npx tricut up --demo
npx tricut scan --repo .
npx tricut redteam
```

Automatically resolves your OS/architecture (`darwin`/`linux`/`windows`, `arm64`/`amd64`), verifies the official `SHA-256` checksum against `checksums.txt`, and caches the single static Go binary in `~/.cache/tricut/`.
