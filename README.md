# Atlante Vault

**Atlante Vault** is a local-first desktop password manager and generator built by [Atlante Systems](https://github.com/Atlante-Systems).

It is designed to keep your credentials **on your device**, with **no cloud sync, no accounts, and no tracking**. The app works offline and focuses on a calm, clear interface that makes it easy to store and find logins.

## Highlights

- **Local-first & offline** — your vault lives on your device. No online services are required for core functionality.
- **Strong encryption** — the vault is encrypted at rest using:
  - **Argon2id** for master-password key derivation (memory-hard)
  - **XChaCha20-Poly1305** for authenticated encryption (confidentiality + integrity)
  - A fresh random nonce per save
- **Master password** — a single master password unlocks your vault. It is never stored; only a derived key is held in memory while the vault is unlocked.
- **Organize with categories** — group logins into categories (e.g. Personal, Work, Banking) for easy finding. Create, rename, recolor, and delete categories.
- **Password generator** — generate strong passwords locally with configurable length and character sets (uppercase, lowercase, numbers, symbols).
- **Easy to use** — clean, readable UI with search, one-click copy, show/hide password, and clear details.
- **Light & dark themes** — choose a light or dark appearance, or match your system.
- **Desktop app** — built with [Tauri](https://tauri.app/) (Rust backend) and a lightweight TypeScript frontend.

## Security model (at a glance)

- **Encryption at rest:** Vault contents (logins, categories, metadata) are serialized and encrypted before being written to disk.
- **Key derivation:** The master password is stretched with Argon2id (64 MiB memory, 3 iterations, parallelism 1) using a per-vault random salt.
- **Authenticated encryption:** XChaCha20-Poly1305 protects against tampering; decryption fails if the password is wrong or the data is modified.
- **Local only:** The app makes no network requests for vault operations. Your data is not sent anywhere.
- **Locking:** You can lock the vault at any time, which clears the decrypted data and key from memory.

> **Important:** Your master password cannot be recovered. If you forget it, the vault cannot be decrypted. Keep your master password safe.

## Tech stack

- **Desktop shell:** [Tauri v2](https://tauri.app/)
- **Backend:** Rust (`argon2`, `chacha20poly1305`, `rand`, `zeroize`, `serde`)
- **Frontend:** TypeScript + Vite (vanilla, no heavy framework)
- **Storage:** a single encrypted vault file in the app data directory

## Project structure

```
.
├── app/                    # Frontend + Tauri app
│   ├── src/                # UI (TypeScript/CSS)
│   ├── public/             # Static assets
│   ├── src-tauri/          # Rust backend (encryption, vault storage, commands)
│   │   ├── src/lib.rs      # Vault logic & Tauri commands
│   │   └── tauri.conf.json # Tauri configuration
│   ├── package.json
│   └── vite.config.ts
├── LICENSE
└── README.md
```

## Getting started (development)

### Prerequisites

- [Node.js](https://nodejs.org/) (LTS recommended) and npm
- [Rust](https://rustup.rs/) (stable toolchain)
- Tauri prerequisites for your OS: see <https://v2.tauri.app/start/prerequisites/>

### Run in development

```bash
cd app
npm install
npm run tauri dev
```

### Build a desktop release

```bash
cd app
npm install
npm run tauri build
```

Build artifacts will be produced under `app/src-tauri/target/release/` (and platform-specific bundle folders).

## Usage

1. **Create a vault** — on first launch, choose a strong master password (min. 8 characters).
2. **Add logins** — click **New login** and fill in the title, username, password, website, notes, and category.
3. **Generate passwords** — use the built-in **Password generator** to create strong passwords locally.
4. **Find items** — browse by category or use search to filter by name, username, website, or notes.
5. **Lock the vault** — use **Lock vault** when you step away; your master password will be required to unlock it.

## Data location

The encrypted vault file (`vault.enc`) is stored in the platform app data directory for Atlante Vault (e.g. on Windows: `%APPDATA%\com.atlantesystems.vault\`). The file is encrypted; without the master password its contents are unreadable.

## Notes & limitations

- This is a local-only vault. It does **not** sync between devices and does not provide cloud backup.
- There is no master-password recovery. Consider keeping a secure, offline backup of your master password.
- As with any security software, review the code and build from source if you have specific trust requirements.

## License

MIT — see [LICENSE](LICENSE).

---

Made with care by **Atlante Systems**.
