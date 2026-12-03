# CIPHER VAULT

[日本語](README.md) | English

CIPHER VAULT is a local password manager for Windows desktops. Your vault is stored in a SQLite database on your own machine and is never sent anywhere. Every field of every entry, including service names, login IDs, and URLs, is encrypted at rest.

The app's user interface and the detailed documentation are in Japanese.

## Screenshots

These screenshots show the desktop app. All values shown are test data. How to use each screen is described in the [user guide](docs/使い方.md) (Japanese).

![Lock screen where the master password is entered to open the vault](docs/images/ロック解除.png)

![Form for a new entry, filled in with test data](docs/images/新規エントリ.png)

![Entry list with the details and edit form of a selected test entry](docs/images/エントリ詳細.png)

## Technical and security overview

| Aspect | Details |
|---|---|
| Architecture | A Windows desktop app built with Tauri 2 and Rust. It has run on Rust (Tauri) since v0.9.0; versions up to v0.8.0 were built with Electron, and the web/API edition offered up to v0.9.0 has been discontinued. The UI is written in React, and all vault operations are handled by a core crate (`crates/vault-core`) that does not depend on Tauri. The only network access is to GitHub, when you manually check for or download an update. UI fonts are bundled with their licenses, so no font is fetched over the network |
| Cryptography | Every field (service name, login ID, password, notes, URL, tags, group, timestamps, and icon) is encrypted per entry with AES-256-GCM. A random 32-byte root key from a CSPRNG is wrapped with a key derived from the master password using scrypt (N=2^17, r=8, p=1), and purpose-specific keys are derived with HKDF-SHA256. Neither the master password nor any key derived from it is stored. If you turn on the recovery key (off by default), the same root key is also wrapped with a key derived with HKDF-SHA256 from a random 256-bit key. The recovery key itself is never stored. If you turn on unlocking with Windows Hello (off by default), the root key is also wrapped with a key derived from a signature made by your Windows Hello key. That wrapped copy is kept only in the app's memory and is never written to a file. `.cvault` backups are encrypted with AES-256-GCM using a key derived from a separate backup password with scrypt, using the same parameters (N=2^17, r=8, p=1). All cryptography uses the pure-Rust RustCrypto crates (`aes-gcm`, `scrypt`, `hkdf`, `sha2`) |
| Security Controls | The inactivity timeout (1 minute to 2 hours, or off; 15 minutes for new vaults) is enforced by the Rust core, not by a UI timer. The vault also locks when Windows locks the screen or goes to sleep, and when the app exits; key material is zeroed on lock. After five consecutive wrong master passwords or recovery keys, counted together, each further attempt is delayed, starting at 1 second and capped at 30 seconds. Windows Hello can only reopen a vault that has been opened with the master password since the app started. Changing the master password, emptying the vault, managing the recovery key, exporting a backup, and changing the Windows Hello settings always require the master password, however the vault was opened. Copied values are cleared from the clipboard after 30 seconds and are written with flags that exclude them from clipboard history and cloud sync. Dragging a login's password into another app is off by default; when it is turned on, the password stays masked during the drag, and locking cancels the drag and erases the value. The UI runs under a CSP that allows only same-origin scripts, and only an explicit allowlist of commands can be called from it. There is no entry point for other apps, agents, or browser extensions to access the vault. In-app updates are applied only after the downloaded installer's minisign signature is verified against the embedded public key |
| Data Integrity & Reliability | Each entry's ciphertext is bound to the vault, key, and entry IDs and to its revision, and tampering is detected by GCM authentication. IVs are reserved in the database before encryption, and a single key is limited to 2^20 encryptions. SQLite writes use `synchronous=EXTRA` with a DELETE journal. Backups can only be restored into an empty vault, in a single transaction. Changing the master password builds a new vault and verifies it before switching over; if the switch is interrupted, the app opens a recovery screen to complete it. Behavior on actual power loss has not been tested |
| Explicit Non-Goals / Limitations | Unless you turned on the recovery key, a forgotten master password cannot be recovered; even with it on, losing the key as well leaves no way back. Anyone who has both the key and the vault's files can open the vault. Turning the key off or reissuing it does not affect copies of the files made earlier: the old key still opens them. With Windows Hello turned on, anyone who knows your Windows PIN can also open the vault while the app is running, and malware running as the same Windows user is not stopped. Windows Hello cannot be used on PCs without TPM 2.0; the app checks that a TPM 2.0 is present, but not that the key is actually protected by it. There is no sync between devices. "Empty the vault" is not secure erasure. Copies that Windows or other apps saved from the clipboard are not guaranteed to be erased. If you turn on password dragging, a password dropped in the wrong place may be shown or sent as plain text, and Windows also lets apps the pointer passes over read it. The password health check does not query external breach databases. Legacy-format vaults from v1.0.1 and earlier cannot be opened since v1.1.0. Only Windows is supported and tested, and release binaries are not code-signed. See [limitations](docs/使い方.md#制限事項) (Japanese) for details |

The full design is documented in [設計](docs/設計.md) (Japanese).

## Features

- Create, unlock, and lock a vault with a master password, with automatic lock after inactivity
- Recovery key (off by default): set a new master password if you forget yours
- Unlock with Windows Hello (face, fingerprint, or PIN; off by default; the first unlock after each start needs the master password)
- Store logins, API keys, credit cards, and bank/brokerage accounts as separate entry types, and generate passwords
- Search, group view, favorites, and sorting by most recently used
- Copy values that are cleared after 30 seconds, and open saved URLs in the default browser (http and https only)
- A compact view to keep beside your browser, keyboard shortcuts, and minimizing to the system tray
- Fully encrypted `.cvault` backups that can be restored into an empty vault
- A local password health check for weak and reused passwords
- Drag a login ID into another app and, if you allow it in the settings, a masked password (off by default)
- Japanese and English UI (follows the Windows display language unless you choose one; the installer, release notes, and guides are in Japanese)
- Manual in-app updates for the installer edition

The complete feature list is in the [user guide](docs/使い方.md#機能の一覧) (Japanese).

## Download and run

Download the Windows executables from [GitHub Releases](https://github.com/Termnix-IT/CIPHER-VAULT/releases). You do not need Node.js or npm to use a release build.

| File | Use |
|---|---|
| `CIPHER-VAULT-<version>-x64-setup.exe` | The installer edition for regular use. It can update itself from within the app |
| `CIPHER-VAULT-<version>-x64-portable.exe` | Runs without installation. Get updates from the releases page |

Both editions store the vault in `%APPDATA%\CIPHER VAULT\data`. This is the same location used by the Electron edition (v0.8.0 and earlier), so switching to the Rust edition opens the same vault. The portable edition does not store data next to the exe either, so moving the exe does not move your vault. To move to another PC, use an [encrypted backup](docs/バックアップと復元.md) (Japanese).

The UI is rendered with Microsoft Edge WebView2, which is included with Windows 11. If it is missing, the installer edition installs it, but the portable edition does not, so install WebView2 first.

Release binaries are not code-signed, so Windows may show "Windows protected your PC" on first launch. Make sure the file came from [GitHub Releases](https://github.com/Termnix-IT/CIPHER-VAULT/releases), then choose "More info" and "Run anyway".

For updating the app and migrating from the Electron edition, see [手動更新とアイコン](docs/手動更新とアイコン.md) (Japanese). To run from source, see [Development](#development).

## Development

Development requires Windows, Node.js 22.12.0 or later with npm, and Rust (stable) with the MSVC build tools. Run the following from the repository root.

```powershell
npm install
npm run build:web
New-Item -ItemType Directory -Force "$env:TEMP\cipher-vault-rust-data"
$env:CIPHER_VAULT_DATA_DIR = "$env:TEMP\cipher-vault-rust-data"
cargo run -p cipher-vault
```

Always point `CIPHER_VAULT_DATA_DIR` at a test folder. Without it, the app opens the vault you actually use on this machine.

| Command | Purpose |
|---|---|
| `npm run build:web` | Build the UI (`apps/web/dist-tauri`, embedded in the app) |
| `npm run build:tauri` | Release build of the UI and the app |
| `npm run package:tauri` | Create the Windows installer and portable exe in `dist-tauri/` (does not publish) |

Choose verification commands from [変更に応じた検証](docs/開発・配布手順.md#変更に応じた検証) (Japanese). Never reset or overwrite a vault you are actually using during development or testing. See [設計](docs/設計.md) for the architecture and encryption, and [開発・配布手順](docs/開発・配布手順.md) for data locations, packaging, and CI (both in Japanese).

## Documentation

All documents below are in Japanese.

| Document | Contents |
|---|---|
| [ドキュメント一覧](docs/README.md) | Index of documents and rules for public and private material |
| [使い方](docs/使い方.md) | User guide: screens, changing the master password, password health check, limitations |
| [バックアップと復元](docs/バックアップと復元.md) | Exporting and restoring encrypted backups, vaults from v1.0.1 and earlier |
| [設計](docs/設計.md) | Architecture, data, encryption, commands callable from the UI |
| [開発・配布手順](docs/開発・配布手順.md) | Running in development, building, data location, packaging |
| [手動更新とアイコン](docs/手動更新とアイコン.md) | Updating, migrating from older editions, generating icons |
| [リリース手順](docs/リリース手順.md) | Publishing to GitHub Releases |
| [リリースノート](docs/リリースノート/) | Changes and compatibility notes for each version |
| [ワークフロー](docs/ワークフロー/) | Mermaid diagrams of the main processes |
