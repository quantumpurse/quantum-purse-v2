# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `qp util sign` and `qp util verify` take a `--context` that names what the signature is for. Without it the context is `quantum-purse-v2/signed-message/v1`, as before; an empty one is refused.
- In the GUI, clicking a button of the transaction review without holding it now says "Hold the button to confirm." in the status bar.

### Changed
- A multisig transaction file now keeps its request under a `request` key, next to `signatures`. A file made by 2.0.0-rc.8 doesn't open in this version, and a file made by this version doesn't open in 2.0.0-rc.8. Before upgrading, finish or abandon every multisig transaction in progress, and have every signer upgrade.
- A multisig transaction file holding a field the wallet doesn't know is refused, and the error names the field. This covers every part of the file the wallet defines; a spent cell and a header are read as CKB's library reads them.
- The GUI shows what a transaction does before it asks to unlock the wallet, not after signing. Holding a button in the review signs and submits it, or signs and downloads it. After a mistyped password, the review is still there to try again.
- In the GUI, opening a multisig transaction file shows it in the same review as every other transaction, where it is signed, merged and sent. Signing it now takes a hold, not a click, and adds the signature to that same file.
- In the GUI, a multisig transaction with every signature is no longer saved as a second, finished file that the wallet couldn't open. It stays in its multisig transaction file, which can be opened and submitted.

### Fixed
- A Trezor already paired with the wallet connects again. 2.0.0-rc.8 refused it, saying the wallet had no record of pairing with it.
- In the GUI, changing the network while a transaction is being sent no longer reports it as failed when it may have gone through. The wallet stops checking it and says to look it up before sending again.
- In the GUI, a crash while a transaction is being sent no longer reports it as failed when it may have gone through. The wallet keeps checking it until the result is known, as it does when the answer is lost.
- In the GUI, a transaction is no longer built or sent before the wallet has confirmed which network the node is on. The wallet says so, where it used to go ahead and fail with an error that hid the cause.
- In the GUI, the keyboard stays inside an open dialog. Tab used to reach the controls behind the transaction review, New Wallet, New Multisig and DAO deposit dialogs, where Enter pressed them unseen; switching wallets that way dropped the transaction in review.

### Security
- A node can no longer redirect a DAO deposit when its withdrawal is requested. The request's owner used to be taken from the node's answer, so a malicious node could name its own; it is now always the account's own, and a request belonging to anyone else is refused before signing.

## [2.0.0-rc.8] - 2026-12-13

### Upgrading from RC7
Your funds stay safe as long as you keep your seed phrase: keys and addresses don't change. What changes is how accounts are saved, how multisig transactions pass between signers, and how a multisig orders its signers: by the index each is given, where RC7 sorted them alphabetically by public key.

- RC7 was a pre-release, and this release doesn't convert its data.
- A wallet with accounts saved by RC7 doesn't open, and multisig requests and responses made by RC7 can't be opened.
- The encrypted seed, wallet names, unlock methods, transaction history and node settings still work, and accounts added again get the same addresses.
- Before upgrading, finish or abandon every RC7 multisig transaction, back up each seed phrase, and note each multisig's signers' public keys in alphabetical order, threshold and required first signers.
- For extra safety, you can also move the funds out of each multisig account to a single-sig account on RC7, with the co-signers signing, and move them back once the multisig is re-created.
- After upgrading, close the app and delete `accounts.json` and `multisig_accounts.json` from the wallet's folder, `quantum-purse/wallets/<wallet id>/` in the system data folder (`~/Library/Application Support` on macOS, `~/.local/share` on Linux, `%APPDATA%` on Windows).
- Then open the wallet, add as many accounts as before, and re-create each multisig with the same signers in that alphabetical order and the same settings; the seed and unlock method stay as they were.
- Exporting the seed phrase with `qp wallet export <name>`, deleting the wallet and importing the phrase again also works, but sets up its unlock method anew.

### Added
- Signers pass one multisig transaction file around, sign it and merge copies, following the BIP 174 (PSBT) pattern.
- `qp multisig show|sign|merge|submit` shows a transaction's summary and who has signed, and signs, merges and sends it.
- Wallets can have an optional passphrase, shown in wallet lists.
- The Accounts and Multisig pages show each address as a QR code; click to copy, hover to enlarge.
- Settings offers custom colours and a light, dark or system theme.
- Every transfer and DAO transaction goes through a review step, which warns about fees above 0.5 CKB.
- Security-key authentication can be cancelled and times out after 45 seconds.

### Changed
- The CLI is now `qp` (it was `qpv2-cli`), with wallet commands grouped under `qp wallet` and a new `--version`.
- `transfer` and `dao` build a multisig transaction file when used with a multisig account.
- CLI results go to standard output, as bare values when piped, and prompts and progress go to standard error.
- Creating or importing a wallet in the CLI also creates its first account.
- Wallet creation and multisig setup in the GUI are redesigned.
- Deleting a wallet asks whether its seed phrase is backed up, and the GUI needs a five-second hold to confirm.
- The GUI shows a sync meter, and node selection moved to Settings.
- Dependencies and the bundled node sources are updated.

### Fixed
- A transaction the node didn't acknowledge is checked by its hash and retried, never paid twice.
- The GUI follows a remote node's actual network and blocks sending while it differs from the wallet's.
- Mainnet transactions find the lock script's code by its Type ID, with a pinned fallback.
- An unreadable wallet stays listed, and failing to open one shows an error instead of an empty wallet.
- Touch ID wallets keep working when fingerprints are added or removed, with clearer lockout instructions.
- `qp util verify` exits with a failure status on an invalid signature.
- Password length and strength checks count characters, not bytes.

### Removed
- Separate multisig request and response files are replaced by the single transaction file.
- The CLI's `account recover` and `ckb sign` commands are removed; `qp util sign` signs messages.

### Security
- Before signing, each input is checked against its transaction hash, and a transaction that overpays, spends another account's coins, or spends coins carrying a token or data is refused.
- Multisig files and signatures are checked before signing or sending, and a request for the other network is refused.
- Message signatures use a fixed label, so they can never authorise a transaction.
- Signing with saved accounts that don't match the wallet's keys is refused, and so is adding accounts from a Trezor with a different seed.
- Trezor pairing requires entering the code, and a connection is refused when more than one Trezor is plugged in.
- Linux TPM sessions that seal and unseal the key are encrypted with a TPM-protected salt.
- New passwords and PINs are confirmed in two dialogs on Windows.
- Seed exports go only to new, owner-only files, and app data is private to the user on macOS and Linux.
- Importing a wallet or storing a key never overwrites an existing seed or key.
- Node headers with a zero DAO rate are refused, node queries stop after 1,000 pages, and batch RPC calls time out.
- The wallet always starts its bundled node and no longer runs a program named in the config file.
- Release builds pin every workflow action, build with locked dependencies, and sign the macOS app on a separate machine from the build.
- serde_json is updated to 1.0.157, which fixes a stack overflow on untrusted JSON.

## [2.0.0-rc.7] - 2026-10-23

### Added
- The CLI creates Trezor wallets (`init --trezor`), adds their accounts (`account new --network`), and approves transfers and DAO transactions on the device.
- FIDO2 keys that verify the user on the device are supported, and new credentials are named after the wallet.

### Changed
- FIDO2 wallets can no longer be renamed.
- New TPM PINs must be at least six characters.
- Linux TPM wallets derive their key from the PIN differently, so wallets sealed by earlier versions can't be unlocked.
- Trezor wallets refuse multisig accounts, which the device can't sign.

### Fixed
- Testnet addresses and transactions use the lock script's required VM version.
- New accounts get their own index instead of zero.
- The window stays responsive during hardware-wallet operations and seed export, and can't be closed while the seed phrase dialog is open.
- A macOS crash from repeated FIDO2 device scans is fixed.
- A failed first-account creation no longer mixes the new wallet's unlock method into the open wallet.

### Security
- The node's genesis block is checked against the selected network before the connection is trusted.
- Imported seed phrases with repeated component mnemonics are refused, since they could expose the seed.
- FIDO2 responses must confirm that the device verified the user.

## [2.0.0-rc.6] - 2026-08-18

### Added
- The GUI connects to a Trezor and signs on it, and CLI transfers can be signed on a Trezor; Trezor multisig isn't supported.
- A v1 import option (`--v1` in the CLI) restores the addresses of the Quantum Purse v1 web wallet.

### Changed
- New single-sig accounts use the standard address convention, which gives different addresses than before for the same keys.
- Windows keychain wallets use TPM sealing with a PIN instead of Windows Hello.

### Fixed
- Linux TPM wallet creation no longer fails before the wallet folder exists.
- Fixed-amount transfers no longer pay slightly less than the requested fee rate.

## [2.0.0-rc.5] - 2026-07-02

### Fixed
- macOS release builds call the renamed bundle script, and Windows builds find the bundled node programs and password dialog.

## [2.0.0-rc.4] - 2026-06-30

### Changed
- macOS release builds are signed and notarized.

## [2.0.0-rc.3] - 2026-06-20

### Added
- Multisig accounts can be created and signed for in the GUI and CLI, with co-signers exchanging requests and responses.
- The CLI sends transfers and makes DAO deposits, withdrawal requests and withdrawals.
- The redesigned GUI shows balance history charts.

### Changed
- Saved accounts now need a signer configuration, so account files from earlier versions don't load.

### Fixed
- Transfers between addresses on different networks are refused.

## [2.0.0-rc.2] - 2026-05-31

### Added
- The wallet shows estimated DAO earnings, deposit age and withdrawal timing.
- The annual percentage compensation (APC) is calculated from chain data instead of a fixed estimate.

### Changed
- The total includes compensation earned by DAO withdrawal requests, and DAO earnings are shown separately.
- DAO rates and deposit headers come from the public RPC node even when using a light client or full node.

### Fixed
- Available balance is calculated from spendable cells instead of the total minus DAO deposits.
- Cached balances are kept when a balance request fails, and brief HTTP errors no longer show alerts.

## [2.0.0-rc.1] - 2026-05-26

### Added
- A desktop wallet shows account balances, DAO-locked balances and recent transactions.
- Sending CKB supports account selection, adjustable fees and sending everything.
- NervosDAO deposits, withdrawal requests and withdrawals with compensation are supported.
- The wallet connects through a public RPC node, a light client or a full node.
- Multiple wallets can be created and managed, with seed phrase import and export.
- CLI commands create and recover accounts, sign and verify raw SPHINCS+ messages, and get and sign CKB transaction messages.
- CLI wallets are chosen with `--wallet`, and can be listed and renamed.
- Wallets unlock with a password, the platform's credential store or a compatible FIDO2 security key.

### Security
- Sensitive strings and bytes are wiped from memory when dropped.
- Passwords and seed phrases are typed in a separate dialog process, never in the wallet.

[2.0.0-rc.8]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.7...v2.0.0-rc.8
[2.0.0-rc.7]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.6...v2.0.0-rc.7
[2.0.0-rc.6]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.5...v2.0.0-rc.6
[2.0.0-rc.5]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.4...v2.0.0-rc.5
[2.0.0-rc.4]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.3...v2.0.0-rc.4
[2.0.0-rc.3]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.2...v2.0.0-rc.3
[2.0.0-rc.2]: https://github.com/quantumpurse/quantum-purse-v2/compare/v2.0.0-rc.1...v2.0.0-rc.2
[2.0.0-rc.1]: https://github.com/quantumpurse/quantum-purse-v2/releases/tag/v2.0.0-rc.1
