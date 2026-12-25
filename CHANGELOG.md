# Changelog

The desktop program and the Android app have separate version numbers.

## Desktop [3.4.4] - 2026-12-25

First public release of version 3. It is a new program with a graphical interface and replaces the command line tool. **Version 3 does not open content encrypted with version 2.0.**

### Added

- **Graphical interface** with the pages Chat, File, WAV, Audit log and About
- **FSS3 encryption** with a password, the same format as File Secure Suite 3. It uses Argon2id and AES-256-GCM.
- **Generated passwords**: 12 random characters or a passphrase of 6 words, in addition to your own password
- **Chat** without a password or with a shared one, with a packet counter, a listening indicator and the option to save the conversation
- **Files through sound**: text files up to 1 KB, key files up to 4 KB and `.fss3` files up to 4.4 KB, checked with SHA-256
- **Completion of incomplete transfers**: the receiver keeps the packets already received, and the sender sends the file again
- **Open an .fss3 file** to open an encrypted file received earlier, or made by File Secure Suite 3 or QRVaultLink
- **Paste a text** to open FSS3 messages, SonarLink packets and the text of QRVaultLink QR codes
- **Copy as FSS3 text** for encrypted content
- **WAV page** to hide an encrypted message or file in an audio file, and to reveal it
- Test of the speaker and the microphone, with a live level
- Drag and drop of files
- **Clear all** on the File and WAV pages, with a note about what it clears
- Audit log without contents, file names or passwords

### Changed

- Encrypted content uses FSS3 in place of FSS1.
- The private chat uses a shared password in place of the 8-digit token.
- A private key in PEM format is accepted only if it has its own password.
- Received and created files never overwrite existing ones. Their names contain the date and time.
- A transfer has at most 55 data packets, about 8 minutes, because longer ones are not reliable.
- Python from 3.10 to 3.13 and `cryptography` 44 or later are required to run from source.

### Removed

- The command line menu and the installers
- Encryption with RSA keys. SonarLink no longer creates or uses keys.
- The `colorama` and `qrcode` dependencies

### Upgrade notes

- The chat without a password still works with version 2.0 and with the Waver app.
- Files and messages encrypted with version 2.0 need version 2.0, available under the tag `v2.0`.

## Android [0.4.6] - 2026-12-25

First public release of SonarLink Mobile. It is a preliminary release.

### Added

- **Chat** through sound with other phones and with the desktop program, with or without a password
- **Files** sent and received through sound, with the same types and limits as the desktop program
- **Reveal WAV** to open a message or a file hidden in an audio file by the desktop program
- **Open a received file** and **Paste a text** for `.fss3` files, FSS3 messages, SonarLink packets and the text of QRVaultLink QR codes
- **Save as .fss3** and **Copy as FSS3 text** to keep encrypted content and open it later
- Encrypted content received through sound stays in memory for 10 minutes if the app locks, always encrypted.
- **App lock** with fingerprint, face or PIN, after 2, 3 or 5 minutes without use
- Screenshots blocked, copied texts removed from the clipboard after 15 seconds, no Internet permission

## [2.0] - 2025-12-09

Command line program with an open chat, a private chat with a token, and file transfer with a password or RSA keys in the FSS1 format.

## [1.0] - 2025-10-27

First release.
