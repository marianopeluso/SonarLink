# Security

## Supported versions

Only the latest release of each program receives security fixes.

| Version | Supported |
|---|---|
| Desktop 3.4.4 | Yes |
| Android 0.4.6 | Yes |
| 2.0 and earlier | No |

## Report a vulnerability

Please do not open a public issue for a security problem. Use the **Security** tab of this repository and choose **Report a vulnerability**. The report is visible only to the author until a fix is ready.

Include the version, the operating system or phone model, and the steps to reproduce the problem. Never include real passwords or private content.

## Review status

SonarLink has not had a formal independent security audit. The algorithms are established, but the FSS3 format that combines them is new.

The password engine passes the official test vectors of FSS3. The desktop program and the Android app were tested against each other and against the engine of File Secure Suite 3, with texts, files, international characters, wrong passwords and altered data.

## Encryption

SonarLink uses the password mode of the FSS3 format.

| Purpose | Algorithm |
|---|---|
| Key from the password | Argon2id with 64 MiB of memory, 3 passes and 4 lanes |
| Separate keys and check value | HKDF-SHA-256 |
| Encryption and integrity | AES-256-GCM |
| Integrity of a transfer or a hidden content | SHA-256 |

Each encryption uses a new random salt and a new random nonce. In the chat, this applies to every message. The complete format is in the [FSS3 specification](https://github.com/marianopeluso/FileSecureSuite/blob/main/FORMAT_SPECIFICATIONS.md). The formats of the sound packets and of the WAV files are in [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md).

SonarLink does not use public key cryptography. AES-256 keeps a wide margin against known quantum attacks.

## What the program protects

- **Confidentiality.** Encrypted content can be read only with the password.
- **Integrity.** If the encrypted content is changed or damaged, the program refuses to open it.
- **File name.** It is encrypted together with the content.
- **Private keys.** A private key in PEM format without its own password is refused.

## What the program does not protect

- **Content without a password.** Anyone who hears or records the sound can read it.
- **A weak or shared password.** Anyone can record an encrypted transmission and try passwords on another computer. Argon2id makes every attempt slow, but the strength of the password decides. The strength shown by the program is only an estimate.
- **The identity of the sender.** There are no digital signatures. Anyone who knows the password can create valid content.
- **The order of the messages.** Anyone can record an encrypted chat message and play it again while the same password is in use.
- **The existence of the transmission.** People nearby can hear it, and its length shows about how much was sent. Content hidden in a WAV escapes a casual listener but not a statistical analysis.
- **An infected device.** Malware can read what is on the screen or typed on the keyboard, or use the microphone.
- **Saved and shared content.** Decrypted files and saved conversations are no longer encrypted.
- **Dangerous files.** SonarLink refuses programs and scripts, but it does not scan for viruses. Open only files you expected.

## Protection on the computer

- Folders and files are created with permissions for the current user only. On Windows, an access list allows only the current user and the system.
- Links are refused and existing files are never overwritten.
- Everything received or opened has a size limit, and the Argon2id parameters must be within fixed limits.
- Generated passwords and revealed texts copied with the program are removed from the clipboard after 15 seconds.
- The password of a chat stays in memory only during the chat.
- The audit log contains date, operation, type and result. It does not contain contents, file names, paths or passwords.
- The sound is decoded in memory and is never recorded.

## Protection on the phone

- The app has no Internet permission. It asks for the microphone when you start a chat or receive a file, and the sound is never recorded.
- The app saves texts, files and conversations only when you ask it to, and it never saves passwords. When you share a file, Android receives a temporary copy that is deleted when the app locks or starts again.
- The app opens only with fingerprint, face or PIN. It locks after 2, 3 or 5 minutes without use, or that long after you leave it. While a file picker or the share menu is open, the delay is at least 3 minutes. The app does not lock for inactivity during a chat, a reception or a transmission, as long as it stays on the screen.
- Locking clears everything in the app, with one exception. Content protected with a password and received through sound stays in memory for 10 minutes. It is always encrypted and is never written to storage. Content without a password and opened content are cleared at once.
- Screenshots and screen recording are blocked, and the recent apps screen shows no preview.
- Copied texts and passwords are removed from the clipboard after 15 seconds, or when the app locks. A keyboard with its own clipboard history may keep a copy, and Android may not run the removal if the app is closed by force. Content copied as FSS3 text is encrypted and is not removed.
- App data is excluded from cloud backup and from the transfer to a new phone.

Python, Java and Android do not guarantee that passwords and texts are removed from memory immediately.

## Good practice

1. Use a generated password or passphrase, or a long one that you do not use elsewhere.
2. Share the password in person or through a separate secure channel, never over sound.
3. Use a different password for each conversation that matters.
4. Send WAV files with hidden content as documents.
5. Delete the files in `received` when you no longer need them.
6. Install only files that you have verified. See [README.md](README.md#verify-the-download).
