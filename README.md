# SonarLink

**SonarLink** is a free and open source program that sends messages and small files through sound, with or without a password. One device plays a series of tones and the other one listens. It has a desktop program for Windows, Linux and macOS and an Android app. Everything stays on your devices. There are no accounts, no cloud, no telemetry and no network connections.

Encrypted content uses the **FSS3** format of [File Secure Suite 3](https://github.com/marianopeluso/FileSecureSuite), so it also opens in File Secure Suite 3, [FSS3 Mobile](https://github.com/marianopeluso/FSS-Mobile) and [QRVaultLink](https://github.com/marianopeluso/QrVaultLink).

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%20to%203.13-blue.svg)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)
![Android](https://img.shields.io/badge/Android-8.0%2B-green.svg)

> Secret is what you hide. Private is what you choose to reveal. Privacy is the power to selectively reveal oneself to the world. You don't need something to hide to need privacy.
>
> Inspired by Eric Hughes, *A Cypherpunk's Manifesto*, 1993

## What you can do with it

- Exchange short messages between two devices that share no network.
- Pass a note or a public key to a person next to you, without a cable, Bluetooth or an account.
- Hide an encrypted message or file inside an ordinary audio file.

## Main features

| | Desktop | Android |
|---|---|---|
| Chat through sound, with or without a password | Yes | Yes |
| Text files up to 1 KB, sent and received through sound | Yes | Yes |
| Key files up to 4 KB, sent and received through sound | Yes | Yes |
| `.fss3` files up to 4.4 KB, sent as they are | Yes | Yes |
| Lost packets completed by sending the file again | Yes | Yes |
| Message or file hidden in a WAV audio file | Hides and reveals | Reveals |
| Password, your own or generated | Yes | Yes |
| Generated passphrase of 6 words | Yes | No |
| App lock with fingerprint, face or PIN | No | Yes |

Sound is slow. A packet takes about 9 seconds, a text file of 1 KB about 2 minutes and a file of 4 KB about 8 minutes. For larger content use [QRVaultLink](https://github.com/marianopeluso/QrVaultLink) or [File Secure Suite 3](https://github.com/marianopeluso/FileSecureSuite).

## Before you use it

- **There is no password recovery.** If you lose the password, nobody can recover the content.
- **Without a password, anyone who hears or records the sound can read the content.**
- **Never share the password over sound.** Use a separate secure channel. The security of an encrypted message depends on its password. Prefer a generated one.
- **The program does not prove who sent a message.** It has no digital signatures.
- **It has not had a formal independent security audit.** See [SECURITY.md](SECURITY.md#review-status).

## Download for Windows

The program is a single file for Windows 10 or 11 (64-bit). You do not need Python and there is nothing to install.

1. Download `sonarlink_3_4_4.zip` from the [release of version 3.4.4](https://github.com/marianopeluso/SonarLink/releases/tag/v3.4.4).
2. [Verify the download](#verify-the-download).
3. Extract the zip into a folder of its own, on your disk or on a USB drive, and start `SonarLink_3_4_4.exe`. The folder must be writable, so avoid `C:\Program Files`.

The executable is not signed with a Windows certificate. Windows SmartScreen or an antivirus program may show a warning. For this reason every release includes a SHA-256 checksum signed with the author's GPG key.

## Download for Android

Android 8.0 or later is required. The app is a preliminary release and has been tested on few phones. Please [tell us your phone model and how it went](https://github.com/marianopeluso/SonarLink/issues/new/choose).

1. Download `SonarLink_Mobile_0.4.6.apk` from the [release of version 3.4.4](https://github.com/marianopeluso/SonarLink/releases/tag/v3.4.4), the same one as the desktop program.
2. [Verify the download](#verify-the-download).
3. Open the APK on the phone. Android asks you to allow the installation from your browser or file manager.

Google Play Protect may show a warning because the app does not come from the Play Store. This is expected for an app distributed on GitHub. You do not need to turn off Play Protect.

The app asks for the microphone when you start a chat or receive a file. The sound is never recorded. The app has no permission for Internet or storage.

## Verify the download

Each file comes with a SHA-256 checksum (`.sha256`) and the GPG signature of the checksum (`.sha256.asc`).

Use the GPG key published in this repository, [`filesecuresuite.asc`](filesecuresuite.asc). It is the same key used for File Secure Suite. Its fingerprint is:

```
0FD9 7EB8 55F7 C5BB 1048 D424 F204 94B9 FAB5 3C10
```

On Windows, in PowerShell:

```powershell
# 1. The two values must be identical
(Get-FileHash sonarlink_3_4_4.zip -Algorithm SHA256).Hash
Get-Content sonarlink_3_4_4.zip.sha256

# 2. The signature must be good and the fingerprint must match (requires GnuPG)
gpg --import filesecuresuite.asc
gpg --fingerprint mariano@peluso.me
gpg --verify sonarlink_3_4_4.zip.sha256.asc sonarlink_3_4_4.zip.sha256
```

On Linux and macOS:

```bash
shasum -a 256 -c SonarLink_Mobile_0.4.6.apk.sha256
gpg --import filesecuresuite.asc
gpg --verify SonarLink_Mobile_0.4.6.apk.sha256.asc SonarLink_Mobile_0.4.6.apk.sha256
```

Use the same commands for the other file, with its name. GnuPG reports a good signature and may add that the key is not certified. This is expected. What matters is that the fingerprint matches.

The official APK is also signed with the same Android certificate as FSS3 Mobile and QRVaultLink Mobile. You can check it with `apksigner verify --print-certs`. Its SHA-256 fingerprint is:

```
05:F3:80:A3:CC:34:0C:EA:32:53:2E:9B:9D:0C:B0:75:8B:A3:9F:0C:0D:0B:4F:BA:17:01:B1:D6:E3:86:87:7F
```

## Run from source

You need Python from 3.10 to 3.13, a graphical desktop, a speaker and a microphone.

```bash
git clone https://github.com/marianopeluso/SonarLink.git
cd SonarLink
pip install -r requirements.txt
python SonarLink_3_4_4.py
```

The two sound libraries are not yet available for Python 3.14. On Linux and macOS, PyAudio needs PortAudio first. Use `sudo apt install portaudio19-dev` on Debian and Ubuntu, or `brew install portaudio` on macOS.

| Library | Purpose |
|---|---|
| [PySide6](https://pypi.org/project/PySide6/) | Interface |
| [cryptography](https://pypi.org/project/cryptography/) 44 or later | Encryption |
| [numpy](https://pypi.org/project/numpy/) | Audio data |
| [ggwave-wheels](https://pypi.org/project/ggwave-wheels/) | Text to sound and sound to text |
| [PyAudio](https://pypi.org/project/PyAudio/) | Speaker and microphone |

The program is a single Python file. To build the Android app, see [CONTRIBUTING.md](CONTRIBUTING.md#build-the-android-app).

## Quick start

Keep the two devices about 1 meter apart, in a quiet room and with the volume high.

**Chat**

1. On both devices open **Chat** and choose **Not encrypted** or the password. With a password, both people enter the same one.
2. Press **Start chat**.
3. Write a message and send it. Wait until the other person has finished sending before you reply.

**Send a file**

1. The receiver opens **File** on the desktop or **Files** on the phone, chooses **Receive** and starts listening.
2. The sender chooses **Send**, selects the file and chooses whether to use a password.
3. The sender starts the transmission. If some packets are lost, the sender sends the file again and the receiver completes it.

The complete guide is in [DOCUMENTATION.md](DOCUMENTATION.md).

## Send WAV files as documents

WhatsApp and other chat apps convert audio files. A message hidden in a WAV is lost if the file is converted, compressed or edited. Always send it as a **document**.

## Compatibility

| Content | SonarLink desktop | SonarLink Mobile | File Secure Suite 3 and FSS3 Mobile | SonarLink 2.0 and Waver |
|---|---|---|---|---|
| Chat without a password | Yes | Yes | No | Yes |
| Chat with a password | Yes | Yes | No | No |
| Files through sound | Yes | Yes | No | No |
| `.fss3` files and FSS3 messages with a password | Yes | Yes | Yes | No |
| Text of QRVaultLink QR codes | Yes | Yes | Yes, if encrypted with a password | No |
| FSS3 content encrypted with keys | No | No | File Secure Suite 3 only | No |

[Waver](https://github.com/ggerganov/ggwave) is the free example app of ggwave.

## Upgrading from version 2.0

Version 3 replaces the command line program and uses a new format.

- The chat without a password still works between version 3 and version 2.0.
- **Version 3 does not open files and messages encrypted with version 2.0.** Open them with version 2.0, still available under the tag [`v2.0`](https://github.com/marianopeluso/SonarLink/tree/v2.0).
- Version 3 does not create or use keys. A key file travels like any other small file, and a private key only if it has its own password.

## Where your data is stored

The desktop program creates its folders next to the program file.

| Folder | Content |
|---|---|
| `received` | Files you receive or open, **readable by anyone who can open the folder**, and the encrypted copies |
| `wav` | Audio files with hidden content |
| `logs` | Audit log, without contents, file names or passwords |

The Android app saves a text, a file or a conversation only when you choose to, in a folder you pick.

## Documents

| Document | Content |
|---|---|
| [DOCUMENTATION.md](DOCUMENTATION.md) | Complete user guide, desktop and Android |
| [SECURITY.md](SECURITY.md) | What the program protects, its limits, how to report a vulnerability |
| [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md) | Sound packets, chat, file transfer and WAV formats |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to report problems, contribute and build the two programs |
| [CHANGELOG.md](CHANGELOG.md) | Changes in each release |
| [ATTRIBUTIONS.md](ATTRIBUTIONS.md) | Libraries and licenses |

## Responsible use

SonarLink protects private messages and personal data. Use it responsibly, within the law and with respect for the privacy of others. The software is provided as is, without warranty. The author is not liable for how it is used.

## Support the project

You can support the development with a Lightning Network donation.

```
lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhwm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq
```

Questions and ideas are welcome in [Issues](https://github.com/marianopeluso/SonarLink/issues).

## License

[MIT License](LICENSE). SonarLink is built on [ggwave](https://github.com/ggerganov/ggwave) by Georgi Gerganov. The libraries used by the two programs are listed in [ATTRIBUTIONS.md](ATTRIBUTIONS.md).
