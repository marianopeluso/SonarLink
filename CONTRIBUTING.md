# Contributing

Reports, ideas and pull requests are welcome. The project has a single maintainer, so a reply may take some time.

For a **vulnerability**, follow the private procedure in [SECURITY.md](SECURITY.md#report-a-vulnerability) and do not open a public issue.

## Tell us about your phone

The Android app has been tested on few phones, so this is a very useful contribution. Open a [device report](https://github.com/marianopeluso/SonarLink/issues/new/choose) with the phone model, the Android version and what you tried. A short "everything works" is useful too.

## Report a problem

Include the following information.

- The version, shown in the side menu on the desktop and in About on the phone
- The operating system or the phone model
- For sound problems, the distance between the devices and the result of the audio test
- What you expected and what happened

**Never include real passwords, private messages or personal files.** Use invented content to reproduce the problem.

## Structure

| Path | Content |
|---|---|
| `SonarLink_3_4_4.py` | Desktop program, with the FSS3 password engine |
| `mobile/src/.../MainActivity.java` | Interface of the Android app |
| `mobile/src/.../AudioEngine.java` | Speaker and microphone |
| `mobile/src/.../GGWave.java` | Java version of ggwave |
| `mobile/src/.../SonarCrypto.java` | Chat and file packets |
| `mobile/src/.../Fss3.java` | Encryption, password mode of the FSS3 format |
| `mobile/src/.../Eco.java` | SonarLink packets and text of QRVaultLink QR codes |
| `mobile/src/.../WavStego.java` | Content hidden in WAV files |
| `mobile/src/.../HeldContent.java` | Encrypted content kept for 10 minutes when the app locks |
| `mobile/third_party` | Sources of Bouncy Castle, opened by the build script |
| `mobile/test` | Checks between the desktop program and the app |

The Bouncy Castle files are unmodified copies from commit [`b6f84e2`](https://github.com/bcgit/bc-java/tree/b6f84e2d1e39666f0c9927b9ed7c6ffa3353a4cb) of [bcgit/bc-java](https://github.com/bcgit/bc-java). Only the files needed for Argon2id and HKDF are included.

## Rules for the code

- **Do not weaken security defaults.** State clearly in the pull request any change to algorithms, parameters or limits.
- **Keep the formats compatible.** The desktop program and the app must understand each other. If you change one, change and test the other.
- **Keep the FSS3 engine identical** to the one of File Secure Suite 3.
- **Do not add keys.** SonarLink encrypts only with a password. Keys belong to File Secure Suite.
- **Respect the limits of sound.** Longer transfers are not reliable.
- **Do not add network access, permissions or libraries** without discussing it first.
- **Never log secrets.** Contents, passwords, file names and paths must not appear in the log.
- **Write simple interface texts.** Use short sentences and plain words, and tell the user what to do next.

## Before you submit

1. Compile the desktop file with `python -m py_compile SonarLink_3_4_4.py`.
2. Send and receive a chat message and a file with real sound, with and without a password.
3. Check that a wrong password and altered content are refused.
4. Test the exchange between the desktop program and the phone in both directions.
5. Update [CHANGELOG.md](CHANGELOG.md) and the documents affected by the change.

Keep each pull request focused on a single change and explain what it does and why.

## Build the Windows executable

PyInstaller builds a Windows executable only on Windows. Use a clean virtual environment with Python 3.13 or earlier.

```
pip install -r requirements.txt pyinstaller
pyinstaller --onefile --windowed --name SonarLink_3_4_4 SonarLink_3_4_4.py
```

The result is `dist\SonarLink_3_4_4.exe`. Before you distribute it, run the audio test and exchange a message with another device.

## Build the Android app

The app is built with one script, without Gradle or Android Studio. You need JDK 21, `android.jar` for API 34 and the Android build tools (`aapt2`, `d8`, `zipalign`).

```bash
cd mobile
JDK=/path/to/jdk-21 \
ANDROID_JAR=/path/to/android-sdk/platforms/android-34/android.jar \
BUILD_TOOLS=/path/to/android-sdk/build-tools/34.0.0 \
bash build.sh
```

The result is an unsigned APK. Sign it with a key of your own before you install it. Android does not install it over the official app, because the signature is different.

Do not commit executables, APK files or checksums. They belong to the Releases page.

## Versions

The desktop program and the Android app have separate version numbers. A release that contains the desktop program is named after it, for example `v3.4.4`. A release with only the app is named, for example, `mobile-v0.4.7`.

## License

By contributing you agree that your contribution is released under the [MIT License](LICENSE).
