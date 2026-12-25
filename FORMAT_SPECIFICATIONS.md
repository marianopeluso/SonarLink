# Format specifications

This document describes what SonarLink 3 sends through sound and writes in WAV files. The desktop program and the Android app use the same formats. It allows anyone to check the data or to read it with another program.

1. [Sound](#1-sound)
2. [Encryption](#2-encryption)
3. [File transfer](#3-file-transfer)
4. [Chat](#4-chat)
5. [Content hidden in a WAV](#5-content-hidden-in-a-wav)
6. [Limits](#6-limits)

---

## 1. Sound

| Parameter | Value |
|---|---|
| Modem | [ggwave](https://github.com/ggerganov/ggwave) 0.4.2. The desktop uses `ggwave-wheels` 0.4.2.5, the app a Java version that produces the same samples |
| Protocol | 1, audible, fast |
| Sample rate | 48,000 Hz, one channel |
| Volume | 80 |
| Text for each packet | At most 120 ASCII characters |
| Silence between packets | 1 second |
| Duration of a full packet | About 9 seconds, silence included |

Each packet is one ggwave text message. Binary data is written in Base64, standard alphabet, with padding.

## 2. Encryption

Encrypted content is an **FSS3 container in password mode**. The complete format is in the [FSS3 specification](https://github.com/marianopeluso/FileSecureSuite/blob/main/FORMAT_SPECIFICATIONS.md). The container adds 75 bytes to the content.

| Use | FSS3 content type | Content |
|---|---|---|
| Chat message | `0x01`, text | UTF-8 text |
| File sent through sound | `0x02`, file | name, a zero byte, file content |
| `.fss3` file sent as it is | `0x01` or `0x02` | as made by the program that created it |
| Message hidden in a WAV | `0x01`, text | UTF-8 text |
| File hidden in a WAV | `0x02`, file | name, a zero byte, file content |

SonarLink creates containers with Argon2id, 64 MiB of memory, 3 passes and 4 lanes. Containers encrypted with keys, or holding a key or a message with attached files, are recognized and refused with a message.

**FSS3 text.** A container can also be written as a text, between the lines `-----BEGIN FSS3 MESSAGE-----` and `-----END FSS3 MESSAGE-----`. SonarLink creates and reads this form for texts copied from one program to another. It is never sent through sound.

## 3. File transfer

A transfer is a sequence of packets.

```
SL3|H|<type>|<count>|<sha256>      header
SL3|D|<index>|<base64>             data, index from 00
SL3|E                              end
```

| Field | Meaning |
|---|---|
| `type` | `TXT` for a file without a password, `FS3` for an FSS3 container |
| `count` | Number of data packets, from 1 to 55 |
| `sha256` | SHA-256 of the whole payload, 64 lowercase hexadecimal characters |
| `base64` | A part of the payload in Base64, at most 111 characters |

The payload of `TXT` is the name, a zero byte and the file content. `TXT` is also used for key files. The payload of `FS3` is the container.

**Receiving**

- The receiver collects the data packets by index. When the end packet arrives, or after 30 seconds without packets, it checks that all are present and that the SHA-256 matches.
- If some packets are missing, the receiver keeps the others under the SHA-256 of the header, at most 5 transfers for 30 minutes. When the same payload is sent again, only the missing packets are needed.
- To allow this, the sender sends exactly the same packets until the file or the password changes. The content is not encrypted again.
- A new header interrupts the transfer in progress.

**Older types.** `PUB`, `PRV` and `FS2` belong to test versions of SonarLink 3 that were never published. They are recognized only to show a message.

## 4. Chat

### Without a password

The message is plain ggwave text, divided into at most 3 packets of 120 UTF-8 bytes and never cut inside a character. SonarLink 2.0 and the Waver app use the same form. A text equal to one just sent is treated as an echo and ignored.

### With a password

```
SL3|A|<id><part><total>|<base64>
```

| Field | Meaning |
|---|---|
| `id` | 2 random characters from `abcdefghijkmnpqrstuvwxyz23456789` |
| `part`, `total` | Number of the packet and of all packets, one digit each, at most 3 |
| `base64` | A part of the FSS3 container in Base64, at most 109 characters |

Each message is a container of its own, with a new salt and a new nonce. In 3 packets it carries at most 168 bytes of text. An incomplete message expires after 40 seconds.

The kind `O` has the same structure and carries plain text. The kinds `K` and `R` belong to test versions that were never published and are recognized only to show a message.

## 5. Content hidden in a WAV

The cover is an uncompressed **16-bit PCM** WAV with any number of channels and any sample rate. The samples are used in the order in which they are stored. The result has the same size and the same properties. Only the least significant bit of some samples changes.

The hidden data is an FSS3 container, preceded by a header of 42 bytes, big endian.

| Field | Size | Value |
|---|---|---|
| magic | 4 | `SLW1` |
| version | 1 | 1 |
| flags | 1 | 0 |
| length | 4 | Length of the container in bytes, at most 2 MiB |
| sha256 | 32 | SHA-256 of the container |

**Writing**, with the most significant bit of each byte first:

1. The 336 bits of the header go in the samples from 0 to 335.
2. With `B = 8 × length` and `N` samples in the file, `step = (N − 336) // B`.
3. Bit `k` of the container goes in the sample `336 + k × step`, so the content is spread over the whole file.

**Reading** follows the same steps, checks magic, version, length and SHA-256, then opens the container. A cover with `N` samples holds at most `(N − 336) // 8` bytes. Any conversion, compression or editing destroys the hidden content.

Programs and scripts are refused both when hiding and when revealing, by extension and by file signature.

## 6. Limits

| Item | Limit |
|---|---|
| Packet | 120 characters |
| Chat message | 3 packets |
| File transfer | 55 data packets |
| Text file | 1,024 bytes |
| Key file | 4,096 bytes |
| `.fss3` file sent as it is | 4,500 bytes |
| File name | 60 bytes |
| Content hidden in a WAV | 2 MiB, container included |
| Cover | 400 MiB |
| Password | From 12 to 128 characters |
