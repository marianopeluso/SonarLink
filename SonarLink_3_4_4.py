#!/usr/bin/env python3
"""SonarLink graphical application.

Air-gapped exchange over sound: chat messages and small files travel between
two computers through a speaker and a microphone - no network, cable or
Bluetooth.

Encryption is by password only, in the FSS3 format of File Secure Suite 3
(Argon2id + AES-256-GCM): what SonarLink encrypts can also be opened with
File Secure Suite 3 and FSS3 Mobile. Keys are not used: a key file sent with
SonarLink travels as an ordinary file.

Requires PySide6, cryptography (44 or later, for Argon2id), numpy, ggwave
(ggwave-wheels) and PyAudio. Received data is stored beside the application.
"""

from __future__ import annotations

APP_VERSION = "3.4.4"

import json
import os
import sys
import re
import stat
import platform
from pathlib import Path
import time
import base64
import hashlib
import datetime
import secrets
import wave
from typing import Optional

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:
    sys.exit("cryptography 44 or later is needed (it provides Argon2id).\n"
             "Install or update it with:  pip install --upgrade cryptography")

try:
    import numpy as np
except ImportError:
    sys.exit("numpy is not installed.\nInstall it with:  pip install numpy\n"
             "(or install everything with:  pip install -r requirements.txt)")

try:
    import ggwave
    try:
        ggwave.disableLog()
    except Exception:
        pass
except ImportError:
    ggwave = None

try:
    import pyaudio
except ImportError:
    pyaudio = None

try:
    from PySide6.QtCore import Qt, QObject, QThread, Signal, QTimer, QUrl, QEvent
    from PySide6.QtGui import QFont, QGuiApplication, QDesktopServices, QImage, QPixmap
    from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QLabel, QPushButton, QLineEdit,
        QPlainTextEdit, QVBoxLayout, QHBoxLayout, QFrame, QStackedWidget,
        QScrollArea, QSplitter, QButtonGroup, QFileDialog, QMessageBox,
        QProgressBar, QToolButton,
    )
except ImportError:
    sys.exit(
        "PySide6 is not installed.\n"
        "Install it with:  pip install PySide6\n"
        "(or install everything with:  pip install -r requirements.txt)\n"
        f"then run this file again: python {os.path.basename(__file__)}"
    )


# ---------------------------------------------------------------------------
# Folders
# ---------------------------------------------------------------------------

def _app_data_dir() -> str:
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


APP_DIR = _app_data_dir()
RECEIVED_DIR = os.path.join(APP_DIR, 'received')
RECEIVED_FILES_DIR = os.path.join(RECEIVED_DIR, 'files')
WAV_DIR = os.path.join(APP_DIR, 'wav')          # WAV files with a hidden file, created here
LOG_DIR = os.path.join(APP_DIR, 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'sonarlink_audit.log')


# Lightning donation address (same as SonarLink 2.0 and File Secure Suite) and its
# QR code, precomputed so no QR library is needed. Verified to decode to the address.
CREDITS_LNURL = ('lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhw'
                 'm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq')
CREDITS_QR_MATRIX = (
    '11111110001010100001110100001011101111111', '10000010010000000010000001011110001000001',
    '10111010111000000001111110101000101011101', '10111010111010101011100001111100001011101',
    '10111010110101110011011101100011101011101', '10000010101011010110001011110100001000001',
    '11111110101010101010101010101010101111111', '00000000110010001001011100011011000000000',
    '10111110011010010101101101010111101111100', '00010100010000010011010110101001011111111',
    '11001010110011001100000010110010000010000', '10000000110111010000110110100000010001010',
    '01001111001111010100101101110100100000111', '11001001001110100001100101101001111110001',
    '10111010111000011100110000111000101001000', '00011101110000000011010010111010010111010',
    '10010011000100100100000001001101110001111', '00101100000101000101111111101111101111011',
    '10001011111000001100100010010110000000100', '11110101111001000110111000010000100010011',
    '11010011111100010000001011100100100101110', '10000100111110011111111101101101111110111',
    '11011011100000101110110010011010110101100', '00101000000000001001011000001011001010010',
    '11110010000101100101001011111101100101111', '10100000001000100001110101001011101111111',
    '11001111001110001000011010011110011100100', '01001101110110110010010010011010111001000',
    '10000111110110011100001101110110100101110', '11110000001000001011100100001001011110011',
    '10100011110001110100010011011000010010100', '10010101011111101000110100111000100010011',
    '10111110111111101100100011000100111111101', '00000000100111111001111100101011100011001',
    '11111110000100100010000010110001101010010', '10000010100010110001010010110001100011010',
    '10111010111011011010001001001100111110111', '10111010111111011101101100101010000101011',
    '10111010101000101000111011110101011110100', '10000010010001011010011110110000100111010',
    '11111110100111010000101111111101000110100',
)


# --- File protections, copied unchanged from File Secure Suite core 1.1.1 ---------
# Symlinks and Windows reparse points are refused; folders and files get owner-only
# permissions (on Windows a protected DACL: only the current user and LocalSystem).
# If the protection cannot be applied the operation fails ("fail closed").

IS_WINDOWS = platform.system() == 'Windows'


def reject_links(path):
    """Reject symlinks and Windows reparse points in existing path components."""
    candidate = Path(os.path.abspath(path))
    for part in (candidate, *candidate.parents):
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Links are not accepted here. Choose the original file or folder.')

def protect_path(path, create_file=False):
    """Apply owner-only permissions; fail closed if protection cannot be set.

    Windows uses a protected DACL granting full control only to the current
    process user and LocalSystem. Administrative takeover remains possible.
    """
    reject_links(path)
    if not IS_WINDOWS:
        if create_file:
            return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
        return
    import ctypes
    from ctypes import wintypes
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    advapi.SetFileSecurityW.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    sid_text = wintypes.LPWSTR()
    descriptor = ctypes.c_void_p()
    try:
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        needed = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not needed.value:
            raise ctypes.WinError(ctypes.get_last_error())
        info = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(token, 1, info, needed.value, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first member is PSID.
        sid = ctypes.cast(info, ctypes.POINTER(ctypes.c_void_p))[0]
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
            raise ctypes.WinError(ctypes.get_last_error())
        inherit = 'OICI' if os.path.isdir(path) else ''
        sddl = f'D:P(A;{inherit};FA;;;{sid_text.value})(A;{inherit};FA;;;SY)'
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if create_file:
            # Apply the DACL at creation: no interval with inherited permissions.
            import msvcrt
            class SecurityAttributes(ctypes.Structure):
                _fields_ = [('length', wintypes.DWORD), ('descriptor', ctypes.c_void_p),
                            ('inherit_handle', wintypes.BOOL)]
            attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            kernel.CreateFileW.restype = wintypes.HANDLE
            handle = kernel.CreateFileW(str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except Exception:
                kernel.CloseHandle(handle)
                raise
        if not advapi.SetFileSecurityW(str(path), 0x80000004, descriptor):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)
        if sid_text:
            kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        if token:
            kernel.CloseHandle(token)

def ensure_private_directory(path):
    reject_links(path)
    os.makedirs(path, mode=0o700, exist_ok=True)
    protect_path(path)

def read_limited(path, limit):
    reject_links(path)
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f'Input must be a regular file no larger than {limit} bytes')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Input changed or exceeds size limit')
        data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Input exceeds size limit')
        return data


def safe_display(value: str) -> str:
    """Escape terminal controls without modifying saved/copied plaintext."""
    return ''.join(c if c.isprintable() or c in '\n\t' else '\\x%02x' % ord(c)
                   for c in value).replace('\r', '\\r')

# --- end of the File Secure Suite code ------------------------------------------


def open_folder(path: str):
    ensure_private_directory(path)
    QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(path)))


def write_atomic(path: str, data: bytes):
    """Same as File Secure Suite: an owner-only temporary file in the same folder,
    written and flushed to disk, then renamed into place. Links are refused."""
    path = os.path.abspath(path)
    reject_links(path)
    directory = os.path.dirname(path)
    ensure_private_directory(directory)
    candidate = os.path.join(directory, '.sl-' + secrets.token_hex(16) + '.tmp')
    try:
        fd = protect_path(candidate, create_file=True)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        reject_links(path)
        os.replace(candidate, path)
        candidate = None
    finally:
        if candidate:
            try:
                info = os.lstat(candidate)
                if stat.S_ISREG(info.st_mode):
                    os.unlink(candidate)
            except OSError:
                pass


STAMP_FORMAT = '%Y-%m-%d_%H-%M-%S'      # same as File Secure Suite: text_2026-11-28_15-30-00.txt


def timestamp() -> str:
    return datetime.datetime.now().strftime(STAMP_FORMAT)


def stamped_name(name: str, stamp: Optional[str] = None) -> str:
    """'notes.txt' -> 'notes_2026-11-28_15-30-00.txt'."""
    stem, ext = os.path.splitext(name)
    return f'{stem}_{stamp or timestamp()}{ext}'


def unique_path(directory: str, filename: str) -> str:
    base, ext = os.path.splitext(filename)
    candidate = os.path.join(directory, filename)
    n = 1
    while os.path.lexists(candidate):
        candidate = os.path.join(directory, f'{base} ({n}){ext}')
        n += 1
    return candidate


# ---------------------------------------------------------------------------
# Audit log (metadata only)
# ---------------------------------------------------------------------------

LOG_READ_LIMIT = 4 * 1024 * 1024

_LOG_REASONS = (   # failure details are logged as fixed categories, never as free text
    ('encrypted with keys', 'keys not supported'),
    ('attached files', 'not supported here'),
    ('private key', 'private key blocked'),
    ('announced', 'too many packets'),
    ('limit', 'too large'),
    ('too large', 'too large'),
    ('is empty', 'empty file'),
    ('only text files', 'unsupported file type'),
    ('links are not', 'link refused'),
    ('could not read', 'file read error'),
    ('wrong password', 'wrong password'),
    ('earlier sonarlink', 'older format'),
    ('fss2', 'older format'),
    ('microphone', 'microphone error'),
    ('speaker', 'audio output error'),
    ('incomplete', 'incomplete transfer'),
    ('integrity', 'integrity check failed'),
    ('damaged', 'damaged data'),
    ('header', 'unreadable header'),
    ('do not match', 'passwords do not match'),
    ('password', 'password problem'),
    ('programs and scripts', 'blocked file type'),
    ('cover', 'cover audio problem'),
    ('16-bit pcm', 'cover audio problem'),
    ('no hidden', 'no hidden content'),
)


def log_reason(message: str) -> str:
    """A fixed category for an error message: no paths, file names or other free text
    reach the audit log."""
    text = str(message).lower()
    for needle, reason in _LOG_REASONS:
        if needle in text:
            return reason
    return 'error'


def log_operation(operation: str, data_type: str, status: str,
                  fingerprint: str = '', detail: str = ''):
    """Privacy-minimised entry (no content, passwords, names or paths), written as in
    File Secure Suite: control characters escaped, links refused, owner-only file,
    flushed to disk."""
    try:
        ensure_private_directory(LOG_DIR)
        fields = [datetime.datetime.now().isoformat(timespec='seconds'),
                  operation, data_type, status, fingerprint, detail]
        line = ' | '.join(
            safe_display(str(v)).replace('\n', '\\n').replace('\t', '\\t')
                .replace('|', '\\|')[:200]
            for v in fields) + '\n'
        reject_links(LOG_FILE)
        try:
            fd = protect_path(LOG_FILE, create_file=True)
        except FileExistsError:
            protect_path(LOG_FILE)
            fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        pass  # logging is best-effort and never blocks an operation


def get_audit_log() -> str:
    try:
        data = read_limited(LOG_FILE, LOG_READ_LIMIT)
        return data.decode('utf-8', errors='replace') or 'No operations recorded yet.'
    except FileNotFoundError:
        return 'No operations recorded yet.'
    except (OSError, ValueError) as e:
        return f'Could not read the audit log. {e}'


# ---------------------------------------------------------------------------
# Errors and received files
# ---------------------------------------------------------------------------


class SonarError(Exception):
    """An error with a message meant for the user."""


def save_received(directory: str, name: str, data: bytes) -> tuple:
    """Save a received item at once: the sender's file name plus date and time, as in
    File Secure Suite ('notes_2026-11-28_15-30-00.txt'). Every reception is a
    new file, even with the same content, so nothing is ever overwritten; ' (1)',
    ' (2)'… if two arrive in the same second. Returns (path, False)."""
    ensure_private_directory(directory)
    path = unique_path(directory, stamped_name(name))
    write_atomic(path, data)
    return path, False


# ---------------------------------------------------------------------------
# Transfer protocol (SonarLink 3)
# ---------------------------------------------------------------------------
#
# Every transfer is a sequence of short ASCII frames, each sent as one ggwave
# message:
#   SL3|H|<type>|<count>|<sha256 of payload, 64 hex>   header
#   SL3|D|<index>|<base64 slice>                       data (index from 00)
#   SL3|E                                              end
# The header announces what is coming and how many data frames to expect;
# the index lets the receiver name exactly which frames were lost; the
# SHA-256 confirms the reassembled payload is identical to what was sent.

SAMPLE_RATE = 48000
INPUT_CHUNK = 4096
PROTOCOL_ID = 1           # ggwave audible, fast
VOLUME = 80
FRAME_GAP_SECONDS = 1.0   # silence between frames, lets the receiver reset
FRAME_TEXT_LIMIT = 120    # characters per ggwave message (ggwave maximum is 140)
DATA_PREFIX_LEN = len('SL3|D|00|')
DATA_CHARS = FRAME_TEXT_LIMIT - DATA_PREFIX_LEN
MAX_DATA_FRAMES = 55      # a 4 KB key file with a password: ~52 packets (~7 min)
TXT_MAX_BYTES = 1024      # text files: at most 1 KB of content
KEY_FILE_MAX_BYTES = 4096  # key files (.pem, .fss3pub, .fss3key) travel as ordinary files
SEND_EXTENSIONS = ('.txt', '.pem', '.fss3pub', '.fss3key', '.fss3')
FSS3_FILE_MAX_BYTES = 4500   # an .fss3 already encrypted with a password: carried as it is
NAME_MAX_BYTES = 60       # file name carried with a file
RECEIVE_FRAME_TIMEOUT = 30.0  # seconds without frames before a transfer is abandoned

TYPE_TEXT_FILE = 'TXT'    # name + NUL + content, not encrypted
TYPE_FSS3 = 'FS3'         # FSS3 password container (file), as File Secure Suite 3 writes it
KNOWN_TYPES = {TYPE_TEXT_FILE: 'a file that is not encrypted', TYPE_FSS3: 'an encrypted file'}
# Sent by SonarLink 3.3.5 and earlier (FSS2 and RSA keys): recognized only to explain.
LEGACY_TYPES = ('PUB', 'PRV', 'FS2')


def frame_limit(data_type: str) -> int:
    """Most data packets accepted for a transfer (the size is also limited at the source)."""
    return MAX_DATA_FRAMES


def build_frames(data_type: str, payload: bytes) -> list:
    encoded = base64.b64encode(payload).decode('ascii')
    slices = [encoded[i:i + DATA_CHARS] for i in range(0, len(encoded), DATA_CHARS)]
    if len(slices) > frame_limit(data_type):
        raise SonarError(
            f'This file is too large to be sent over sound. It needs {len(slices)} packets and '
            f'the limit is {frame_limit(data_type)}.')
    digest = hashlib.sha256(payload).hexdigest()
    frames = [f'SL3|H|{data_type}|{len(slices):02d}|{digest}']
    frames += [f'SL3|D|{i:02d}|{s}' for i, s in enumerate(slices)]
    frames.append('SL3|E')
    return frames


PARTIAL_KEEP_SECONDS = 30 * 60   # packets of an incomplete transfer are kept this long
PARTIAL_MAX = 5                   # at most this many incomplete transfers are kept


class TransferAssembler:
    """Rebuilds a transfer from received frames. Not tied to audio, so it can
    be tested by feeding text directly.

    Packets of an incomplete transfer are kept (by the SHA-256 in its header):
    when the sender transmits the same content again, the new packets fill in
    the missing ones, so each new attempt only needs the packets still missing."""

    def __init__(self):
        self.partials = {}   # digest -> {'type', 'count', 'parts', 'time'}
        self.reset()

    def reset(self):
        """Forget the transfer in progress (kept partial transfers stay)."""
        self.active = False
        self.data_type = ''
        self.count = 0
        self.digest = ''
        self.parts = {}
        self.resumed = 0
        self.last_frame_time = 0.0

    def received(self) -> int:
        return len(self.parts)

    def missing(self) -> list:
        return [i for i in range(self.count) if i not in self.parts]

    def _prune(self):
        now = time.monotonic()
        for d in [d for d, p in self.partials.items() if now - p['time'] > PARTIAL_KEEP_SECONDS]:
            del self.partials[d]
        while len(self.partials) > PARTIAL_MAX:
            del self.partials[min(self.partials, key=lambda d: self.partials[d]['time'])]

    def _keep_partial(self):
        if self.active and self.parts:
            self.partials[self.digest] = {'type': self.data_type, 'count': self.count,
                                          'parts': dict(self.parts), 'time': time.monotonic()}
            self._prune()

    def feed(self, text: str):
        """Return one event tuple:
        ('header', type, count, already_received) | ('data', received, count)
        | ('done', type, payload) | ('error', message) | ('ignored', text)"""
        text = text.strip()
        if text.startswith('SL3|H|'):
            parts = text.split('|')
            if len(parts) == 5 and parts[2] in LEGACY_TYPES:
                return ('error', 'This was sent by an earlier SonarLink with the FSS2 format or RSA keys. '
                                 'Ask the sender to update SonarLink.')
            if (len(parts) != 5 or parts[2] not in KNOWN_TYPES or not re.fullmatch(r'[0-9]{1,3}', parts[3])
                    or not re.fullmatch(r'[0-9a-f]{64}', parts[4])):
                return ('error', 'The header of the transmission is not readable. Ask the sender to send it again.')
            count = int(parts[3])
            if not 1 <= count <= frame_limit(parts[2]):
                return ('error', f'The sender announced {count} packets. The limit is '
                                 f'{frame_limit(parts[2])}.')
            self._keep_partial()          # a new header interrupts the previous transfer
            self.reset()
            self.active, self.data_type, self.count, self.digest = True, parts[2], count, parts[4]
            self._prune()
            kept = self.partials.pop(self.digest, None)
            if kept and kept['type'] == self.data_type and kept['count'] == count:
                self.parts = kept['parts']
                self.resumed = len(self.parts)
            self.last_frame_time = time.monotonic()
            return ('header', self.data_type, self.count, self.resumed)
        if text.startswith('SL3|D|'):
            if not self.active:
                return ('ignored', text)
            parts = text.split('|', 3)
            if len(parts) != 4 or not re.fullmatch(r'[0-9]{1,3}', parts[2]):
                return ('ignored', text)
            index = int(parts[2])
            if 0 <= index < self.count:
                self.parts[index] = parts[3]
            self.last_frame_time = time.monotonic()
            return ('data', self.received(), self.count)
        if text == 'SL3|E':
            if not self.active:
                return ('ignored', text)
            return self.finish()
        return ('ignored', text)

    def finish(self):
        missing = self.missing()
        if missing:
            numbers = ', '.join(str(i + 1) for i in missing)
            event = ('error', f'The transfer is incomplete. {len(missing)} of {self.count} packets are '
                              f'missing ({numbers}). The packets already received are kept for 30 '
                              'minutes. Ask the sender to send the same file again.')
            self._keep_partial()
            self.reset()
            return event
        try:
            payload = base64.b64decode(''.join(self.parts[i] for i in range(self.count)),
                                       validate=True)
        except ValueError:
            self.reset()
            return ('error', 'The received data is damaged. Ask the sender to send it again.')
        if hashlib.sha256(payload).hexdigest() != self.digest:
            # A damaged packet cannot be identified: nothing of this transfer is kept.
            self.reset()
            return ('error', 'The integrity check failed. Ask the sender to send the file again.')
        data_type = self.data_type
        self.reset()
        return ('done', data_type, payload)

    def timed_out(self) -> bool:
        return self.active and time.monotonic() - self.last_frame_time > RECEIVE_FRAME_TIMEOUT


# ---------------------------------------------------------------------------
# FSS3 containers, password mode (internal copy, byte-compatible with
# File Secure Suite 3 and FSS3 Mobile: same code as fss_core 2.1.1)
# ---------------------------------------------------------------------------
#
# Argon2id -> HKDF-SHA-256 -> AES-256-GCM. Byte layout (big-endian); every
# byte before the ciphertext is AES-GCM associated data:
#   magic "FSS3" (4) | version 0x01 (1) | mode 0x01 password (1) |
#   suite 0x01 (1) | content type (1) | password kind (1) |
#   Argon2id memory KiB (4) | passes (1) | lanes (1) | salt (16) |
#   check value (16) | nonce (12) | AES-256-GCM ciphertext + tag (16)
# Content types used here: 0x01 text (UTF-8), 0x02 file (name | 0x00 | bytes).
# Containers made with keys (File Secure Suite) or holding a key or a message
# with attachments are recognized and sent to File Secure Suite.

import struct
import math
import hmac
import unicodedata
from dataclasses import dataclass, field as _dc_field
from typing import List, Tuple
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FSS3_MAGIC = b"FSS3"
FSS3_FORMAT_VERSION = 1
MODE_PASSWORD = 0x01
MODE_KEYS = 0x02
SUITE_PASSWORD_V1 = 0x01
SUITE_KEYS_V1 = 0x02
_SUITE_FOR_MODE = {MODE_PASSWORD: SUITE_PASSWORD_V1, MODE_KEYS: SUITE_KEYS_V1}

CONTENT_TEXT = 0x01
CONTENT_FILE = 0x02
CONTENT_PRIVATE_KEY = 0x03
CONTENT_PUBLIC_KEY = 0x04
CONTENT_MESSAGE = 0x05
_CONTENT_TYPES = (CONTENT_TEXT, CONTENT_FILE, CONTENT_PRIVATE_KEY, CONTENT_PUBLIC_KEY,
                  CONTENT_MESSAGE)
_APP_CONTENT_TYPES = (CONTENT_TEXT, CONTENT_FILE)   # what this application opens

PASSWORD_FREE = 0x01        # used exactly as typed (after Unicode NFC)
PASSWORD_PASSPHRASE = 0x02  # generated passphrase: case/space tolerant
_PASSWORD_KINDS = (PASSWORD_FREE, PASSWORD_PASSPHRASE)

ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PASSES = 3
ARGON2_LANES = 4
ARGON2_MEMORY_RANGE = (19 * 1024, 128 * 1024)
ARGON2_PASSES_RANGE = (2, 6)
ARGON2_LANES_RANGE = (1, 4)

SALT_SIZE = 16
CHECK_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
PASSPHRASE_WORDS = 6
PASSPHRASE_SEPARATOR = "-"
GENERATED_CHARACTERS_LENGTH = 12
_PRINTABLE_ASCII = "".join(chr(c) for c in range(33, 127))  # 94 symbols
GENERATED_CHARACTERS_BITS = round(GENERATED_CHARACTERS_LENGTH * math.log2(len(_PRINTABLE_ASCII)), 1)
WEAK_BELOW_BITS = 50
STRONG_FROM_BITS = 70

FSS3_MAX_TEXT_SIZE = 1024 * 1024
FSS3_MAX_FILE_SIZE = 1024 * 1024 * 1024
FSS3_MAX_FILE_NAME_BYTES = 255

_COMMON = struct.Struct(">4sBBBB")        # magic, version, mode, suite, content type
_PASSWORD_BLOCK = struct.Struct(">BIBB")  # kind, memory KiB, passes, lanes
HEADER_SIZE_PASSWORD = _COMMON.size + _PASSWORD_BLOCK.size + SALT_SIZE + CHECK_SIZE + NONCE_SIZE
FSS3_OVERHEAD = HEADER_SIZE_PASSWORD + TAG_SIZE   # 75 bytes around the content
_MAX_PLAINTEXT = {
    CONTENT_TEXT: FSS3_MAX_TEXT_SIZE,
    CONTENT_FILE: FSS3_MAX_FILE_SIZE + FSS3_MAX_FILE_NAME_BYTES + 1,
}
MAX_FSS3_CONTAINER = HEADER_SIZE_PASSWORD + max(_MAX_PLAINTEXT.values()) + TAG_SIZE


class FSS3Error(SonarError):
    """Base class of every FSS3 error. Messages are safe to show to the user."""


class UnsupportedFormatError(FSS3Error):
    """Not an FSS3 container, or a version, mode or parameter not accepted here."""


class PasswordPolicyError(FSS3Error):
    """The password breaks the 12-128 characters rule."""


class WrongSecretError(FSS3Error):
    """The password does not open this container."""


class DamagedDataError(FSS3Error):
    """Right password, but the content is damaged or has been altered."""


# ---------------------------------------------------------------------------
# Word list: EFF large word list (Joseph Bonneau, EFF, 2016; CC BY 3.0 US,
# https://www.eff.org/dice) without the four hyphenated words drop-down,
# felt-tip, t-shirt, yo-yo. 7772 words.
# ---------------------------------------------------------------------------
_WORDLIST_TEXT = """\
abacus abdomen abdominal abide abiding ability ablaze able abnormal abrasion
abrasive abreast abridge abroad abruptly absence absentee absently absinthe
absolute absolve abstain abstract absurd accent acclaim acclimate accompany
account accuracy accurate accustom acetone achiness aching acid acorn
acquaint acquire acre acrobat acronym acting action activate activator
active activism activist activity actress acts acutely acuteness aeration
aerobics aerosol aerospace afar affair affected affecting affection
affidavit affiliate affirm affix afflicted affluent afford affront aflame
afloat aflutter afoot afraid afterglow afterlife aftermath aftermost
afternoon aged ageless agency agenda agent aggregate aghast agile agility
aging agnostic agonize agonizing agony agreeable agreeably agreed agreeing
agreement aground ahead ahoy aide aids aim ajar alabaster alarm albatross
album alfalfa algebra algorithm alias alibi alienable alienate aliens alike
alive alkaline alkalize almanac almighty almost aloe aloft aloha alone
alongside aloof alphabet alright although altitude alto aluminum alumni
always amaretto amaze amazingly amber ambiance ambiguity ambiguous ambition
ambitious ambulance ambush amendable amendment amends amenity amiable
amicably amid amigo amino amiss ammonia ammonium amnesty amniotic among
amount amperage ample amplifier amplify amply amuck amulet amusable amused
amusement amuser amusing anaconda anaerobic anagram anatomist anatomy anchor
anchovy ancient android anemia anemic aneurism anew angelfish angelic anger
angled angler angles angling angrily angriness anguished angular animal
animate animating animation animator anime animosity ankle annex annotate
announcer annoying annually annuity anointer another answering antacid
antarctic anteater antelope antennae anthem anthill anthology antibody
antics antidote antihero antiquely antiques antiquity antirust antitoxic
antitrust antiviral antivirus antler antonym antsy anvil anybody anyhow
anymore anyone anyplace anything anytime anyway anywhere aorta apache
apostle appealing appear appease appeasing appendage appendix appetite
appetizer applaud applause apple appliance applicant applied apply appointee
appraisal appraiser apprehend approach approval approve apricot april apron
aptitude aptly aqua aqueduct arbitrary arbitrate ardently area arena
arguable arguably argue arise armadillo armband armchair armed armful
armhole arming armless armoire armored armory armrest army aroma arose
around arousal arrange array arrest arrival arrive arrogance arrogant arson
art ascend ascension ascent ascertain ashamed ashen ashes ashy aside askew
asleep asparagus aspect aspirate aspire aspirin astonish astound astride
astrology astronaut astronomy astute atlantic atlas atom atonable atop
atrium atrocious atrophy attach attain attempt attendant attendee attention
attentive attest attic attire attitude attractor attribute atypical auction
audacious audacity audible audibly audience audio audition augmented august
authentic author autism autistic autograph automaker automated automatic
autopilot available avalanche avatar avenge avenging avenue average aversion
avert aviation aviator avid avoid await awaken award aware awhile awkward
awning awoke awry axis babble babbling babied baboon backache backboard
backboned backdrop backed backer backfield backfire backhand backing
backlands backlash backless backlight backlit backlog backpack backpedal
backrest backroom backshift backside backslid backspace backspin backstab
backstage backtalk backtrack backup backward backwash backwater backyard
bacon bacteria bacterium badass badge badland badly badness baffle baffling
bagel bagful baggage bagged baggie bagginess bagging baggy bagpipe baguette
baked bakery bakeshop baking balance balancing balcony balmy balsamic bamboo
banana banish banister banjo bankable bankbook banked banker banking
banknote bankroll banner bannister banshee banter barbecue barbed barbell
barber barcode barge bargraph barista baritone barley barmaid barman barn
barometer barrack barracuda barrel barrette barricade barrier barstool
bartender barterer bash basically basics basil basin basis basket batboy
batch bath baton bats battalion battered battering battery batting battle
bauble bazooka blabber bladder blade blah blame blaming blanching blandness
blank blaspheme blasphemy blast blatancy blatantly blazer blazing bleach
bleak bleep blemish blend bless blighted blimp bling blinked blinker
blinking blinks blip blissful blitz blizzard bloated bloating blob blog
bloomers blooming blooper blot blouse blubber bluff bluish blunderer blunt
blurb blurred blurry blurt blush blustery boaster boastful boasting boat
bobbed bobbing bobble bobcat bobsled bobtail bodacious body bogged boggle
bogus boil bok bolster bolt bonanza bonded bonding bondless boned bonehead
boneless bonelike boney bonfire bonnet bonsai bonus bony boogeyman boogieman
book boondocks booted booth bootie booting bootlace bootleg boots boozy
borax boring borough borrower borrowing boss botanical botanist botany botch
both bottle bottling bottom bounce bouncing bouncy bounding boundless
bountiful bovine boxcar boxer boxing boxlike boxy breach breath breeches
breeching breeder breeding breeze breezy brethren brewery brewing briar
bribe brick bride bridged brigade bright brilliant brim bring brink brisket
briskly briskness bristle brittle broadband broadcast broaden broadly
broadness broadside broadways broiler broiling broken broker bronchial
bronco bronze bronzing brook broom brought browbeat brownnose browse
browsing bruising brunch brunette brunt brush brussels brute brutishly
bubble bubbling bubbly buccaneer bucked bucket buckle buckshot buckskin
bucktooth buckwheat buddhism buddhist budding buddy budget buffalo buffed
buffer buffing buffoon buggy bulb bulge bulginess bulgur bulk bulldog
bulldozer bullfight bullfrog bullhorn bullion bullish bullpen bullring
bullseye bullwhip bully bunch bundle bungee bunion bunkbed bunkhouse
bunkmate bunny bunt busboy bush busily busload bust busybody buzz cabana
cabbage cabbie cabdriver cable caboose cache cackle cacti cactus caddie
caddy cadet cadillac cadmium cage cahoots cake calamari calamity calcium
calculate calculus caliber calibrate calm caloric calorie calzone camcorder
cameo camera camisole camper campfire camping campsite campus canal canary
cancel candied candle candy cane canine canister cannabis canned canning
cannon cannot canola canon canopener canopy canteen canyon capable capably
capacity cape capillary capital capitol capped capricorn capsize capsule
caption captivate captive captivity capture caramel carat caravan carbon
cardboard carded cardiac cardigan cardinal cardstock carefully caregiver
careless caress caretaker cargo caring carless carload carmaker carnage
carnation carnival carnivore carol carpenter carpentry carpool carport
carried carrot carrousel carry cartel cartload carton cartoon cartridge
cartwheel carve carving carwash cascade case cash casing casino casket
cassette casually casualty catacomb catalog catalyst catalyze catapult
cataract catatonic catcall catchable catcher catching catchy caterer
catering catfight catfish cathedral cathouse catlike catnap catnip catsup
cattail cattishly cattle catty catwalk caucasian caucus causal causation
cause causing cauterize caution cautious cavalier cavalry caviar cavity
cedar celery celestial celibacy celibate celtic cement census ceramics
ceremony certainly certainty certified certify cesarean cesspool chafe
chaffing chain chair chalice challenge chamber chamomile champion chance
change channel chant chaos chaperone chaplain chapped chaps chapter
character charbroil charcoal charger charging chariot charity charm charred
charter charting chase chasing chaste chastise chastity chatroom chatter
chatting chatty cheating cheddar cheek cheer cheese cheesy chef chemicals
chemist chemo cherisher cherub chess chest chevron chevy chewable chewer
chewing chewy chief chihuahua childcare childhood childish childless
childlike chili chill chimp chip chirping chirpy chitchat chivalry chive
chloride chlorine choice chokehold choking chomp chooser choosing choosy
chop chosen chowder chowtime chrome chubby chuck chug chummy chump chunk
churn chute cider cilantro cinch cinema cinnamon circle circling circular
circulate circus citable citadel citation citizen citric citrus city civic
civil clad claim clambake clammy clamor clamp clamshell clang clanking
clapped clapper clapping clarify clarinet clarity clash clasp class clatter
clause clavicle claw clay clean clear cleat cleaver cleft clench clergyman
clerical clerk clever clicker client climate climatic cling clinic clinking
clip clique cloak clobber clock clone cloning closable closure clothes
clothing cloud clover clubbed clubbing clubhouse clump clumsily clumsy
clunky clustered clutch clutter coach coagulant coastal coaster coasting
coastland coastline coat coauthor cobalt cobbler cobweb cocoa coconut cod
coeditor coerce coexist coffee cofounder cognition cognitive cogwheel
coherence coherent cohesive coil coke cola cold coleslaw coliseum collage
collapse collar collected collector collide collie collision colonial
colonist colonize colony colossal colt coma come comfort comfy comic coming
comma commence commend comment commerce commode commodity commodore common
commotion commute commuting compacted compacter compactly compactor
companion company compare compel compile comply component composed composer
composite compost composure compound compress comprised computer computing
comrade concave conceal conceded concept concerned concert conch concierge
concise conclude concrete concur condense condiment condition condone
conducive conductor conduit cone confess confetti confidant confident
confider confiding configure confined confining confirm conflict conform
confound confront confused confusing confusion congenial congested congrats
congress conical conjoined conjure conjuror connected connector consensus
consent console consoling consonant constable constant constrain constrict
construct consult consumer consuming contact container contempt contend
contented contently contents contest context contort contour contrite
control contusion convene convent copartner cope copied copier copilot
coping copious copper copy coral cork cornball cornbread corncob cornea
corned corner cornfield cornflake cornhusk cornmeal cornstalk corny coronary
coroner corporal corporate corral correct corridor corrode corroding
corrosive corsage corset cortex cosigner cosmetics cosmic cosmos cosponsor
cost cottage cotton couch cough could countable countdown counting countless
country county courier covenant cover coveted coveting coyness cozily
coziness cozy crabbing crabgrass crablike crabmeat cradle cradling crafter
craftily craftsman craftwork crafty cramp cranberry crane cranial cranium
crank crate crave craving crawfish crawlers crawling crayfish crayon crazed
crazily craziness crazy creamed creamer creamlike crease creasing creatable
create creation creative creature credible credibly credit creed creme
creole crepe crept crescent crested cresting crestless crevice crewless
crewman crewmate crib cricket cried crier crimp crimson cringe cringing
crinkle crinkly crisped crisping crisply crispness crispy criteria critter
croak crock crook croon crop cross crouch crouton crowbar crowd crown
crucial crudely crudeness cruelly cruelness cruelty crumb crummiest crummy
crumpet crumpled cruncher crunching crunchy crusader crushable crushed
crusher crushing crust crux crying cryptic crystal cubbyhole cube cubical
cubicle cucumber cuddle cuddly cufflink culinary culminate culpable culprit
cultivate cultural culture cupbearer cupcake cupid cupped cupping curable
curator curdle cure curfew curing curled curler curliness curling curly
curry curse cursive cursor curtain curtly curtsy curvature curve curvy cushy
cusp cussed custard custodian custody customary customer customize customs
cut cycle cyclic cycling cyclist cylinder cymbal cytoplasm cytoplast dab dad
daffodil dagger daily daintily dainty dairy daisy dallying dance dancing
dandelion dander dandruff dandy danger dangle dangling daredevil dares
daringly darkened darkening darkish darkness darkroom darling darn dart
darwinism dash dastardly data datebook dating daughter daunting dawdler dawn
daybed daybreak daycare daydream daylight daylong dayroom daytime dazzler
dazzling deacon deafening deafness dealer dealing dealmaker dealt dean
debatable debate debating debit debrief debtless debtor debug debunk decade
decaf decal decathlon decay deceased deceit deceiver deceiving december
decency decent deception deceptive decibel decidable decimal decimeter
decipher deck declared decline decode decompose decorated decorator decoy
decrease decree dedicate dedicator deduce deduct deed deem deepen deeply
deepness deface defacing defame default defeat defection defective defendant
defender defense defensive deferral deferred defiance defiant defile
defiling define definite deflate deflation deflator deflected deflector
defog deforest defraud defrost deftly defuse defy degraded degrading
degrease degree dehydrate deity dejected delay delegate delegator delete
deletion delicacy delicate delicious delighted delirious delirium deliverer
delivery delouse delta deluge delusion deluxe demanding demeaning demeanor
demise democracy democrat demote demotion demystify denatured deniable
denial denim denote dense density dental dentist denture deny deodorant
deodorize departed departure depict deplete depletion deplored deploy deport
depose depraved depravity deprecate depress deprive depth deputize deputy
derail deranged derby derived desecrate deserve deserving designate designed
designer designing deskbound desktop deskwork desolate despair despise
despite destiny destitute destruct detached detail detection detective
detector detention detergent detest detonate detonator detoxify detract
deuce devalue deviancy deviant deviate deviation deviator device devious
devotedly devotee devotion devourer devouring devoutly dexterity dexterous
diabetes diabetic diabolic diagnoses diagnosis diagram dial diameter diaper
diaphragm diary dice dicing dictate dictation dictator difficult diffused
diffuser diffusion diffusive dig dilation diligence diligent dill dilute
dime diminish dimly dimmed dimmer dimness dimple diner dingbat dinghy
dinginess dingo dingy dining dinner diocese dioxide diploma dipped dipper
dipping directed direction directive directly directory direness dirtiness
disabled disagree disallow disarm disarray disaster disband disbelief
disburse discard discern discharge disclose discolor discount discourse
discover discuss disdain disengage disfigure disgrace dish disinfect disjoin
disk dislike disliking dislocate dislodge disloyal dismantle dismay dismiss
dismount disobey disorder disown disparate disparity dispatch dispense
dispersal dispersed disperser displace display displease disposal dispose
disprove dispute disregard disrupt dissuade distance distant distaste
distill distinct distort distract distress district distrust ditch ditto
ditzy dividable divided dividend dividers dividing divinely diving divinity
divisible divisibly division divisive divorcee dizziness dizzy doable docile
dock doctrine document dodge dodgy doily doing dole dollar dollhouse dollop
dolly dolphin domain domelike domestic dominion dominoes donated donation
donator donor donut doodle doorbell doorframe doorknob doorman doormat
doornail doorpost doorstep doorstop doorway doozy dork dormitory dorsal
dosage dose dotted doubling douche dove down dowry doze drab dragging
dragonfly dragonish dragster drainable drainage drained drainer drainpipe
dramatic dramatize drank drapery drastic draw dreaded dreadful dreadlock
dreamboat dreamily dreamland dreamless dreamlike dreamt dreamy drearily
dreary drench dress drew dribble dried drier drift driller drilling
drinkable drinking dripping drippy drivable driven driver driveway driving
drizzle drizzly drone drool droop dropbox dropkick droplet dropout dropper
drove drown drowsily drudge drum dry dubbed dubiously duchess duckbill
ducking duckling ducktail ducky duct dude duffel dugout duh duke duller
dullness duly dumping dumpling dumpster duo dupe duplex duplicate duplicity
durable durably duration duress during dusk dust dutiful duty duvet dwarf
dweeb dwelled dweller dwelling dwindle dwindling dynamic dynamite dynasty
dyslexia dyslexic each eagle earache eardrum earflap earful earlobe early
earmark earmuff earphone earpiece earplugs earring earshot earthen earthlike
earthling earthly earthworm earthy earwig easeful easel easiest easily
easiness easing eastbound eastcoast easter eastward eatable eaten eatery
eating eats ebay ebony ebook ecard eccentric echo eclair eclipse ecologist
ecology economic economist economy ecosphere ecosystem edge edginess edging
edgy edition editor educated education educator eel effective effects
efficient effort eggbeater egging eggnog eggplant eggshell egomaniac egotism
egotistic either eject elaborate elastic elated elbow eldercare elderly
eldest electable election elective elephant elevate elevating elevation
elevator eleven elf eligible eligibly eliminate elite elitism elixir elk
ellipse elliptic elm elongated elope eloquence eloquent elsewhere elude
elusive elves email embargo embark embassy embattled embellish ember
embezzle emblaze emblem embody embolism emboss embroider emcee emerald
emergency emission emit emote emoticon emotion empathic empathy emperor
emphases emphasis emphasize emphatic empirical employed employee employer
emporium empower emptier emptiness empty emu enable enactment enamel
enchanted enchilada encircle enclose enclosure encode encore encounter
encourage encroach encrust encrypt endanger endeared endearing ended ending
endless endnote endocrine endorphin endorse endowment endpoint endurable
endurance enduring energetic energize energy enforced enforcer engaged
engaging engine engorge engraved engraver engraving engross engulf enhance
enigmatic enjoyable enjoyably enjoyer enjoying enjoyment enlarged enlarging
enlighten enlisted enquirer enrage enrich enroll enslave ensnare ensure
entail entangled entering entertain enticing entire entitle entity entomb
entourage entrap entree entrench entrust entryway entwine enunciate envelope
enviable enviably envious envision envoy envy enzyme epic epidemic epidermal
epidermis epidural epilepsy epileptic epilogue epiphany episode equal equate
equation equator equinox equipment equity equivocal eradicate erasable
erased eraser erasure ergonomic errand errant erratic error erupt escalate
escalator escapable escapade escapist escargot eskimo esophagus espionage
espresso esquire essay essence essential establish estate esteemed estimate
estimator estranged estrogen etching eternal eternity ethanol ether
ethically ethics euphemism evacuate evacuee evade evaluate evaluator
evaporate evasion evasive even everglade evergreen everybody everyday
everyone evict evidence evident evil evoke evolution evolve exact exalted
example excavate excavator exceeding exception excess exchange excitable
exciting exclaim exclude excluding exclusion exclusive excretion excretory
excursion excusable excusably excuse exemplary exemplify exemption exerciser
exert exes exfoliate exhale exhaust exhume exile existing exit exodus
exonerate exorcism exorcist expand expanse expansion expansive expectant
expedited expediter expel expend expenses expensive expert expire expiring
explain expletive explicit explode exploit explore exploring exponent
exporter exposable expose exposure express expulsion exquisite extended
extending extent extenuate exterior external extinct extortion extradite
extras extrovert extrude extruding exuberant fable fabric fabulous facebook
facecloth facedown faceless facelift faceplate faceted facial facility
facing facsimile faction factoid factor factsheet factual faculty fade
fading failing falcon fall false falsify fame familiar family famine
famished fanatic fancied fanciness fancy fanfare fang fanning fantasize
fantastic fantasy fascism fastball faster fasting fastness faucet favorable
favorably favored favoring favorite fax feast federal fedora feeble feed
feel feisty feline feminine feminism feminist feminize femur fence fencing
fender ferment fernlike ferocious ferocity ferret ferris ferry fervor fester
festival festive festivity fetal fetch fever fiber fiction fiddle fiddling
fidelity fidgeting fidgety fifteen fifth fiftieth fifty figment figure
figurine filing filled filler filling film filter filth filtrate finale
finalist finalize finally finance financial finch fineness finer finicky
finished finisher finishing finite finless finlike fiscally fit five flaccid
flagman flagpole flagship flagstick flagstone flail flakily flaky flame
flammable flanked flanking flannels flap flaring flashback flashbulb
flashcard flashily flashing flashy flask flatbed flatfoot flatly flatness
flatten flattered flatterer flattery flattop flatware flatworm flavored
flavorful flavoring flaxseed fled fleshed fleshy flick flier flight flinch
fling flint flip flirt float flock flogging flop floral florist floss
flounder flyable flyaway flyer flying flyover flypaper foam foe fog foil
folic folk follicle follow fondling fondly fondness fondue font food fool
footage football footbath footboard footer footgear foothill foothold
footing footless footman footnote footpad footpath footprint footrest
footsie footsore footwear footwork fossil foster founder founding fountain
fox foyer fraction fracture fragile fragility fragment fragrance fragrant
frail frame framing frantic fraternal frayed fraying frays freckled freckles
freebase freebee freebie freedom freefall freehand freeing freeload freely
freemason freeness freestyle freeware freeway freewill freezable freezing
freight french frenzied frenzy frequency frequent fresh fretful fretted
friction friday fridge fried friend frighten frightful frigidity frigidly
frill fringe frisbee frisk fritter frivolous frolic from front frostbite
frosted frostily frosting frostlike frosty froth frown frozen fructose
frugality frugally fruit frustrate frying gab gaffe gag gainfully gaining
gains gala gallantly galleria gallery galley gallon gallows gallstone galore
galvanize gambling game gaming gamma gander gangly gangrene gangway gap
garage garbage garden gargle garland garlic garment garnet garnish garter
gas gatherer gathering gating gauging gauntlet gauze gave gawk gazing gear
gecko geek geiger gem gender generic generous genetics genre gentile
gentleman gently gents geography geologic geologist geology geometric
geometry geranium gerbil geriatric germicide germinate germless germproof
gestate gestation gesture getaway getting getup giant gibberish giblet
giddily giddiness giddy gift gigabyte gigahertz gigantic giggle giggling
giggly gigolo gilled gills gimmick girdle giveaway given giver giving gizmo
gizzard glacial glacier glade gladiator gladly glamorous glamour glance
glancing glandular glare glaring glass glaucoma glazing gleaming gleeful
glider gliding glimmer glimpse glisten glitch glitter glitzy gloater
gloating gloomily gloomy glorified glorifier glorify glorious glory gloss
glove glowing glowworm glucose glue gluten glutinous glutton gnarly gnat
goal goatskin goes goggles going goldfish goldmine goldsmith golf goliath
gonad gondola gone gong good gooey goofball goofiness goofy google goon
gopher gore gorged gorgeous gory gosling gossip gothic gotten gout gown grab
graceful graceless gracious gradation graded grader gradient grading
gradually graduate graffiti grafted grafting grain granddad grandkid grandly
grandma grandpa grandson granite granny granola grant granular grape graph
grapple grappling grasp grass gratified gratify grating gratitude gratuity
gravel graveness graves graveyard gravitate gravity gravy gray grazing
greasily greedily greedless greedy green greeter greeting grew greyhound
grid grief grievance grieving grievous grill grimace grimacing grime
griminess grimy grinch grinning grip gristle grit groggily groggy groin
groom groove grooving groovy grope ground grouped grout grove grower growing
growl grub grudge grudging grueling gruffly grumble grumbling grumbly
grumpily grunge grunt guacamole guidable guidance guide guiding guileless
guise gulf gullible gully gulp gumball gumdrop gumminess gumming gummy
gurgle gurgling guru gush gusto gusty gutless guts gutter guy guzzler
gyration habitable habitant habitat habitual hacked hacker hacking hacksaw
had haggler haiku half halogen halt halved halves hamburger hamlet hammock
hamper hamster hamstring handbag handball handbook handbrake handcart
handclap handclasp handcraft handcuff handed handful handgrip handgun
handheld handiness handiwork handlebar handled handler handling handmade
handoff handpick handprint handrail handsaw handset handsfree handshake
handstand handwash handwork handwoven handwrite handyman hangnail hangout
hangover hangup hankering hankie hanky haphazard happening happier happiest
happily happiness happy harbor hardcopy hardcore hardcover harddisk hardened
hardener hardening hardhat hardhead hardiness hardly hardness hardship
hardware hardwired hardwood hardy harmful harmless harmonica harmonics
harmonize harmony harness harpist harsh harvest hash hassle haste hastily
hastiness hasty hatbox hatchback hatchery hatchet hatching hatchling hate
hatless hatred haunt haven hazard hazelnut hazily haziness hazing hazy
headache headband headboard headcount headdress headed header headfirst
headgear heading headlamp headless headlock headphone headpiece headrest
headroom headscarf headset headsman headstand headstone headway headwear
heap heat heave heavily heaviness heaving hedge hedging heftiness hefty
helium helmet helper helpful helping helpless helpline hemlock hemstitch
hence henchman henna herald herbal herbicide herbs heritage hermit heroics
heroism herring herself hertz hesitancy hesitant hesitate hexagon hexagram
hubcap huddle huddling huff hug hula hulk hull human humble humbling humbly
humid humiliate humility humming hummus humongous humorist humorless
humorous humpback humped humvee hunchback hundredth hunger hungrily hungry
hunk hunter hunting huntress huntsman hurdle hurled hurler hurling hurray
hurricane hurried hurry hurt husband hush husked huskiness hut hybrid
hydrant hydrated hydration hydrogen hydroxide hyperlink hypertext hyphen
hypnoses hypnosis hypnotic hypnotism hypnotist hypnotize hypocrisy hypocrite
ibuprofen ice iciness icing icky icon icy idealism idealist idealize ideally
idealness identical identify identity ideology idiocy idiom idly igloo
ignition ignore iguana illicitly illusion illusive image imaginary imagines
imaging imbecile imitate imitation immature immerse immersion imminent
immobile immodest immorally immortal immovable immovably immunity immunize
impaired impale impart impatient impeach impeding impending imperfect
imperial impish implant implement implicate implicit implode implosion
implosive imply impolite important importer impose imposing impotence
impotency impotent impound imprecise imprint imprison impromptu improper
improve improving improvise imprudent impulse impulsive impure impurity
iodine iodize ion ipad iphone ipod irate irk iron irregular irrigate
irritable irritably irritant irritate islamic islamist isolated isolating
isolation isotope issue issuing italicize italics item itinerary itunes
ivory ivy jab jackal jacket jackknife jackpot jailbird jailbreak jailer
jailhouse jalapeno jam janitor january jargon jarring jasmine jaundice jaunt
java jawed jawless jawline jaws jaybird jaywalker jazz jeep jeeringly
jellied jelly jersey jester jet jiffy jigsaw jimmy jingle jingling jinx
jitters jittery job jockey jockstrap jogger jogging john joining jokester
jokingly jolliness jolly jolt jot jovial joyfully joylessly joyous joyride
joystick jubilance jubilant judge judgingly judicial judiciary judo juggle
juggling jugular juice juiciness juicy jujitsu jukebox july jumble jumbo
jump junction juncture june junior juniper junkie junkman junkyard jurist
juror jury justice justifier justify justly justness juvenile kabob kangaroo
karaoke karate karma kebab keenly keenness keep keg kelp kennel kept
kerchief kerosene kettle kick kiln kilobyte kilogram kilometer kilowatt kilt
kimono kindle kindling kindly kindness kindred kinetic kinfolk king kinship
kinsman kinswoman kissable kisser kissing kitchen kite kitten kitty kiwi
kleenex knapsack knee knelt knickers knoll koala kooky kosher krypton kudos
kung labored laborer laboring laborious labrador ladder ladies ladle ladybug
ladylike lagged lagging lagoon lair lake lance landed landfall landfill
landing landlady landless landline landlord landmark landmass landmine
landowner landscape landside landslide language lankiness lanky lantern
lapdog lapel lapped lapping laptop lard large lark lash lasso last latch
late lather latitude latrine latter latticed launch launder laundry laurel
lavender lavish laxative lazily laziness lazy lecturer left legacy legal
legend legged leggings legible legibly legislate lego legroom legume
legwarmer legwork lemon lend length lens lent leotard lesser letdown
lethargic lethargy letter lettuce level leverage levers levitate levitator
liability liable liberty librarian library licking licorice lid life lifter
lifting liftoff ligament likely likeness likewise liking lilac lilly lily
limb limeade limelight limes limit limping limpness line lingo linguini
linguist lining linked linoleum linseed lint lion lip liquefy liqueur liquid
lisp list litigate litigator litmus litter little livable lived lively liver
livestock lividly living lizard lubricant lubricate lucid luckily luckiness
luckless lucrative ludicrous lugged lukewarm lullaby lumber luminance
luminous lumpiness lumping lumpish lunacy lunar lunchbox luncheon lunchroom
lunchtime lung lurch lure luridness lurk lushly lushness luster lustfully
lustily lustiness lustrous lusty luxurious luxury lying lyrically lyricism
lyricist lyrics macarena macaroni macaw mace machine machinist magazine
magenta maggot magical magician magma magnesium magnetic magnetism magnetize
magnifier magnify magnitude magnolia mahogany maimed majestic majesty
majorette majority makeover maker makeshift making malformed malt mama
mammal mammary mammogram manager managing manatee mandarin mandate mandatory
mandolin manger mangle mango mangy manhandle manhole manhood manhunt
manicotti manicure manifesto manila mankind manlike manliness manly manmade
manned mannish manor manpower mantis mantra manual many map marathon
marauding marbled marbles marbling march mardi margarine margarita margin
marigold marina marine marital maritime marlin marmalade maroon married
marrow marry marshland marshy marsupial marvelous marxism mascot masculine
mashed mashing massager masses massive mastiff matador matchbook matchbox
matcher matching matchless material maternal maternity math mating matriarch
matrimony matrix matron matted matter maturely maturing maturity mauve
maverick maximize maximum maybe mayday mayflower moaner moaning mobile
mobility mobilize mobster mocha mocker mockup modified modify modular
modulator module moisten moistness moisture molar molasses mold molecular
molecule molehill mollusk mom monastery monday monetary monetize moneybags
moneyless moneywise mongoose mongrel monitor monkhood monogamy monogram
monologue monopoly monorail monotone monotype monoxide monsieur monsoon
monstrous monthly monument moocher moodiness moody mooing moonbeam mooned
moonlight moonlike moonlit moonrise moonscape moonshine moonstone moonwalk
mop morale morality morally morbidity morbidly morphine morphing morse
mortality mortally mortician mortified mortify mortuary mosaic mossy most
mothball mothproof motion motivate motivator motive motocross motor motto
mountable mountain mounted mounting mourner mournful mouse mousiness
moustache mousy mouth movable move movie moving mower mowing much muck mud
mug mulberry mulch mule mulled mullets multiple multiply multitask multitude
mumble mumbling mumbo mummified mummify mummy mumps munchkin mundane
municipal muppet mural murkiness murky murmuring muscular museum mushily
mushiness mushroom mushy music musket muskiness musky mustang mustard muster
mustiness musty mutable mutate mutation mute mutilated mutilator mutiny mutt
mutual muzzle myself myspace mystified mystify myth nacho nag nail name
naming nanny nanometer nape napkin napped napping nappy narrow nastily
nastiness national native nativity natural nature naturist nautical navigate
navigator navy nearby nearest nearly nearness neatly neatness nebula
nebulizer nectar negate negation negative neglector negligee negligent
negotiate nemeses nemesis neon nephew nerd nervous nervy nest net neurology
neuron neurosis neurotic neuter neutron never next nibble nickname nicotine
niece nifty nimble nimbly nineteen ninetieth ninja nintendo ninth nuclear
nuclei nucleus nugget nullify number numbing numbly numbness numeral
numerate numerator numeric numerous nuptials nursery nursing nurture nutcase
nutlike nutmeg nutrient nutshell nuttiness nutty nuzzle nylon oaf oak oasis
oat obedience obedient obituary object obligate obliged oblivion oblivious
oblong obnoxious oboe obscure obscurity observant observer observing
obsessed obsession obsessive obsolete obstacle obstinate obstruct obtain
obtrusive obtuse obvious occultist occupancy occupant occupier occupy ocean
ocelot octagon octane october octopus ogle oil oink ointment okay old olive
olympics omega omen ominous omission omit omnivore onboard oncoming ongoing
onion online onlooker only onscreen onset onshore onslaught onstage onto
onward onyx oops ooze oozy opacity opal open operable operate operating
operation operative operator opium opossum opponent oppose opposing opposite
oppressed oppressor opt opulently osmosis other otter ouch ought ounce
outage outback outbid outboard outbound outbreak outburst outcast outclass
outcome outdated outdoors outer outfield outfit outflank outgoing outgrow
outhouse outing outlast outlet outline outlook outlying outmatch outmost
outnumber outplayed outpost outpour output outrage outrank outreach outright
outscore outsell outshine outshoot outsider outskirts outsmart outsource
outspoken outtakes outthink outward outweigh outwit oval ovary oven overact
overall overarch overbid overbill overbite overblown overboard overbook
overbuilt overcast overcoat overcome overcook overcrowd overdraft overdrawn
overdress overdrive overdue overeager overeater overexert overfed overfeed
overfill overflow overfull overgrown overhand overhang overhaul overhead
overhear overheat overhung overjoyed overkill overlabor overlaid overlap
overlay overload overlook overlord overlying overnight overpass overpay
overplant overplay overpower overprice overrate overreach overreact override
overripe overrule overrun overshoot overshot oversight oversized oversleep
oversold overspend overstate overstay overstep overstock overstuff oversweet
overtake overthrow overtime overtly overtone overture overturn overuse
overvalue overview overwrite owl oxford oxidant oxidation oxidize oxidizing
oxygen oxymoron oyster ozone paced pacemaker pacific pacifier pacifism
pacifist pacify padded padding paddle paddling padlock pagan pager paging
pajamas palace palatable palm palpable palpitate paltry pampered pamperer
pampers pamphlet panama pancake pancreas panda pandemic pang panhandle panic
panning panorama panoramic panther pantomime pantry pants pantyhose
paparazzi papaya paper paprika papyrus parabola parachute parade paradox
paragraph parakeet paralegal paralyses paralysis paralyze paramedic
parameter paramount parasail parasite parasitic parcel parched parchment
pardon parish parka parking parkway parlor parmesan parole parrot parsley
parsnip partake parted parting partition partly partner partridge party
passable passably passage passcode passenger passerby passing passion
passive passivism passover passport password pasta pasted pastel pastime
pastor pastrami pasture pasty patchwork patchy paternal paternity path
patience patient patio patriarch patriot patrol patronage patronize pauper
pavement paver pavestone pavilion paving pawing payable payback paycheck
payday payee payer paying payment payphone payroll pebble pebbly pecan
pectin peculiar peddling pediatric pedicure pedigree pedometer pegboard
pelican pellet pelt pelvis penalize penalty pencil pendant pending penholder
penknife pennant penniless penny penpal pension pentagon pentagram pep
perceive percent perch percolate perennial perfected perfectly perfume
periscope perish perjurer perjury perkiness perky perm peroxide perpetual
perplexed persecute persevere persuaded persuader pesky peso pessimism
pessimist pester pesticide petal petite petition petri petroleum petted
petticoat pettiness petty petunia phantom phobia phoenix phonebook phoney
phonics phoniness phony phosphate photo phrase phrasing placard placate
placidly plank planner plant plasma plaster plastic plated platform plating
platinum platonic platter platypus plausible plausibly playable playback
player playful playgroup playhouse playing playlist playmaker playmate
playoff playpen playroom playset plaything playtime plaza pleading pleat
pledge plentiful plenty plethora plexiglas pliable plod plop plot plow ploy
pluck plug plunder plunging plural plus plutonium plywood poach pod poem
poet pogo pointed pointer pointing pointless pointy poise poison poker
poking polar police policy polio polish politely polka polo polyester
polygon polygraph polymer poncho pond pony popcorn pope poplar popper poppy
popsicle populace popular populate porcupine pork porous porridge portable
portal portfolio porthole portion portly portside poser posh posing possible
possibly possum postage postal postbox postcard posted poster posting
postnasal posture postwar pouch pounce pouncing pound pouring pout powdered
powdering powdery power powwow pox praising prance prancing pranker prankish
prankster prayer praying preacher preaching preachy preamble precinct
precise precision precook precut predator predefine predict preface prefix
preflight preformed pregame pregnancy pregnant preheated prelaunch prelaw
prelude premiere premises premium prenatal preoccupy preorder prepaid prepay
preplan preppy preschool prescribe preseason preset preshow president
presoak press presume presuming preteen pretended pretender pretense pretext
pretty pretzel prevail prevalent prevent preview previous prewar prewashed
prideful pried primal primarily primary primate primer primp princess print
prior prism prison prissy pristine privacy private privatize prize proactive
probable probably probation probe probing probiotic problem procedure
process proclaim procreate procurer prodigal prodigy produce product profane
profanity professed professor profile profound profusely progeny prognosis
program progress projector prologue prolonged promenade prominent promoter
promotion prompter promptly prone prong pronounce pronto proofing proofread
proofs propeller properly property proponent proposal propose props prorate
protector protegee proton prototype protozoan protract protrude proud
provable proved proven provided provider providing province proving provoke
provoking provolone prowess prowler prowling proximity proxy prozac prude
prudishly prune pruning pry psychic public publisher pucker pueblo pug pull
pulmonary pulp pulsate pulse pulverize puma pumice pummel punch punctual
punctuate punctured pungent punisher punk pupil puppet puppy purchase
pureblood purebred purely pureness purgatory purge purging purifier purify
purist puritan purity purple purplish purposely purr purse pursuable
pursuant pursuit purveyor pushcart pushchair pusher pushiness pushing
pushover pushpin pushup pushy putdown putt puzzle puzzling pyramid pyromania
python quack quadrant quail quaintly quake quaking qualified qualifier
qualify quality qualm quantum quarrel quarry quartered quarterly quarters
quartet quench query quicken quickly quickness quicksand quickstep quiet
quill quilt quintet quintuple quirk quit quiver quizzical quotable quotation
quote rabid race racing racism rack racoon radar radial radiance radiantly
radiated radiation radiator radio radish raffle raft rage ragged raging
ragweed raider railcar railing railroad railway raisin rake raking rally
ramble rambling ramp ramrod ranch rancidity random ranged ranger ranging
ranked ranking ransack ranting rants rare rarity rascal rash rasping ravage
raven ravine raving ravioli ravishing reabsorb reach reacquire reaction
reactive reactor reaffirm ream reanalyze reappear reapply reappoint
reapprove rearrange rearview reason reassign reassure reattach reawake
rebalance rebate rebel rebirth reboot reborn rebound rebuff rebuild rebuilt
reburial rebuttal recall recant recapture recast recede recent recess
recharger recipient recital recite reckless reclaim recliner reclining
recluse reclusive recognize recoil recollect recolor reconcile reconfirm
reconvene recopy record recount recoup recovery recreate rectal rectangle
rectified rectify recycled recycler recycling reemerge reenact reenter
reentry reexamine referable referee reference refill refinance refined
refinery refining refinish reflected reflector reflex reflux refocus refold
reforest reformat reformed reformer reformist refract refrain refreeze
refresh refried refueling refund refurbish refurnish refusal refuse refusing
refutable refute regain regalia regally reggae regime region register
registrar registry regress regretful regroup regular regulate regulator
rehab reheat rehire rehydrate reimburse reissue reiterate rejoice rejoicing
rejoin rekindle relapse relapsing relatable related relation relative relax
relay relearn release relenting reliable reliably reliance reliant relic
relieve relieving relight relish relive reload relocate relock reluctant
rely remake remark remarry rematch remedial remedy remember reminder
remindful remission remix remnant remodeler remold remorse remote removable
removal removed remover removing rename renderer rendering rendition
renegade renewable renewably renewal renewed renounce renovate renovator
rentable rental rented renter reoccupy reoccur reopen reorder repackage
repacking repaint repair repave repaying repayment repeal repeated repeater
repent rephrase replace replay replica reply reporter repose repossess
repost repressed reprimand reprint reprise reproach reprocess reproduce
reprogram reps reptile reptilian repugnant repulsion repulsive repurpose
reputable reputably request require requisite reroute rerun resale resample
rescuer reseal research reselect reseller resemble resend resent reset
reshape reshoot reshuffle residence residency resident residual residue
resigned resilient resistant resisting resize resolute resolved resonant
resonate resort resource respect resubmit result resume resupply resurface
resurrect retail retainer retaining retake retaliate retention rethink
retinal retired retiree retiring retold retool retorted retouch retrace
retract retrain retread retreat retrial retrieval retriever retry return
retying retype reunion reunite reusable reuse reveal reveler revenge revenue
reverb revered reverence reverend reversal reverse reversing reversion
revert revisable revise revision revisit revivable revival reviver reviving
revocable revoke revolt revolver revolving reward rewash rewind rewire
reword rework rewrap rewrite rhyme ribbon ribcage rice riches richly
richness rickety ricotta riddance ridden ride riding rifling rift rigging
rigid rigor rimless rimmed rind rink rinse rinsing riot ripcord ripeness
ripening ripping ripple rippling riptide rise rising risk risotto ritalin
ritzy rival riverbank riverbed riverboat riverside riveter riveting roamer
roaming roast robbing robe robin robotics robust rockband rocker rocket
rockfish rockiness rocking rocklike rockslide rockstar rocky rogue roman
romp rope roping roster rosy rotten rotting rotunda roulette rounding
roundish roundness roundup roundworm routine routing rover roving royal
rubbed rubber rubbing rubble rubdown ruby ruckus rudder rug ruined rule
rumble rumbling rummage rumor runaround rundown runner running runny runt
runway rupture rural ruse rush rust rut sabbath sabotage sacrament sacred
sacrifice sadden saddlebag saddled saddling sadly sadness safari safeguard
safehouse safely safeness saffron saga sage sagging saggy said saint sake
salad salami salaried salary saline salon saloon salsa salt salutary salute
salvage salvaging salvation same sample sampling sanction sanctity sanctuary
sandal sandbag sandbank sandbar sandblast sandbox sanded sandfish sanding
sandlot sandpaper sandpit sandstone sandstorm sandworm sandy sanitary
sanitizer sank santa sapling sappiness sappy sarcasm sarcastic sardine sash
sasquatch sassy satchel satiable satin satirical satisfied satisfy saturate
saturday sauciness saucy sauna savage savanna saved savings savior savor
saxophone say scabbed scabby scalded scalding scale scaling scallion scallop
scalping scam scandal scanner scanning scant scapegoat scarce scarcity
scarecrow scared scarf scarily scariness scarring scary scavenger scenic
schedule schematic scheme scheming schilling schnapps scholar science
scientist scion scoff scolding scone scoop scooter scope scorch scorebook
scorecard scored scoreless scorer scoring scorn scorpion scotch scoundrel
scoured scouring scouting scouts scowling scrabble scraggly scrambled
scrambler scrap scratch scrawny screen scribble scribe scribing scrimmage
script scroll scrooge scrounger scrubbed scrubber scruffy scrunch scrutiny
scuba scuff sculptor sculpture scurvy scuttle secluded secluding seclusion
second secrecy secret sectional sector secular securely security sedan
sedate sedation sedative sediment seduce seducing segment seismic seizing
seldom selected selection selective selector self seltzer semantic semester
semicolon semifinal seminar semisoft semisweet senate senator send senior
senorita sensation sensitive sensitize sensually sensuous sepia september
septic septum sequel sequence sequester series sermon serotonin serpent
serrated serve service serving sesame sessions setback setting settle
settling setup sevenfold seventeen seventh seventy severity shabby shack
shaded shadily shadiness shading shadow shady shaft shakable shakily
shakiness shaking shaky shale shallot shallow shame shampoo shamrock shank
shanty shape shaping share sharpener sharper sharpie sharply sharpness shawl
sheath shed sheep sheet shelf shell shelter shelve shelving sherry shield
shifter shifting shiftless shifty shimmer shimmy shindig shine shingle
shininess shining shiny ship shirt shivering shock shone shoplift shopper
shopping shoptalk shore shortage shortcake shortcut shorten shorter
shorthand shortlist shortly shortness shorts shortwave shorty shout shove
showbiz showcase showdown shower showgirl showing showman shown showoff
showpiece showplace showroom showy shrank shrapnel shredder shredding
shrewdly shriek shrill shrimp shrine shrink shrivel shrouded shrubbery
shrubs shrug shrunk shucking shudder shuffle shuffling shun shush shut shy
siamese siberian sibling siding sierra siesta sift sighing silenced silencer
silent silica silicon silk silliness silly silo silt silver similarly simile
simmering simple simplify simply sincere sincerity singer singing single
singular sinister sinless sinner sinuous sip siren sister sitcom sitter
sitting situated situation sixfold sixteen sixth sixties sixtieth sixtyfold
sizable sizably size sizing sizzle sizzling skater skating skedaddle
skeletal skeleton skeptic sketch skewed skewer skid skied skier skies skiing
skilled skillet skillful skimmed skimmer skimming skimpily skincare skinhead
skinless skinning skinny skintight skipper skipping skirmish skirt skittle
skydiver skylight skyline skype skyrocket skyward slab slacked slacker
slacking slackness slacks slain slam slander slang slapping slapstick
slashed slashing slate slather slaw sled sleek sleep sleet sleeve slept
sliceable sliced slicer slicing slick slider slideshow sliding slighted
slighting slightly slimness slimy slinging slingshot slinky slip slit sliver
slobbery slogan sloped sloping sloppily sloppy slot slouching slouchy sludge
slug slum slurp slush sly small smartly smartness smasher smashing smashup
smell smelting smile smilingly smirk smite smith smitten smock smog smoked
smokeless smokiness smoking smoky smolder smooth smother smudge smudgy
smuggler smuggling smugly smugness snack snagged snaking snap snare snarl
snazzy sneak sneer sneeze sneezing snide sniff snippet snipping snitch
snooper snooze snore snoring snorkel snort snout snowbird snowboard
snowbound snowcap snowdrift snowdrop snowfall snowfield snowflake snowiness
snowless snowman snowplow snowshoe snowstorm snowsuit snowy snub snuff
snuggle snugly snugness speak spearfish spearhead spearman spearmint species
specimen specked speckled specks spectacle spectator spectrum speculate
speech speed spellbind speller spelling spendable spender spending spent
spew sphere spherical sphinx spider spied spiffy spill spilt spinach spinal
spindle spinner spinning spinout spinster spiny spiral spirited spiritism
spirits spiritual splashed splashing splashy splatter spleen splendid
splendor splice splicing splinter splotchy splurge spoilage spoiled spoiler
spoiling spoils spoken spokesman sponge spongy sponsor spoof spookily spooky
spool spoon spore sporting sports sporty spotless spotlight spotted spotter
spotting spotty spousal spouse spout sprain sprang sprawl spray spree sprig
spring sprinkled sprinkler sprint sprite sprout spruce sprung spry spud spur
sputter spyglass squabble squad squall squander squash squatted squatter
squatting squeak squealer squealing squeamish squeegee squeeze squeezing
squid squiggle squiggly squint squire squirt squishier squishy stability
stabilize stable stack stadium staff stage staging stagnant stagnate
stainable stained staining stainless stalemate staleness stalling stallion
stamina stammer stamp stand stank staple stapling starboard starch stardom
stardust starfish stargazer staring stark starless starlet starlight starlit
starring starry starship starter starting startle startling startup starved
starving stash state static statistic statue stature status statute
statutory staunch stays steadfast steadier steadily steadying steam steed
steep steerable steering steersman stegosaur stellar stem stench stencil
step stereo sterile sterility sterilize sterling sternness sternum stew
stick stiffen stiffly stiffness stifle stifling stillness stilt stimulant
stimulate stimuli stimulus stinger stingily stinging stingray stingy
stinking stinky stipend stipulate stir stitch stock stoic stoke stole stomp
stonewall stoneware stonework stoning stony stood stooge stool stoop
stoplight stoppable stoppage stopped stopper stopping stopwatch storable
storage storeroom storewide storm stout stove stowaway stowing straddle
straggler strained strainer straining strangely stranger strangle strategic
strategy stratus straw stray streak stream street strength strenuous strep
stress stretch strewn stricken strict stride strife strike striking strive
striving strobe strode stroller strongbox strongly strongman struck
structure strudel struggle strum strung strut stubbed stubble stubbly
stubborn stucco stuck student studied studio study stuffed stuffing stuffy
stumble stumbling stump stung stunned stunner stunning stunt stupor sturdily
sturdy styling stylishly stylist stylized stylus suave subarctic subatomic
subdivide subdued subduing subfloor subgroup subheader subject sublease
sublet sublevel sublime submarine submerge submersed submitter subpanel
subpar subplot subprime subscribe subscript subsector subside subsiding
subsidize subsidy subsoil subsonic substance subsystem subtext subtitle
subtly subtotal subtract subtype suburb subway subwoofer subzero succulent
such suction sudden sudoku suds sufferer suffering suffice suffix suffocate
suffrage sugar suggest suing suitable suitably suitcase suitor sulfate
sulfide sulfite sulfur sulk sullen sulphate sulphuric sultry superbowl
superglue superhero superior superjet superman supermom supernova supervise
supper supplier supply support supremacy supreme surcharge surely sureness
surface surfacing surfboard surfer surgery surgical surging surname surpass
surplus surprise surreal surrender surrogate surround survey survival
survive surviving survivor sushi suspect suspend suspense sustained
sustainer swab swaddling swagger swampland swan swapping swarm sway swear
sweat sweep swell swept swerve swifter swiftly swiftness swimmable swimmer
swimming swimsuit swimwear swinger swinging swipe swirl switch swivel
swizzle swooned swoop swoosh swore sworn swung sycamore sympathy symphonic
symphony symptom synapse syndrome synergy synopses synopsis synthesis
synthetic syrup system tabasco tabby tableful tables tablet tableware
tabloid tackiness tacking tackle tackling tacky taco tactful tactical
tactics tactile tactless tadpole taekwondo tag tainted take taking talcum
talisman tall talon tamale tameness tamer tamper tank tanned tannery tanning
tantrum tapeless tapered tapering tapestry tapioca tapping taps tarantula
target tarmac tarnish tarot tartar tartly tartness task tassel taste
tastiness tasting tasty tattered tattle tattling tattoo taunt tavern thank
that thaw theater theatrics thee theft theme theology theorize thermal
thermos thesaurus these thesis thespian thicken thicket thickness thieving
thievish thigh thimble thing think thinly thinner thinness thinning
thirstily thirsting thirsty thirteen thirty thong thorn those thousand
thrash thread threaten threefold thrift thrill thrive thriving throat
throbbing throng throttle throwaway throwback thrower throwing thud thumb
thumping thursday thus thwarting thyself tiara tibia tidal tidbit tidiness
tidings tidy tiger tighten tightly tightness tightrope tightwad tigress tile
tiling till tilt timid timing timothy tinderbox tinfoil tingle tingling
tingly tinker tinkling tinsel tinsmith tint tinwork tiny tipoff tipped
tipper tipping tiptoeing tiptop tiring tissue trace tracing track traction
tractor trade trading tradition traffic tragedy trailing trailside train
traitor trance tranquil transfer transform translate transpire transport
transpose trapdoor trapeze trapezoid trapped trapper trapping traps trash
travel traverse travesty tray treachery treading treadmill treason treat
treble tree trekker tremble trembling tremor trench trend trespass triage
trial triangle tribesman tribunal tribune tributary tribute triceps trickery
trickily tricking trickle trickster tricky tricolor tricycle trident tried
trifle trifocals trillion trilogy trimester trimmer trimming trimness
trinity trio tripod tripping triumph trivial trodden trolling trombone
trophy tropical tropics trouble troubling trough trousers trout trowel truce
truck truffle trump trunks trustable trustee trustful trusting trustless
truth try tubby tubeless tubular tucking tuesday tug tuition tulip tumble
tumbling tummy turban turbine turbofan turbojet turbulent turf turkey
turmoil turret turtle tusk tutor tutu tux tweak tweed tweet tweezers twelve
twentieth twenty twerp twice twiddle twiddling twig twilight twine twins
twirl twistable twisted twister twisting twisty twitch twitter tycoon tying
tyke udder ultimate ultimatum ultra umbilical umbrella umpire unabashed
unable unadorned unadvised unafraid unaired unaligned unaltered unarmored
unashamed unaudited unawake unaware unbaked unbalance unbeaten unbend unbent
unbiased unbitten unblended unblessed unblock unbolted unbounded unboxed
unbraided unbridle unbroken unbuckled unbundle unburned unbutton uncanny
uncapped uncaring uncertain unchain unchanged uncharted uncheck uncivil
unclad unclaimed unclamped unclasp uncle unclip uncloak unclog unclothed
uncoated uncoiled uncolored uncombed uncommon uncooked uncork uncorrupt
uncounted uncouple uncouth uncover uncross uncrown uncrushed uncured
uncurious uncurled uncut undamaged undated undaunted undead undecided
undefined underage underarm undercoat undercook undercut underdog underdone
underfed underfeed underfoot undergo undergrad underhand underline underling
undermine undermost underpaid underpass underpay underrate undertake
undertone undertook undertow underuse underwear underwent underwire
undesired undiluted undivided undocked undoing undone undrafted undress
undrilled undusted undying unearned unearth unease uneasily uneasy uneatable
uneaten unedited unelected unending unengaged unenvied unequal unethical
uneven unexpired unexposed unfailing unfair unfasten unfazed unfeeling
unfiled unfilled unfitted unfitting unfixable unfixed unflawed unfocused
unfold unfounded unframed unfreeze unfrosted unfrozen unfunded unglazed
ungloved unglue ungodly ungraded ungreased unguarded unguided unhappily
unhappy unharmed unhealthy unheard unhearing unheated unhelpful unhidden
unhinge unhitched unholy unhook unicorn unicycle unified unifier uniformed
uniformly unify unimpeded uninjured uninstall uninsured uninvited union
uniquely unisexual unison unissued unit universal universe unjustly unkempt
unkind unknotted unknowing unknown unlaced unlatch unlawful unleaded
unlearned unleash unless unleveled unlighted unlikable unlimited unlined
unlinked unlisted unlit unlivable unloaded unloader unlocked unlocking
unlovable unloved unlovely unloving unluckily unlucky unmade unmanaged
unmanned unmapped unmarked unmasked unmasking unmatched unmindful unmixable
unmixed unmolded unmoral unmovable unmoved unmoving unnamable unnamed
unnatural unneeded unnerve unnerving unnoticed unopened unopposed unpack
unpadded unpaid unpainted unpaired unpaved unpeeled unpicked unpiloted
unpinned unplanned unplanted unpleased unpledged unplowed unplug unpopular
unproven unquote unranked unrated unraveled unreached unread unreal
unreeling unrefined unrelated unrented unrest unretired unrevised unrigged
unripe unrivaled unroasted unrobed unroll unruffled unruly unrushed unsaddle
unsafe unsaid unsalted unsaved unsavory unscathed unscented unscrew unsealed
unseated unsecured unseeing unseemly unseen unselect unselfish unsent
unsettled unshackle unshaken unshaved unshaven unsheathe unshipped unsightly
unsigned unskilled unsliced unsmooth unsnap unsocial unsoiled unsold
unsolved unsorted unspoiled unspoken unstable unstaffed unstamped unsteady
unsterile unstirred unstitch unstopped unstuck unstuffed unstylish unsubtle
unsubtly unsuited unsure unsworn untagged untainted untaken untamed
untangled untapped untaxed unthawed unthread untidy untie until untimed
untimely untitled untoasted untold untouched untracked untrained untreated
untried untrimmed untrue untruth unturned untwist untying unusable unused
unusual unvalued unvaried unvarying unveiled unveiling unvented unviable
unvisited unvocal unwanted unwarlike unwary unwashed unwatched unweave unwed
unwelcome unwell unwieldy unwilling unwind unwired unwitting unwomanly
unworldly unworn unworried unworthy unwound unwoven unwrapped unwritten
unzip upbeat upchuck upcoming upcountry update upfront upgrade upheaval
upheld uphill uphold uplifted uplifting upload upon upper upright uprising
upriver uproar uproot upscale upside upstage upstairs upstart upstate
upstream upstroke upswing uptake uptight uptown upturned upward upwind
uranium urban urchin urethane urgency urgent urging urologist urology usable
usage useable used uselessly user usher usual utensil utility utilize utmost
utopia utter vacancy vacant vacate vacation vagabond vagrancy vagrantly
vaguely vagueness valiant valid valium valley valuables value vanilla vanish
vanity vanquish vantage vaporizer variable variably varied variety various
varmint varnish varsity varying vascular vaseline vastly vastness veal vegan
veggie vehicular velcro velocity velvet vendetta vending vendor veneering
vengeful venomous ventricle venture venue venus verbalize verbally verbose
verdict verify verse version versus vertebrae vertical vertigo very vessel
vest veteran veto vexingly viability viable vibes vice vicinity victory
video viewable viewer viewing viewless viewpoint vigorous village villain
vindicate vineyard vintage violate violation violator violet violin viper
viral virtual virtuous virus visa viscosity viscous viselike visible visibly
vision visiting visitor visor vista vitality vitalize vitally vitamins
vivacious vividly vividness vixen vocalist vocalize vocally vocation voice
voicing void volatile volley voltage volumes voter voting voucher vowed
vowel voyage wackiness wad wafer waffle waged wager wages waggle wagon wake
waking walk walmart walnut walrus waltz wand wannabe wanted wanting wasabi
washable washbasin washboard washbowl washcloth washday washed washer
washhouse washing washout washroom washstand washtub wasp wasting watch
water waviness waving wavy whacking whacky wham wharf wheat whenever whiff
whimsical whinny whiny whisking whoever whole whomever whoopee whooping
whoops why wick widely widen widget widow width wieldable wielder wife wifi
wikipedia wildcard wildcat wilder wildfire wildfowl wildland wildlife wildly
wildness willed willfully willing willow willpower wilt wimp wince wincing
wind wing winking winner winnings winter wipe wired wireless wiring wiry
wisdom wise wish wisplike wispy wistful wizard wobble wobbling wobbly wok
wolf wolverine womanhood womankind womanless womanlike womanly womb woof
wooing wool woozy word work worried worrier worrisome worry worsening
worshiper worst wound woven wow wrangle wrath wreath wreckage wrecker
wrecking wrench wriggle wriggly wrinkle wrinkly wrist writing written
wrongdoer wronged wrongful wrongly wrongness wrought xbox xerox yahoo yam
yanking yapping yard yarn yeah yearbook yearling yearly yearning yeast
yelling yelp yen yesterday yiddish yield yin yippee yodel yoga yogurt yonder
yoyo yummy zap zealous zebra zen zeppelin zero zestfully zesty zigzagged
zipfile zipping zippy zips zit zodiac zombie zone zoning zookeeper zoologist
zoology zoom
"""
WORDLIST: Tuple[str, ...] = tuple(_WORDLIST_TEXT.split())
WORDLIST_SHA256 = "76e3348ad957cad7d9c5c68873e89410ed998c19f4956367ab52d9aec4eee884"
if (len(WORDLIST) != 7772 or
        hashlib.sha256("\n".join(WORDLIST).encode("ascii")).hexdigest() != WORDLIST_SHA256):
    raise ImportError("FSS3 word list is corrupted")
_WORDSET = frozenset(WORDLIST)
GENERATED_PASSPHRASE_BITS = round(PASSPHRASE_WORDS * math.log2(len(WORDLIST)), 1)


# ---------------------------------------------------------------------------
# Password tools
# ---------------------------------------------------------------------------
def _nfc(password: str) -> str:
    if not isinstance(password, str):
        raise PasswordPolicyError("The password must be text.")
    return unicodedata.normalize("NFC", password)


def check_password_policy(password: str) -> None:
    """Raise PasswordPolicyError unless the password has 12-128 characters.
    This length rule is the only hard block on passwords."""
    length = len(_nfc(password))
    if length < PASSWORD_MIN_LENGTH:
        raise PasswordPolicyError(
            f"The password must have at least {PASSWORD_MIN_LENGTH} characters.")
    if length > PASSWORD_MAX_LENGTH:
        raise PasswordPolicyError(
            f"The password must have at most {PASSWORD_MAX_LENGTH} characters.")


def _normalize_passphrase(password: str) -> str:
    """Generated passphrases ignore case, surrounding spaces, and accept
    spaces (or repeated separators) in place of the separator."""
    words = [w for w in re.split(r"[\s\-]+", _nfc(password).strip().lower()) if w]
    return PASSPHRASE_SEPARATOR.join(words)


def _password_bytes(password: str, kind: int) -> bytes:
    if kind == PASSWORD_PASSPHRASE:
        return _normalize_passphrase(password).encode("utf-8")
    return _nfc(password).encode("utf-8")


def generate_characters() -> str:
    """12 random characters from the 94 printable ASCII symbols (~78.7 bits)."""
    return "".join(secrets.choice(_PRINTABLE_ASCII)
                   for _ in range(GENERATED_CHARACTERS_LENGTH))


def generate_passphrase() -> str:
    """6 random words from the embedded word list (~77.5 bits)."""
    return PASSPHRASE_SEPARATOR.join(secrets.choice(WORDLIST)
                                     for _ in range(PASSPHRASE_WORDS))


def _is_generated_passphrase(password: str) -> bool:
    words = _normalize_passphrase(password).split(PASSPHRASE_SEPARATOR)
    return len(words) == PASSPHRASE_WORDS and all(w in _WORDSET for w in words)


# --- strength evaluation ----------------------------------------------------
# Short lists of very common passwords and words. They are deliberately
# small: the evaluator advises, it never blocks.
_COMMON_PASSWORDS = frozenset("""
password passw0rd password1 123456 1234567 12345678 123456789 1234567890
qwerty qwertyuiop asdfgh asdfghjkl zxcvbnm abc123 111111 000000 123123 654321
iloveyou letmein welcome admin administrator monkey dragon master shadow
sunshine princess football baseball superman batman trustno1 starwars login
freedom whatever hello qazwsx michael jordan secret changeme default
ciao ciaociao amore tiamo password123 juventus forzajuve forzanapoli forzainter
forzamilan forzaroma napoli milan inter roma lazio torino fiorentina
""".split())

_COMMON_WORDS = frozenset("""
amore ciao casa sole mare luna cielo stella fiore gatto gatta cane topo cavallo
leone tigre orso lupo volpe aquila pane vino acqua fuoco terra aria vento
neve pioggia notte giorno sera mattina estate inverno autunno primavera
rosso verde blu nero bianco giallo rosa viola oro argento ferro
mamma papa padre madre figlio figlia fratello sorella nonno nonna zio zia
amico amica bello bella dolce felice libero libera vita morte cuore anima
italia italiano italiana roma milano napoli torino firenze venezia bologna
genova palermo bari verona padova trieste catania sicilia sardegna
calcio juve juventus inter milan lazio napoli forza campione
segreto chiave porta finestra scuola lavoro ufficio computer telefono
marco luca andrea matteo francesco giuseppe giovanni antonio mario luigi
paolo alessandro lorenzo davide simone stefano roberto federico riccardo
maria anna giulia francesca sara laura chiara martina sofia elena valentina
alessandra silvia paola federica giorgia alice aurora emma
password admin user utente prova test welcome hello love lover
dragon monkey master shadow sunshine princess summer winter spring autumn
""".split())

_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
                  "qwertzuiop", "azertyuiop", "yxcvbnm")


@dataclass(frozen=True)
class PasswordEvaluation:
    level: str                 # "weak", "medium" or "strong"
    bits: float                # conservative estimate of guessing work
    notes: Tuple[str, ...] = _dc_field(default_factory=tuple)


_VOWELS = frozenset("aeiouy\u00e0\u00e8\u00e9\u00ec\u00f2\u00f9")


def _class_size(ch: str) -> int:
    if ch.isascii():
        if ch.isdigit():
            return 10
        if ch.isalpha():
            return 26
        return 33
    return 100


def _classes(password: str) -> int:
    kinds = set()
    for ch in password:
        if not ch.isascii():
            kinds.add("other")
        elif ch.isdigit():
            kinds.add("digit")
        elif ch.isalpha():
            kinds.add("upper" if ch.isupper() else "lower")
        else:
            kinds.add("symbol")
    return max(len(kinds), 1)


def _pronounceable(run: str) -> bool:
    """Looks like a word of some language (vowels, no long consonant runs)."""
    vowels = sum(1 for c in run if c in _VOWELS)
    if vowels * 100 < len(run) * 35:
        return False
    consonants = vowel_run = 0
    for c in run:
        if c in _VOWELS:
            consonants, vowel_run = 0, vowel_run + 1
        else:
            consonants, vowel_run = consonants + 1, 0
        if consonants > 3 or vowel_run > 3:
            return False
    return True


def _word_case(chunk: str) -> bool:
    """Words are typed lower case, upper case or Capitalised; random
    mixed case (e.g. 'qMdK') is not treated as a word."""
    return chunk == chunk.lower() or chunk == chunk.upper() or chunk == chunk.capitalize()


def _match_at(pw: str, lower: str, i: int) -> Tuple[int, float, str]:
    """Longest recognized pattern starting at position i:
    (length, cost in bits, kind). Length 0 means no pattern."""
    best = (0, 0.0, "")
    n = len(lower)
    # dictionary words (3+ letters)
    for j in range(min(n, i + 20), i + 2, -1):
        piece = lower[i:j]
        if not _word_case(pw[i:j]):
            continue
        if piece in _COMMON_PASSWORDS:
            best = max(best, (j - i, 8.0, "common"), key=lambda m: m[0])
            break
        if piece in _COMMON_WORDS:
            best = max(best, (j - i, 9.0, "word"), key=lambda m: m[0])
            break
        if piece in _WORDSET:
            best = max(best, (j - i, math.log2(len(WORDLIST)), "word"), key=lambda m: m[0])
            break
    # unknown but word-like letter run (any language): about 4 million words
    # (a letter run ends at a non-letter or at a camelCase boundary)
    j = i + 1 if pw[i].isalpha() else i
    while j < n and pw[j].isalpha() and not (pw[j].isupper() and pw[j - 1].islower()):
        j += 1
    starts_word = i == 0 or not pw[i - 1].isalpha() or (pw[i].isupper() and pw[i - 1].islower())
    if starts_word and j - i > best[0] and _word_case(pw[i:j]) and _pronounceable(lower[i:j]):
        if j - i >= 4:
            best = (j - i, 16.0, "word")   # about 65,000 common words
        elif j - i >= 2 and (i == 0 or pw[i - 1].isspace()) and (j == n or pw[j].isspace()):
            best = (j - i, 10.0, "word")   # short word between spaces: 'la', 'mia', 'of'

    # years 1900-2099
    piece = lower[i:i + 4]
    if len(piece) == 4 and piece.isdigit() and 1900 <= int(piece) <= 2099:
        if best[0] < 4:
            best = (4, math.log2(200), "year")
    # repeated character
    j = i
    while j < n and lower[j] == lower[i]:
        j += 1
    if j - i >= 3 and j - i > best[0]:
        best = (j - i, math.log2(95) + math.log2(j - i), "repeat")
    # ascending / descending runs (abcd, 4321)
    for step in (1, -1):
        j = i + 1
        while j < n and ord(lower[j]) - ord(lower[j - 1]) == step:
            j += 1
        if j - i >= 3 and j - i > best[0]:
            best = (j - i, math.log2(95) + math.log2(j - i) + 1, "sequence")
    # keyboard rows
    for row in _KEYBOARD_ROWS:
        for text in (row, row[::-1]):
            j = i
            while j < n and j - i < len(text) and lower[i:j + 1] in text:
                j += 1
            if j - i >= 4 and j - i > best[0]:
                best = (j - i, math.log2(len(_KEYBOARD_ROWS) * 20) + math.log2(j - i), "keyboard")
    return best


def evaluate_password(password: str) -> PasswordEvaluation:
    """Conservative strength estimate of a password typed by the user.
    Advisory only: it never blocks. Levels: weak < 50 bits, medium 50-69,
    strong >= 70. Generated passwords do not need it: their strength is
    known by construction (GENERATED_CHARACTERS_BITS, GENERATED_PASSPHRASE_BITS)."""
    pw = _nfc(password)
    notes: List[str] = []
    if not pw:
        return PasswordEvaluation("weak", 0.0, ("Empty password.",))
    if len(pw) < PASSWORD_MIN_LENGTH:
        notes.append(f"Shorter than {PASSWORD_MIN_LENGTH} characters: it will be refused.")
    lower = pw.lower()
    if lower in _COMMON_PASSWORDS or _normalize_passphrase(pw) in _COMMON_PASSWORDS:
        return PasswordEvaluation("weak", 8.0, tuple(notes + ["Very common password."]))
    mix_bits = math.log2(_classes(pw))
    bits = 0.0
    seen_kinds = set()
    separators_used = set()
    i = 0
    while i < len(pw):
        length, cost, kind = _match_at(pw, lower, i)
        if length:
            chunk = pw[i:i + length]
            if kind == "word" and chunk != chunk.lower():
                cost += 1.0  # capitalisation
            bits += cost
            seen_kinds.add(kind)
            i += length
            continue
        ch = pw[i]
        if not ch.isalnum() and ch in separators_used:
            bits += 1.0  # the same separator again, e.g. between words
        else:
            bits += math.log2(_class_size(ch)) + mix_bits
            if not ch.isalnum():
                separators_used.add(ch)
        i += 1
    if "common" in seen_kinds or "word" in seen_kinds:
        notes.append("Contains common words or names.")
    if "year" in seen_kinds:
        notes.append("Contains a year.")
    if seen_kinds & {"repeat", "sequence", "keyboard"}:
        notes.append("Contains repetitions, sequences or keyboard patterns.")
    bits = round(bits, 1)
    if len(pw) < PASSWORD_MIN_LENGTH or bits < WEAK_BELOW_BITS:
        level = "weak"
    elif bits < STRONG_FROM_BITS:
        level = "medium"
    else:
        level = "strong"
    return PasswordEvaluation(level, bits, tuple(notes))




# --- container (password mode) ------------------------------------------------
@dataclass(frozen=True)
class _Parsed:
    content_type: int
    password_kind: int
    argon2: Tuple[int, int, int]
    salt: bytes
    check: bytes
    nonce: bytes
    header: bytes
    body: bytes


def is_fss3(data) -> bool:
    return bytes(data[:4]) == FSS3_MAGIC


def _fixed_prefix(mode: int, content_type: int) -> bytes:
    return _COMMON.pack(FSS3_MAGIC, FSS3_FORMAT_VERSION, mode, _SUITE_FOR_MODE[mode], content_type)


def _parse(data: bytes) -> _Parsed:
    data = bytes(data)
    if len(data) < _COMMON.size or data[:4] != FSS3_MAGIC:
        raise UnsupportedFormatError("This is not FSS3 content.")
    if len(data) > MAX_FSS3_CONTAINER:
        raise UnsupportedFormatError("The content exceeds the size limit.")
    magic, version, mode, suite, content_type = _COMMON.unpack_from(data)
    if version != FSS3_FORMAT_VERSION:
        raise UnsupportedFormatError('This FSS3 version is not supported. Update SonarLink.')
    if mode not in _SUITE_FOR_MODE or suite != _SUITE_FOR_MODE[mode]:
        raise UnsupportedFormatError("This content cannot be opened. It is damaged or was made with another version.")
    if content_type not in _CONTENT_TYPES:
        raise UnsupportedFormatError("This content cannot be opened. It is damaged or was made with another version.")
    if mode == MODE_KEYS:
        raise UnsupportedFormatError('This content was encrypted with keys. Open it in File Secure Suite 3.')
    if content_type not in _APP_CONTENT_TYPES:
        raise UnsupportedFormatError(('This is a key or a message with attached files. Open it in File Secure Suite '
                                      '3.'))
    if len(data) < HEADER_SIZE_PASSWORD + TAG_SIZE:
        raise UnsupportedFormatError("The content is incomplete. Ask for it again.")
    pos = _COMMON.size
    kind, memory, passes, lanes = _PASSWORD_BLOCK.unpack_from(data, pos)
    pos += _PASSWORD_BLOCK.size
    if kind not in _PASSWORD_KINDS:
        raise UnsupportedFormatError("This content cannot be opened. It is damaged or was made with another version.")
    if not (ARGON2_MEMORY_RANGE[0] <= memory <= ARGON2_MEMORY_RANGE[1]
            and ARGON2_PASSES_RANGE[0] <= passes <= ARGON2_PASSES_RANGE[1]
            and ARGON2_LANES_RANGE[0] <= lanes <= ARGON2_LANES_RANGE[1]
            and memory >= 8 * lanes):
        raise UnsupportedFormatError("This content cannot be opened. It is damaged or was made with another version.")
    salt = data[pos:pos + SALT_SIZE]
    pos += SALT_SIZE
    check = data[pos:pos + CHECK_SIZE]
    pos += CHECK_SIZE
    nonce = data[pos:pos + NONCE_SIZE]
    pos += NONCE_SIZE
    body = data[pos:]
    if not TAG_SIZE <= len(body) <= _MAX_PLAINTEXT[content_type] + TAG_SIZE:
        raise UnsupportedFormatError("The content is damaged or incomplete. Ask for it again.")
    return _Parsed(content_type, kind, (memory, passes, lanes), salt, check, nonce,
                   data[:pos], body)


def fss3_content_type(data: bytes) -> int:
    """Content type from the public header (raises if this app cannot open it)."""
    return _parse(data).content_type


def _kdf_info(purpose: bytes, prefix: bytes) -> bytes:
    return FSS3_MAGIC + bytes([len(purpose)]) + purpose + prefix


def _derive(ikm: bytes, salt: bytes, prefix: bytes) -> Tuple[bytes, bytes]:
    """AES key and check value, from independent HKDF-SHA-256 outputs."""
    key = HKDF(hashes.SHA256(), KEY_SIZE, salt, _kdf_info(b"aes-256-gcm key", prefix)).derive(ikm)
    check = HKDF(hashes.SHA256(), CHECK_SIZE, salt, _kdf_info(b"check value", prefix)).derive(ikm)
    return key, check


def _argon2(password_bytes: bytes, salt: bytes, params: Tuple[int, int, int]) -> bytes:
    memory, passes, lanes = params
    return Argon2id(salt=salt, length=KEY_SIZE, iterations=passes, lanes=lanes,
                    memory_cost=memory).derive(password_bytes)


def _check_plaintext(content_type: int, plaintext: bytes) -> None:
    if len(plaintext) > _MAX_PLAINTEXT[content_type]:
        raise FSS3Error("The content exceeds the size limit for its type.")
    if content_type == CONTENT_TEXT:
        try:
            plaintext.decode("utf-8")
        except UnicodeDecodeError:
            raise FSS3Error("Text content must be UTF-8.") from None
    else:
        pos = plaintext[:FSS3_MAX_FILE_NAME_BYTES + 1].find(b"\x00")
        if pos <= 0:
            raise DamagedDataError("The file name in the content is not valid.")
        try:
            plaintext[:pos].decode("utf-8")
        except UnicodeDecodeError:
            raise DamagedDataError("The file name in the content is not valid.") from None


def fss3_encrypt(plaintext: bytes, content_type: int, password: str,
                 password_kind: int = PASSWORD_FREE) -> bytes:
    """Password mode. password_kind is PASSWORD_PASSPHRASE only for an unmodified
    passphrase from generate_passphrase(); anything else is PASSWORD_FREE."""
    if content_type not in _APP_CONTENT_TYPES:
        raise FSS3Error("Unknown content type.")
    if password_kind not in _PASSWORD_KINDS:
        raise FSS3Error("Unknown password kind.")
    check_password_policy(password)
    if password_kind == PASSWORD_PASSPHRASE and not _is_generated_passphrase(password):
        raise PasswordPolicyError("This is not a generated passphrase.")
    plaintext = bytes(plaintext)
    _check_plaintext(content_type, plaintext)
    salt = secrets.token_bytes(SALT_SIZE)
    params = (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES)
    prefix = _fixed_prefix(MODE_PASSWORD, content_type)
    head = prefix + _PASSWORD_BLOCK.pack(password_kind, *params) + salt
    ikm = _argon2(_password_bytes(password, password_kind), salt, params)
    key, check = _derive(ikm, salt, prefix)
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = head + check + nonce
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def fss3_decrypt(container: bytes, password: str) -> Tuple[int, bytes]:
    """Open a password container. Returns (content_type, plaintext). The check
    value tells a wrong password apart from damaged data before the content is
    touched; nothing partial is ever returned."""
    p = _parse(container)
    if not password:
        raise FSS3Error("This content is protected with a password.")
    if len(_nfc(password)) > PASSWORD_MAX_LENGTH:
        raise WrongSecretError('The password is not correct.')
    prefix = p.header[:_COMMON.size]
    ikm = _argon2(_password_bytes(password, p.password_kind), p.salt, p.argon2)
    key, check = _derive(ikm, p.salt, prefix)
    if not hmac.compare_digest(check, p.check):
        raise WrongSecretError('Wrong password.')
    try:
        plaintext = AESGCM(key).decrypt(p.nonce, p.body, p.header)
    except InvalidTag:
        raise DamagedDataError('The content is damaged or has been altered.') from None
    try:
        _check_plaintext(p.content_type, plaintext)
    except FSS3Error:
        raise DamagedDataError("The content is damaged. Ask for it again.") from None
    return p.content_type, plaintext


def fss3_file_plaintext(name: str, data: bytes) -> bytes:
    """Plaintext of a file container, as File Secure Suite writes it: name | 0x00 | bytes."""
    raw = name.replace("\\", "/").rsplit("/", 1)[-1].encode("utf-8")
    if not 0 < len(raw) <= FSS3_MAX_FILE_NAME_BYTES or b"\x00" in raw:
        raise FSS3Error("The file name is not valid.")
    return raw + b"\x00" + bytes(data)


def password_problem(password: str) -> Optional[str]:
    """The only hard rule (as in File Secure Suite 3): 12-128 characters.
    None if acceptable, else the reason."""
    try:
        check_password_policy(password or '')
    except PasswordPolicyError as e:
        return str(e)
    return None


# ---------------------------------------------------------------------------
# Chat
# ---------------------------------------------------------------------------
#
# A chat message travels in a few frames:
#   SL3|<kind>|<id><part><total>|<slice>
# kind  O = open text (not encrypted)
#       A = password: an FSS3 password container of the text (Base64) - the
#           same format File Secure Suite 3 uses for text
# (K and R were the RSA chat of SonarLink 3.3.5 and earlier: they are only
# recognized, to say that this chat is no longer supported.)
# <id> is 2 random characters per message, so a computer ignores the echo of
# its own messages; <part> and <total> are single digits.

CHAT_PREFIX_LEN = len('SL3|A|ab13|')
CHAT_SLICE = FRAME_TEXT_LIMIT - CHAT_PREFIX_LEN
CHAT_MAX_FRAMES = {'O': 3, 'A': 3, 'R': 3, 'K': 7}
CHAT_MESSAGE_TIMEOUT = 40.0
_ID_ALPHABET = 'abcdefghijkmnpqrstuvwxyz23456789'


def _split_text_by_bytes(text: str, limit: int) -> list:
    """Slices of at most `limit` UTF-8 bytes, never cut inside a character."""
    slices, current, size = [], '', 0
    for ch in text:
        n = len(ch.encode('utf-8'))
        if size + n > limit:
            slices.append(current)
            current, size = '', 0
        current += ch
        size += n
    if current:
        slices.append(current)
    return slices


def _b64_slices(blob: bytes) -> list:
    encoded = base64.b64encode(blob).decode('ascii')
    return [encoded[i:i + CHAT_SLICE] for i in range(0, len(encoded), CHAT_SLICE)]


def frames_for(kind: str, slices: list) -> tuple:
    if len(slices) > CHAT_MAX_FRAMES[kind]:
        raise SonarError(f'The message is too long. It needs {len(slices)} packets and the '
                         f'limit is {CHAT_MAX_FRAMES[kind]}. Shorten it or split it.')
    message_id = ''.join(secrets.choice(_ID_ALPHABET) for _ in range(2))
    total = len(slices)
    return message_id, [f'SL3|{kind}|{message_id}{i + 1}{total}|{s}' for i, s in enumerate(slices)]


def packets_needed(text: str, mode: str) -> int:
    """Packets a chat message needs, without encrypting it (live counter)."""
    text = text.strip()
    if not text:
        return 0
    raw = text.encode('utf-8')
    if mode == 'open':
        return len(_split_text_by_bytes(text, FRAME_TEXT_LIMIT))
    size = FSS3_OVERHEAD + len(raw)
    return (4 * ((size + 2) // 3) + CHAT_SLICE - 1) // CHAT_SLICE


class ChatAssembler:
    """Collects frames into chat messages; ignores the echo of our own."""

    def __init__(self):
        self.pending = {}
        self.own_ids = set()

    def feed(self, text: str):
        """None, or (kind, payload) for a completed message."""
        m = re.fullmatch(r'SL3\|([OAKR])\|([a-z2-9]{2})([1-9])([1-9])\|(.*)', text.strip(), re.S)
        if not m:
            return None
        kind, message_id = m.group(1), m.group(2)
        part, total, data = int(m.group(3)), int(m.group(4)), m.group(5)
        if message_id in self.own_ids or part > total or total > CHAT_MAX_FRAMES[kind]:
            return None
        key = (kind, message_id)
        entry = self.pending.setdefault(key, {'total': total, 'parts': {}, 'time': 0.0})
        entry['parts'][part] = data
        entry['time'] = time.monotonic()
        if len(entry['parts']) == entry['total']:
            del self.pending[key]
            return kind, ''.join(entry['parts'][i] for i in range(1, total + 1))
        return None

    def expired(self) -> list:
        now = time.monotonic()
        gone = [k for k, e in self.pending.items() if now - e['time'] > CHAT_MESSAGE_TIMEOUT]
        result = [(k[0], len(self.pending[k]['parts']), self.pending[k]['total']) for k in gone]
        for k in gone:
            del self.pending[k]
        return result


# ---------------------------------------------------------------------------
# Widgets
# ---------------------------------------------------------------------------

def transfer_name(name: str) -> str:
    """A file name carried with the content: no folders, safe characters,
    at most NAME_MAX_BYTES bytes, extension kept."""
    name = os.path.basename(name.replace('\\', '/'))
    name = ''.join(c if c.isprintable() and c not in '<>:"/\\|?*' else '_' for c in name).strip()
    stem, ext = os.path.splitext(name or 'file')
    while len((stem + ext).encode('utf-8')) > NAME_MAX_BYTES and stem:
        stem = stem[:-1]
    stem = stem.strip(' .') or 'file'
    reserved = {'CON', 'PRN', 'AUX', 'NUL'} | {f'{p}{n}' for p in ('COM', 'LPT') for n in range(1, 10)}
    if stem.split('.')[0].upper() in reserved:
        stem = '_' + stem
    return stem + ext


def contains_private_key(data: bytes) -> bool:
    return b'PRIVATE KEY' in data or b'PRIVATE-KEY' in data


def private_key_unprotected(data: bytes) -> bool:
    """True if the data holds a PEM private key WITHOUT its own password: never sent or
    hidden. (An FSS3 private key file, .fss3key, always has its own password.)"""
    return contains_private_key(data) and not (b'BEGIN ENCRYPTED PRIVATE KEY' in data
                                               or b'Proc-Type: 4,ENCRYPTED' in data)


UNPROTECTED_KEY_MESSAGE = ('This private key has no password of its own. Protect it with a password in File '
                           'Secure Suite, then try again.')


def send_limit(name: str) -> int:
    """Size limit of a file sent over sound: 1 KB for text, 4 KB for key files, about 4.4 KB for
    an .fss3 already encrypted (it travels as it is, in at most 55 packets)."""
    low = name.lower()
    if low.endswith('.txt'):
        return TXT_MAX_BYTES
    if low.endswith('.fss3'):
        return FSS3_FILE_MAX_BYTES
    return KEY_FILE_MAX_BYTES


def load_send_file(path: str) -> tuple:
    """(name, data) of a small file to send: a text file (.txt, up to 1 KB) or a key
    file (.pem, .fss3pub, .fss3key, up to 4 KB). Key files are ordinary files here."""
    ext = os.path.splitext(path)[1].lower()
    if ext not in SEND_EXTENSIONS:
        raise SonarError('Only text files (.txt), key files (.pem, .fss3pub, .fss3key) and .fss3 files '
                         'encrypted with a password can be sent over sound.')
    name = transfer_name(path)
    limit = send_limit(name)
    try:
        reject_links(path)
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise SonarError('This is not an ordinary file.')
        size = info.st_size
        flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
        with os.fdopen(os.open(path, flags), 'rb') as f:
            head = f.read(64 * 1024)   # enough to recognize a private key in any file
    except ValueError as e:
        raise SonarError(str(e))
    except OSError as e:
        raise SonarError(f'Could not read the file. {e}')
    # The private-key block is reported first: it matters more than the size.
    if private_key_unprotected(head):
        raise SonarError(UNPROTECTED_KEY_MESSAGE)
    if size > limit:
        raise SonarError(f'This file is {size} bytes. The limit for this type is {limit} bytes. '
                         'Send it in another way, for example with QRVaultLink.')
    if size == 0:
        raise SonarError('This file is empty.')
    if ext == '.fss3':
        ready_fss3_container(head[:size])
    return name, head[:size]


def ready_fss3_container(data: bytes) -> bytes:
    """An .fss3 made by File Secure Suite 3, FSS3 Mobile, QRVaultLink or SonarLink with a password
    (a text or a file): it is sent as it is, with no second encryption."""
    if bytes(data[:4]) != b'FSS3':
        if bytes(data[:4]) == b'FSS2':
            raise SonarError('This file uses the FSS2 format. Open it in File Secure Suite 3 on a '
                             'computer and encrypt it again.')
        raise SonarError('This file does not contain FSS3 content.')
    content_type = fss3_content_type(bytes(data))
    if content_type not in (CONTENT_TEXT, CONTENT_FILE):
        raise SonarError('This is a key or a message with attached files. Open it in File Secure Suite 3.')
    return bytes(data)


# ---------------------------------------------------------------------------
# Texts of the ecosystem (File Secure Suite 3, SonarLink, QRVaultLink)
# The same code is in the three desktop apps (and in Java in the three mobile apps):
# a text copied from a normal QR reader (QRVaultLink QR) or from a normal ggwave
# receiver (SonarLink packets) gives back the FSS3 container, or the content when
# it was not encrypted. The formats of QR codes and packets do not change.
# ---------------------------------------------------------------------------

ECO_B45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
ECO_MAX_BLOB = 300 * 1024
ECO_MAX_TEXT = 2 * 1024 * 1024
_ECO_SL_CHAT = re.compile(r'SL3\|([AKR])\|([a-z2-9]{2})([1-9])([1-9])\|([A-Za-z0-9+/=]*)')
_ECO_SL_HEAD = re.compile(r'SL3\|H\|([A-Z0-9]{2,4})\|(\d{2})\|([0-9a-fA-F]{64})')
_ECO_SL_DATA = re.compile(r'SL3\|D\|(\d{2})\|([A-Za-z0-9+/=]+)')


class EcoTextError(ValueError):
    """A SonarLink or QRVaultLink text that cannot be used (incomplete, damaged, old)."""


def _eco_b45decode(text: str) -> bytes:
    out = bytearray()
    try:
        for i in range(0, len(text), 3):
            chunk = text[i:i + 3]
            vals = [ECO_B45.index(c) for c in chunk]
            if len(vals) == 3:
                n = vals[0] + vals[1] * 45 + vals[2] * 2025
                if n > 0xFFFF:
                    raise ValueError
                out += bytes((n >> 8, n & 0xFF))
            elif len(vals) == 2:
                n = vals[0] + vals[1] * 45
                if n > 0xFF:
                    raise ValueError
                out.append(n)
            else:
                raise ValueError
    except ValueError:
        raise EcoTextError('The text of the QR code is damaged. Copy it again from the QR reader.') from None
    return bytes(out)


def _eco_gunzip(data: bytes) -> bytes:
    import zlib
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, ECO_MAX_BLOB + 1)
    if len(out) > ECO_MAX_BLOB or d.unconsumed_tail:
        raise EcoTextError('The QR content is too large.')
    return out


def _eco_name(raw: str) -> str:
    name = (raw or '').replace('\\', '/').split('/')[-1]
    name = ''.join('_' if ord(c) < 32 or c in '<>:"/\\|?*\x7f' else c for c in name).strip().rstrip('.')
    return name if name not in ('', '..') else 'file'


def _eco_check_fss3(blob: bytes, source: str, allow_fss2: bool = False) -> bytes:
    if blob[:4] == b'FSS2':
        if allow_fss2:
            return blob
        raise EcoTextError((f"This content uses the FSS2 format of an earlier {source}. Open it in File Secure "
                            'Suite 3 on a computer.'))
    if blob[:4] != b'FSS3' or len(blob) < 8:
        raise EcoTextError(f"This {source} text does not contain FSS3 content.")
    return blob


def _eco_qr_blocks(text: str):
    """[(meta, body)] for every QRVaultLink QR text in the paste."""
    blocks, meta, body = [], None, []
    for line in text.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        head = None
        s = line.strip()
        if s.startswith('{') and s.endswith('}') and '"id"' in s:
            try:
                head = json.loads(s)
            except ValueError:
                head = None
        if isinstance(head, dict) and 'q' in head:
            if meta is not None:
                blocks.append((meta, ''.join(body)))
            meta, body = head, []
        elif meta is not None:
            body.append(line.replace('\x00', ''))
    if meta is not None:
        blocks.append((meta, ''.join(body)))
    return blocks


def _eco_qr(blocks, allow_fss2: bool = False) -> dict:
    groups = {}
    for meta, body in blocks:
        if meta.get('q') == 1 or meta.get('v') == 1:
            raise EcoTextError(('This is a QR code of QRVaultLink 1.0. Open it with '
                                'QRVaultLink.'))
        if meta.get('q') != 2:
            raise EcoTextError('Unknown QRVaultLink QR code.')
        if meta.get('f') == 1:
            raise EcoTextError('This is a single frame of an animated QR. Read the whole animation with '
                               'QRVaultLink.')
        i, t = meta.get('i'), meta.get('t')
        if not isinstance(i, int) or not isinstance(t, int) or not 1 <= i <= t <= 120:
            raise EcoTextError('The text of the QR code has invalid numbers.')
        g = groups.setdefault(str(meta.get('id', ''))[:64], {'meta': meta, 't': t, 'parts': {}})
        if g['t'] != t:
            raise EcoTextError('These parts belong to different sets.')
        g['parts'][i] = body.rstrip('\n')
    complete = [g for g in groups.values() if len(g['parts']) == g['t']]
    if not complete:
        g = next(iter(groups.values()))
        missing = [n for n in range(1, g['t'] + 1) if n not in g['parts']]
        shown = ', '.join(str(n) for n in missing[:20]) + ('…' if len(missing) > 20 else '')
        raise EcoTextError((f"Only {len(g['parts'])} of {g['t']} QR codes of this set were pasted. Still missing: {shown}. Paste "
                            'all of them together.'))
    if len(complete) > 1:
        raise EcoTextError('The text contains more than one set of QR codes. Paste one set at a time.')
    g = complete[0]
    meta = g['meta']
    if meta.get('e') == 'b45':
        blob = b''.join(_eco_b45decode(g['parts'][n]) for n in range(1, g['t'] + 1))
    else:
        try:
            blob = base64.b64decode(''.join(g['parts'][n] for n in range(1, g['t'] + 1)), validate=True)
        except (ValueError, TypeError):
            raise EcoTextError('The text of the QR code is damaged. Copy it again from the QR reader.') from None
    if len(blob) > ECO_MAX_BLOB:
        raise EcoTextError('The QR content is too large.')
    if hashlib.sha256(blob).hexdigest()[:16] != str(meta.get('h', '')):
        raise EcoTextError('The text failed the integrity check. Copy it again from the QR reader.')
    alg = meta.get('a')
    if alg == 'R':
        raise EcoTextError(('These QR codes were made with an earlier QRVaultLink for a public key (RSA). '
                            'This version does not use keys.'))
    if alg == 'A':
        return {'source': 'QRVaultLink', 'container': _eco_check_fss3(blob, 'QRVaultLink', allow_fss2)}
    if alg != 'N':
        raise EcoTextError('Unknown QR content.')
    data = _eco_gunzip(blob) if meta.get('c') == 1 else blob
    is_file = meta.get('k') == 'f'
    return {'source': 'QRVaultLink', 'plain': data, 'file': is_file,
            'name': _eco_name(str(meta.get('n', ''))) if is_file else ''}


def _eco_sonarlink(text: str, allow_fss2: bool = False) -> dict:
    heads = _ECO_SL_HEAD.findall(text)
    datas = _ECO_SL_DATA.findall(text)
    if heads or datas:
        if not heads:
            raise EcoTextError(('The first SonarLink packet (SL3|H) is missing. Paste all the packets, from the'
                                ' first to the last.'))
        kind, count, digest = heads[-1]
        if kind in ('PUB', 'PRV') or (kind == 'FS2' and not allow_fss2):
            raise EcoTextError(('This was sent by an earlier SonarLink with the FSS2 format or RSA keys. An '
                                'FSS2 file can be opened in File Secure Suite 3 on a computer.'))
        count = int(count)
        parts = {}
        for index, piece in datas:
            index = int(index)
            if index < count:
                parts[index] = piece
        missing = [n + 1 for n in range(count) if n not in parts]
        if missing:
            shown = ', '.join(str(n) for n in missing[:20]) + ('…' if len(missing) > 20 else '')
            raise EcoTextError((f"Only {count - len(missing)} of {count} SonarLink packets were pasted. Still missing: {shown}. Ask the "
                                'sender to repeat the transmission.'))
        try:
            payload = base64.b64decode(''.join(parts[n] for n in range(count)), validate=True)
        except (ValueError, TypeError):
            raise EcoTextError('The SonarLink packets are damaged. Ask the sender to repeat the transmission.') from None
        if hashlib.sha256(payload).hexdigest() != digest.lower():
            raise EcoTextError(('The integrity check failed because a packet was received incorrectly. Ask the '
                                'sender to repeat the transmission.'))
        if kind in ('FS3', 'FS2'):
            return {'source': 'SonarLink', 'container': _eco_check_fss3(payload, 'SonarLink', allow_fss2)}
        if kind == 'TXT':
            name, sep, data = payload.partition(b'\x00')
            if not sep:
                raise EcoTextError('The SonarLink file has no name.')
            return {'source': 'SonarLink', 'plain': data, 'file': True,
                    'name': _eco_name(name.decode('utf-8', errors='replace'))}
        raise EcoTextError(f'Unknown SonarLink content ({kind}).')
    chats = _ECO_SL_CHAT.findall(text)
    messages = {}
    for kind, mid, i, n, piece in chats:
        m = messages.setdefault(mid, {'kind': kind, 'n': int(n), 'parts': {}})
        if m['n'] != int(n) or m['kind'] != kind:
            raise EcoTextError('These packets belong to different SonarLink messages.')
        m['parts'][int(i)] = piece
    complete = [m for m in messages.values() if len(m['parts']) == m['n']]
    if not complete:
        m = next(iter(messages.values()))
        missing = [k for k in range(1, m['n'] + 1) if k not in m['parts']]
        raise EcoTextError((f"Only {len(m['parts'])} of {m['n']} packets of this SonarLink message were pasted. Still missing: "
                            f"{', '.join((str(k) for k in missing))}."))
    if len(complete) > 1:
        raise EcoTextError('The text contains more than one SonarLink message. Paste one at a time.')
    m = complete[0]
    if m['kind'] in ('K', 'R'):
        raise EcoTextError(('This message comes from an RSA chat of an earlier SonarLink. This version does'
                            ' not use keys.'))
    try:
        blob = base64.b64decode(''.join(m['parts'][k] for k in range(1, m['n'] + 1)), validate=True)
    except (ValueError, TypeError):
        raise EcoTextError('The SonarLink packets are damaged. Ask the sender to repeat the transmission.') from None
    return {'source': 'SonarLink', 'container': _eco_check_fss3(blob, 'SonarLink', allow_fss2)}


def _eco_qr_repair(text: str, allow_fss2: bool = False) -> Optional[dict]:
    """A QR text changed by the reader that copied it: header and data joined in one line, line
    breaks turned into spaces, curly quotes, non-breaking spaces. Every attempt must pass the
    SHA-256 of the set, so a wrong repair is never accepted. None if this is no QR text."""
    text = re.sub('[\u200b\u200e\u200f\u2060\ufeff\x00]', '', text)
    text = re.sub('[\u00a0\u202f\u2007]', ' ', text)
    decoder = json.JSONDecoder()
    versions = [text]
    if re.search('[\u201c\u201d\u201e\u00ab\u00bb]', text):
        versions.append(re.sub('[\u201c\u201d\u201e\u00ab\u00bb]', '"', text))
    problem = None
    for version in versions:
        found, pos = [], version.find('{')           # (start, end of the header, header)
        tries = 0
        while pos >= 0 and len(found) <= 120 and tries < 500:
            tries += 1
            try:
                head, end = decoder.raw_decode(version, pos)
            except ValueError:
                head, end = None, pos + 1
            if isinstance(head, dict) and 'q' in head and 'id' in head:
                found.append((pos, end, head))
            else:
                end = pos + 1
            pos = version.find('{', end)
        if not found:
            continue
        stops = [f[0] for f in found[1:]] + [len(version)]
        raw = [(head, version[end:stop]) for (_start, end, head), stop in zip(found, stops)]
        for lead in (True, False):                   # the line break after the header became a space?
            for tail in ('keep', 'strip', 'pad', 'strip+pad'):   # spaces at the end of the data
                blocks = []
                for head, body in raw:
                    body = body.replace('\r', '')
                    if lead and body[:1] in (' ', '\n'):
                        body = body[1:]
                    body = body.replace('\n', '')
                    if tail.startswith('strip'):
                        body = body.rstrip(' ')
                    if tail.endswith('pad') and len(body) % 3:
                        body += ' ' * (3 - len(body) % 3)
                    blocks.append((head, body))
                try:
                    return _eco_qr(blocks, allow_fss2)
                except EcoTextError as e:
                    problem = problem or e
    if problem:
        raise problem
    return None


def eco_parse(text, allow_fss2: bool = False) -> Optional[dict]:
    """None if the text is neither SonarLink packets nor a QRVaultLink QR text.
    Otherwise {'source', 'container': FSS3 bytes} or, when it was not encrypted,
    {'source', 'plain': bytes, 'file': bool, 'name': str}. EcoTextError if it is
    one of them but incomplete, damaged or from an older version. allow_fss2 (File
    Secure Suite 3 desktop, which still reads FSS2): an old FSS2 container is returned."""
    if not isinstance(text, str) or len(text) > ECO_MAX_TEXT:
        return None
    if 'SL3|' in text and (_ECO_SL_HEAD.search(text) or _ECO_SL_DATA.search(text)
                           or _ECO_SL_CHAT.search(text)):
        return _eco_sonarlink(text, allow_fss2)
    if '"q"' in text and '"id"' in text:
        blocks = _eco_qr_blocks(text)
        if blocks:
            try:
                return _eco_qr(blocks, allow_fss2)
            except EcoTextError as first:
                try:
                    repaired = _eco_qr_repair(text, allow_fss2)
                except EcoTextError:
                    repaired = None
                if repaired is None:
                    raise first
                return repaired
    if '{' in text and re.search('["\u201c\u201d\u201e\u00ab\u00bb]q["\u201c\u201d\u201e\u00ab\u00bb]', text):
        return _eco_qr_repair(text, allow_fss2)
    return None


ECO_BEGIN = '-----BEGIN FSS3 MESSAGE-----'
ECO_END = '-----END FSS3 MESSAGE-----'


def eco_fss3_armor(container: bytes) -> str:
    """The FSS3 block (as File Secure Suite 3 writes it): Base64 in lines of 76 characters."""
    body = base64.b64encode(bytes(container)).decode('ascii')
    lines = [body[i:i + 76] for i in range(0, len(body), 76)]
    return '\n'.join([ECO_BEGIN, *lines, ECO_END]) + '\n'


def eco_fss3_from_text(text) -> Optional[bytes]:
    """The FSS3 container of an FSS3 block (also inside a longer text, also quoted with '>')
    or of a one-line Base64; None if the text holds neither."""
    if not isinstance(text, str) or len(text) > ECO_MAX_TEXT:
        return None
    start = text.find(ECO_BEGIN)
    if start >= 0:
        end = text.find(ECO_END, start + len(ECO_BEGIN))
        if end < 0:
            raise EcoTextError('The FSS3 message is incomplete. Copy it again, including the END line.')
        lines = text[start + len(ECO_BEGIN):end].splitlines()
        body = ''.join(re.sub(r'^[\s>]*', '', line).strip() for line in lines)
    else:
        body = ''.join(text.split())
        if not body.startswith('RlNTM'):          # Base64 of "FSS3" / "FSS2"
            return None
    try:
        data = base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        raise EcoTextError('The FSS3 message is damaged. Copy it again.') from None
    if data[:4] not in (b'FSS3', b'FSS2'):
        return None
    return data


def eco_read_text(text) -> Optional[dict]:
    """Any text of the ecosystem: an FSS3 block or Base64, SonarLink packets, a QRVaultLink
    QR text. Same result as eco_parse (source 'FSS3' for a block); None if none of them."""
    container = eco_fss3_from_text(text)
    if container is not None:
        return {'source': 'FSS3', 'container': _eco_check_fss3(container, 'FSS3')}
    return eco_parse(text)



def text_file_payload(name: str, data: bytes) -> bytes:
    """Same layout File Secure Suite uses inside encrypted files: name, NUL, content."""
    return name.encode('utf-8') + b'\x00' + data


def split_file_payload(payload: bytes) -> tuple:
    parts = payload.split(b'\x00', 1)
    if len(parts) != 2 or not 0 < len(parts[0]) <= 255:
        raise SonarError('The received file has no valid name.')
    return transfer_name(parts[0].decode('utf-8', errors='replace')), parts[1]


def save_received_file(name: str, data: bytes) -> tuple:
    """(path, False): saved at once, sender's name plus date and time."""
    return save_received(RECEIVED_FILES_DIR, transfer_name(name), data)


def readable_text(data: bytes) -> Optional[str]:
    """The content as text when it is UTF-8 text (shown on screen), else None."""
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 32 and c not in '\r\n\t' for c in text):
        return None
    return text


# ---------------------------------------------------------------------------
# WAV steganography (hide an encrypted message or small file inside a 16-bit PCM WAV)
# ---------------------------------------------------------------------------
#
# The secret is first encrypted as an FSS3 text or file container (password, the same
# format File Secure Suite 3 writes), then its bytes are written into the
# least significant bit of the cover audio samples: the sound is unchanged to
# the ear and the file decodes only from the file itself, not by listening.
# A small header (magic, length, SHA-256) lets the reader find it and check it.

MAX_SECRET_BYTES = 2 * 1024 * 1024        # 2 MB limit for the file to hide
MAX_MESSAGE_CHARS = 100_000               # limit of a hidden message
MAX_CARRIER_BYTES = 400 * 1024 * 1024     # refuse absurd cover files
STEGO_MAGIC = b'SLW1'
STEGO_VERSION = 1
STEGO_HEADER = struct.Struct('>4sBBI32s')  # magic, version, flags, payload length, SHA-256
STEGO_HEADER_BITS = STEGO_HEADER.size * 8  # 336

# Executables and scripts are never hidden or extracted, to avoid smuggling malware.
EXECUTABLE_EXTS = {
    '.exe', '.com', '.scr', '.pif', '.cpl', '.msi', '.msix', '.msp', '.dll', '.ocx', '.sys', '.drv',
    '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.reg',
    '.lnk', '.url', '.scf',
    '.sh', '.bash', '.command', '.app', '.bin', '.run', '.elf', '.apk', '.jar', '.deb', '.rpm',
    '.py', '.pyc', '.pyw', '.pl', '.rb', '.php',
}
MACRO_OFFICE_EXTS = {'.docm', '.dotm', '.xlsm', '.xltm', '.xlsb', '.xlam',
                     '.pptm', '.potm', '.ppam', '.sldm'}
ARCHIVE_EXTS = {'.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.iso', '.cab'}


def _looks_executable(data: bytes) -> bool:
    if data[:2] == b'MZ':                       # Windows programs (.exe/.dll/.scr…)
        return True
    if data[:4] == b'\x7fELF':                  # Linux/Unix ELF
        return True
    if data[:2] == b'#!':                        # shebang script
        return True
    if data[:4] in (b'\xca\xfe\xba\xbe', b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf',
                    b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe'):   # Mach-O (macOS)
        return True
    return False


def ensure_not_executable(name: str, data: bytes):
    """Blocks programs and scripts, by extension and by file signature (so renaming
    does not help)."""
    ext = os.path.splitext(name)[1].lower()
    if ext in EXECUTABLE_EXTS or _looks_executable(data):
        raise SonarError('Programs and scripts are not accepted for security reasons.')


def check_received(name: str, data: bytes):
    """What is never saved, however it arrives (sound, pasted text, WAV): programs and scripts,
    and a private key without its own password."""
    ensure_not_executable(name, data)
    if private_key_unprotected(data):
        raise SonarError('This private key has no password of its own. It was not saved. Ask the sender '
                         'to protect it with a password in File Secure Suite.')


def risky_file_note(name: str) -> str:
    """A warning for files that are allowed but may carry code; empty otherwise."""
    ext = os.path.splitext(name)[1].lower()
    if ext in MACRO_OFFICE_EXTS:
        return 'This Office file can contain macros. Open it only if you trust the sender.'
    if ext in ARCHIVE_EXTS:
        return 'This is an archive. Its content is not checked and may include programs.'
    return ''


def carrier_capacity_bytes(n_samples: int) -> int:
    """Payload bytes (the FSS3 blob) that fit at 1 bit per sample, after the header."""
    return max(0, (n_samples - STEGO_HEADER_BITS) // 8)


WAV_FORMAT_MESSAGE = ('This file cannot be used. Choose an uncompressed 16-bit PCM WAV file, not an MP3 or '
                      'another compressed format.')


def _regular_file_size(path: str) -> int:
    """Size of an ordinary file; SonarError for links, folders and unreadable files."""
    try:
        reject_links(path)
        info = os.stat(path)
    except ValueError as e:
        raise SonarError(str(e))
    except OSError as e:
        raise SonarError(f'Could not read the file. {e}')
    if not stat.S_ISREG(info.st_mode):
        raise SonarError('This is not an ordinary file.')
    return info.st_size


def read_wav_samples(path: str):
    """(numpy int16 samples, wave params) for an uncompressed 16-bit PCM WAV."""
    size = _regular_file_size(path)
    if size > MAX_CARRIER_BYTES:
        raise SonarError(f'This WAV file is too large. The limit is {MAX_CARRIER_BYTES // (1024 * 1024)} MB.')
    try:
        with wave.open(path, 'rb') as wf:
            if wf.getcomptype() != 'NONE' or wf.getsampwidth() != 2:
                raise SonarError(WAV_FORMAT_MESSAGE)
            params = wf.getparams()
            frames = wf.readframes(wf.getnframes())
    except (wave.Error, EOFError):
        raise SonarError(WAV_FORMAT_MESSAGE)
    except OSError as e:
        raise SonarError(f'Could not read the file. {e}')
    samples = np.frombuffer(frames, dtype='<i2').copy()
    if samples.size < STEGO_HEADER_BITS + 8:
        raise SonarError('This WAV file is too short to contain hidden data.')
    return samples, params


def hide_blob_in_wav(carrier_path: str, blob: bytes, out_path: str):
    samples, params = read_wav_samples(carrier_path)
    total = samples.size
    payload_bits = len(blob) * 8
    if payload_bits > total - STEGO_HEADER_BITS:
        raise SonarError(f'The cover can hold about {carrier_capacity_bytes(total)} bytes and the content '
                         f'needs {len(blob)}. Choose a longer cover.')
    header = STEGO_HEADER.pack(STEGO_MAGIC, STEGO_VERSION, 0, len(blob),
                               hashlib.sha256(blob).digest())
    u = samples.view(np.uint16)
    hdr_bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))
    u[:STEGO_HEADER_BITS] = (u[:STEGO_HEADER_BITS] & np.uint16(0xFFFE)) | hdr_bits.astype(np.uint16)
    body_bits = np.unpackbits(np.frombuffer(blob, dtype=np.uint8))
    step = (total - STEGO_HEADER_BITS) // payload_bits           # spread across the whole file
    idx = STEGO_HEADER_BITS + np.arange(payload_bits) * step
    u[idx] = (u[idx] & np.uint16(0xFFFE)) | body_bits.astype(np.uint16)
    import io
    buffer = io.BytesIO()
    with wave.open(buffer, 'wb') as wf:
        wf.setnchannels(params.nchannels)
        wf.setsampwidth(2)
        wf.setframerate(params.framerate)
        wf.writeframes(samples.tobytes())
    write_atomic(out_path, buffer.getvalue())   # owner-only, never a half-written file


def reveal_blob_from_wav(carrier_path: str) -> bytes:
    samples, _ = read_wav_samples(carrier_path)
    total = samples.size
    u = samples.view(np.uint16)
    hdr_bits = (u[:STEGO_HEADER_BITS] & 1).astype(np.uint8)
    magic, version, _flags, payload_len, sha = STEGO_HEADER.unpack(np.packbits(hdr_bits).tobytes())
    if magic != STEGO_MAGIC or version != STEGO_VERSION:
        raise SonarError('No hidden content found. This WAV does not contain any, or it was converted, '
                         'compressed or edited and the hidden content was lost.')
    payload_bits = payload_len * 8
    if not 0 < payload_len <= MAX_SECRET_BYTES or payload_bits > total - STEGO_HEADER_BITS:
        raise SonarError('The hidden content is damaged or incomplete.')
    step = (total - STEGO_HEADER_BITS) // payload_bits
    idx = STEGO_HEADER_BITS + np.arange(payload_bits) * step
    blob = np.packbits((u[idx] & 1).astype(np.uint8)).tobytes()[:payload_len]
    if hashlib.sha256(blob).digest() != sha:
        raise SonarError('The integrity check failed. The WAV may have been converted, compressed or '
                         'edited.')
    return blob


def wav_sample_count(path: str) -> int:
    """Number of 16-bit samples in a PCM WAV (all channels), for a capacity estimate
    without loading the whole file. Raises SonarError if it is not usable."""
    _regular_file_size(path)
    try:
        with wave.open(path, 'rb') as wf:
            if wf.getcomptype() != 'NONE' or wf.getsampwidth() != 2:
                raise SonarError(WAV_FORMAT_MESSAGE)
            return wf.getnframes() * wf.getnchannels()
    except (wave.Error, EOFError):
        raise SonarError(WAV_FORMAT_MESSAGE)
    except OSError as e:
        raise SonarError(f'Could not read the file. {e}')


# ---------------------------------------------------------------------------
# Audio
# ---------------------------------------------------------------------------

def audio_available() -> Optional[str]:
    """None if audio works, otherwise a message explaining what is missing."""
    if ggwave is None:
        return 'The ggwave library is missing. Install it with  pip install ggwave-wheels'
    if pyaudio is None:
        return 'The PyAudio library is missing. Install it with  pip install PyAudio'
    return None


def frame_waveform(text: str) -> bytes:
    """Float32 mono samples at 48 kHz for one frame."""
    raw = ggwave.encode(text, protocolId=PROTOCOL_ID, volume=VOLUME)
    return bytes(raw)


def waveform_seconds(waveform: bytes) -> float:
    return len(waveform) / 4 / SAMPLE_RATE


def estimate_seconds(waveforms: list) -> float:
    return sum(waveform_seconds(w) for w in waveforms) + FRAME_GAP_SECONDS * len(waveforms)


def format_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    return f'{seconds // 60} min {seconds % 60:02d} s' if seconds >= 60 else f'{seconds} s'


class AudioLock:
    """Only one audio operation (sending or listening) at a time."""
    owner: Optional[str] = None

    @classmethod
    def acquire(cls, who: str) -> bool:
        if cls.owner is None or cls.owner == who:
            cls.owner = who
            return True
        return False

    @classmethod
    def release(cls, who: str):
        if cls.owner == who:
            cls.owner = None

    @classmethod
    def busy_message(cls) -> str:
        return {'send': 'A file is being sent. Stop the transmission first.',
                'receive': 'The File page is listening. Press Stop listening first.',
                'chat': 'A chat is open. End the chat first.',
                'test': 'The audio test is running. Wait until it ends.'}.get(
                    cls.owner, 'The audio is in use. Try again later.')


def play_waveform(stream, waveform: bytes, stopped) -> bool:
    """Plays in blocks of half a second, so Stop does not wait for the end of the packet (about
    9 seconds). Shorter blocks would only add chances of a gap in the sound. False if stopped."""
    block = SAMPLE_RATE // 2 * 4               # float32 mono
    for start in range(0, len(waveform), block):
        if stopped():
            return False
        stream.write(waveform[start:start + block])
    return True


class SendWorker(QObject):
    progress = Signal(int, int)
    finished = Signal()
    failed = Signal(str)

    def __init__(self, waveforms: list):
        super().__init__()
        self._waveforms = waveforms
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        p = None
        stream = None
        try:
            p = pyaudio.PyAudio()
            stream = p.open(format=pyaudio.paFloat32, channels=1, rate=SAMPLE_RATE,
                            output=True, frames_per_buffer=INPUT_CHUNK)
            total = len(self._waveforms)
            for i, waveform in enumerate(self._waveforms):
                if self._stop:
                    break
                if not play_waveform(stream, waveform, lambda: self._stop):
                    break
                self.progress.emit(i + 1, total)
                end = time.monotonic() + FRAME_GAP_SECONDS
                while time.monotonic() < end and not self._stop:
                    time.sleep(0.05)
        except Exception as e:
            self.failed.emit(f'The speaker could not be used. {e}')
            return
        finally:
            try:
                if stream is not None:
                    stream.stop_stream()
                    stream.close()
            finally:
                if p is not None:
                    p.terminate()
        self.finished.emit()


def input_level(data: bytes) -> float:
    """Microphone level 0-100 (from -60 dBFS to 0 dBFS) for a block of float32 samples."""
    if np is None or not data:
        return 0.0
    samples = np.frombuffer(data, dtype=np.float32)
    rms = float(np.sqrt(np.mean(samples * samples))) if samples.size else 0.0
    db = 20.0 * np.log10(rms + 1e-9)
    return max(0.0, min(100.0, (db + 60.0) * 100.0 / 60.0))


def default_input_name(p) -> str:
    try:
        return str(p.get_default_input_device_info().get('name', '')) or 'default microphone'
    except Exception:
        return 'no microphone found'


class ListenWorker(QObject):
    frame = Signal(str)
    level = Signal(float)
    device = Signal(str)
    failed = Signal(str)
    finished = Signal()

    def __init__(self):
        super().__init__()
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        p = None
        stream = None
        instance = None
        try:
            p = pyaudio.PyAudio()
            self.device.emit(default_input_name(p))
            stream = p.open(format=pyaudio.paFloat32, channels=1, rate=SAMPLE_RATE,
                            input=True, frames_per_buffer=INPUT_CHUNK)
            instance = ggwave.init()
            while not self._stop:
                data = stream.read(INPUT_CHUNK, exception_on_overflow=False)
                result = ggwave.decode(instance, data)
                if result:
                    self.frame.emit(result.decode('utf-8', errors='replace'))
                self.level.emit(input_level(data))
        except Exception as e:
            self.failed.emit(f'The microphone could not be used. {e}')
        finally:
            if instance is not None:
                ggwave.free(instance)
            try:
                if stream is not None:
                    stream.stop_stream()
                    stream.close()
            finally:
                if p is not None:
                    p.terminate()
            self.finished.emit()


AUDIO_TEST_SECONDS = 12.0


class AudioTestWorker(QObject):
    """Plays a short test signal and checks whether this computer's own
    microphone recognizes it: tells a microphone problem from a decoding one."""
    result = Signal(bool, str)
    level = Signal(float)
    failed = Signal(str)
    finished = Signal()

    def __init__(self):
        super().__init__()
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        import threading
        p = out_stream = in_stream = instance = player = None
        try:
            p = pyaudio.PyAudio()
            device = default_input_name(p)
            text = 'SonarLink audio test ' + secrets.token_hex(3)
            waveform = frame_waveform(text)
            in_stream = p.open(format=pyaudio.paFloat32, channels=1, rate=SAMPLE_RATE,
                               input=True, frames_per_buffer=INPUT_CHUNK)
            out_stream = p.open(format=pyaudio.paFloat32, channels=1, rate=SAMPLE_RATE,
                                output=True, frames_per_buffer=INPUT_CHUNK)
            instance = ggwave.init()
            player = threading.Thread(target=self._play, args=(out_stream, waveform), daemon=True)
            player.start()
            peak, heard_other = 0.0, False
            deadline = time.monotonic() + AUDIO_TEST_SECONDS
            while time.monotonic() < deadline and not self._stop:
                data = in_stream.read(INPUT_CHUNK, exception_on_overflow=False)
                lvl = input_level(data)
                peak = max(peak, lvl)
                self.level.emit(lvl)
                decoded = ggwave.decode(instance, data)
                if decoded:
                    if decoded.decode('utf-8', errors='replace') == text:
                        player.join(timeout=5)
                        self.result.emit(True, f'✓ Speaker and microphone work. The test sound was '
                                               f'recognized by {device}.')
                        return
                    heard_other = True
            if self._stop:
                return
            player.join(timeout=5)
            if peak < 8:
                message = (f'✗ {device} received almost no sound. Check that the microphone is '
                           'connected and not muted. In Windows, open Settings, Privacy & security, '
                           'Microphone and allow access for desktop apps.')
            else:
                message = (f'✗ {device} receives sound, but the test sound was not recognized. Raise '
                           'the speaker volume and reduce the background noise. Turn off noise '
                           'suppression and echo cancellation in the microphone settings.')
                if heard_other:
                    message += ' Another SonarLink signal was received during the test.'
            self.result.emit(False, message)
        except Exception as e:
            self.failed.emit(f'The speaker or the microphone could not be used. {e}')
        finally:
            self._stop = True                  # the player thread ends before its stream is closed
            if player is not None:
                player.join(timeout=5)
            if instance is not None:
                ggwave.free(instance)
            for stream in (in_stream, out_stream):
                try:
                    if stream is not None:
                        stream.stop_stream()
                        stream.close()
                except Exception:
                    pass
            if p is not None:
                p.terminate()
            self.finished.emit()

    def _play(self, stream, waveform: bytes):
        try:
            play_waveform(stream, waveform, lambda: self._stop)
        except Exception:
            pass                               # the microphone result tells the user


def start_worker(owner: QObject, worker: QObject) -> QThread:
    """Runs the worker on its own thread. Connect its signals only to methods of widgets, never to
    lambdas: a lambda would run on the audio thread and touch the window from there."""
    thread = QThread(owner)
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    worker.finished.connect(thread.quit)
    worker.failed.connect(thread.quit)
    thread.start()
    return thread


# ---------------------------------------------------------------------------
# Widgets
# ---------------------------------------------------------------------------

def _flash_button_text(button: QPushButton, temporary_text: str, delay_ms: int = 2000):
    original_text = button.text()
    button.setText(temporary_text)
    QTimer.singleShot(delay_ms, lambda: button.setText(original_text)
                      if button.text() == temporary_text else None)


_MARKUP = re.compile(r'<(b|i|u|br|a)\b', re.IGNORECASE)


def _label(text: str, name: str = 'fieldNote', state: str = '') -> QLabel:
    label = QLabel(text)
    # Formatting only for the program's own fixed texts written with <b>, <i>...:
    # every other label shows its text as it is, so a name or a text that comes
    # from a QR code, a sound transmission or a pasted text can never be shown
    # as formatted HTML (fake warnings, pictures).
    label.setTextFormat(Qt.TextFormat.RichText if _MARKUP.search(text)
                        else Qt.TextFormat.PlainText)
    label.setObjectName(name)
    label.setWordWrap(True)
    if state:
        label.setProperty('state', state)
    return label


def _set_state(widget: QWidget, state: str):
    widget.setProperty('state', state)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def collapsible_note(text: str, title: str = 'How it works') -> QWidget:
    """A short 'How it works' link that opens a longer explanation (as in File Secure Suite 3)."""
    wrap = QWidget()
    wrap.setObjectName('transparentRow')
    layout = QVBoxLayout(wrap)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(4)
    toggle = QToolButton()
    toggle.setObjectName('linkButton')
    toggle.setCheckable(True)
    toggle.setCursor(Qt.CursorShape.PointingHandCursor)
    toggle.setText(f'ⓘ {title} ▸')
    label = _label(text)
    label.setVisible(False)
    toggle.toggled.connect(lambda on: (label.setVisible(on),
                                       toggle.setText(f"ⓘ {title} {'▾' if on else '▸'}")))
    layout.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
    layout.addWidget(label)
    return wrap


class StatusStrip(QFrame):
    """Result box: success or error, hidden until something happens."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('statusStrip')
        self.setVisible(False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        self.title_label = QLabel('')
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setObjectName('statusTitle')
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        self.detail_label = QLabel('')
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_label.setObjectName('statusDetail')
        self.detail_label.setWordWrap(True)
        layout.addWidget(self.detail_label)

    def show_success(self, title: str, detail: str = ''):
        self._show('success', title, detail)

    def show_error(self, title: str, detail: str):
        self._show('error', title, detail)

    def show_info(self, title: str, detail: str = ''):
        self._show('', title, detail)

    def _show(self, state: str, title: str, detail: str):
        self.title_label.setText(title)
        self.detail_label.setText(detail)
        self.detail_label.setVisible(bool(detail))
        self.setVisible(True)
        _set_state(self, state)

    def clear(self):
        self.title_label.clear()
        self.detail_label.clear()
        self.setVisible(False)
        _set_state(self, '')


class ListeningMeter(QFrame):
    """Shows that the microphone is listening, its live level and how many
    sound signals were recognized - to tell a microphone problem from a
    decoding problem."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('cardPage')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        self.status = _label('○ Not listening')
        layout.addWidget(self.status)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.bar.setMaximumHeight(10)
        layout.addWidget(self.bar)
        self.detail = _label('')
        layout.addWidget(self.detail)
        self._device = ''
        self._count = 0
        self._last = ''
        self.stop()

    def start(self):
        self._count, self._last = 0, ''
        self.status.setText('● Listening')
        _set_state(self.status, 'ok')
        self._update_detail()

    def stop(self):
        self.status.setText('○ Not listening')
        _set_state(self.status, '')
        self.bar.setValue(0)
        self.detail.setText('')

    def set_device(self, name: str):
        self._device = name
        self._update_detail()

    def set_level(self, value: float):
        self.bar.setValue(int(value))

    def heard(self, *_):
        self._count += 1
        self._last = datetime.datetime.now().strftime('%H:%M:%S')
        self._update_detail()

    def _update_detail(self):
        text = f'Microphone {self._device}'.strip() + f'. Signals recognized {self._count}.'
        if self._last:
            text += f' Last at {self._last}.'
        self.detail.setText(text)


class AudioTestBox(QWidget):
    """'Test speaker and microphone' button with its result."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('cardPage')
        self._worker = None
        self._thread = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        row = QHBoxLayout()
        row.addStretch(1)
        self.button = QPushButton('Test speaker and microphone')
        self.button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.button.clicked.connect(self._start)
        row.addWidget(self.button)
        layout.addLayout(row)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.bar.setMaximumHeight(10)
        self.bar.setVisible(False)
        layout.addWidget(self.bar)
        self.note = _label('Plays a short sound and checks that the microphone of this '
                           'computer recognizes it.')
        layout.addWidget(self.note)

    def _start(self):
        problem = audio_available()
        if problem:
            self.note.setText(problem)
            _set_state(self.note, 'error')
            return
        if not AudioLock.acquire('test'):
            self.note.setText(AudioLock.busy_message())
            _set_state(self.note, 'error')
            return
        self.button.setEnabled(False)
        self.bar.setVisible(True)
        self.note.setText('Testing. This takes up to 12 seconds.')
        _set_state(self.note, '')
        self._worker = AudioTestWorker()
        self._worker.level.connect(self._show_level)
        self._worker.result.connect(self._result)
        self._worker.failed.connect(self._test_failed)
        self._worker.finished.connect(self._ended)
        self._thread = start_worker(self, self._worker)

    def _show_level(self, value: float):
        self.bar.setValue(int(value))

    def _test_failed(self, message: str):
        self._result(False, message)

    def stop(self):
        if self._worker is not None:
            self._worker.stop()

    def _result(self, ok: bool, message: str):
        self.note.setText(message)
        _set_state(self.note, 'ok' if ok else 'error')
        log_operation('AUDIO_TEST', '-', 'SUCCESS' if ok else 'FAILED')

    def _ended(self):
        AudioLock.release('test')
        self._worker = None
        self.button.setEnabled(True)
        self.bar.setVisible(False)


AUDIO_TIPS = ('Keep the two devices about 1 meter apart, in a quiet room and with the volume '
              'high.')
UNRECOVERABLE_WARNING = '⚠ If you lose the password, the content cannot be recovered.'


def estimate_transfer(payload_size: int) -> tuple:
    """(data packets, seconds) for a transfer of payload_size bytes, without building it."""
    b64_len = 4 * ((payload_size + 2) // 3)
    packets = max(1, (b64_len + DATA_CHARS - 1) // DATA_CHARS)
    full = 'SL3|D|00|' + 'A' * DATA_CHARS
    last_len = b64_len - DATA_CHARS * (packets - 1)
    frames = ['SL3|H|PUB|00|' + '0' * 64] + [full] * (packets - 1)
    frames += ['SL3|D|00|' + 'A' * last_len, 'SL3|E']
    return packets, estimate_seconds([frame_waveform(f) for f in frames])


class SendPanel(QWidget):
    """Send a small file over sound: a text file (.txt, up to 1 KB) or a key file
    (.pem, .fss3pub, .fss3key, up to 4 KB), not encrypted or with a password (FSS3).
    Key files are ordinary files here: SonarLink does not read or check keys."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._file = None          # (name, data)
        self._waveforms = []
        self._thread = None
        self._worker = None
        self._stopped = False
        self._sent_label = ''
        self._frames = None        # last built frames: re-sent unchanged so the receiver can merge

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        card = QFrame()
        card.setObjectName('card')
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(8)
        card_layout.addWidget(_label('File to send', 'cardTitle'))
        card_layout.addWidget(_label(
            '• Text file (.txt) up to 1 KB\n'
            '• Key file (.pem, .fss3pub, .fss3key) up to 4 KB\n'
            '• File already encrypted with a password (.fss3) up to 4.4 KB'))
        self.path_edit = QLineEdit()
        self.path_edit.setReadOnly(True)
        self.path_edit.setPlaceholderText(DROP_HINT)
        card_layout.addWidget(self.path_edit)
        choose_row = QHBoxLayout()
        choose_row.addStretch(1)
        self.choose_button = QPushButton('Choose…')
        self.choose_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.choose_button.clicked.connect(self._choose_file)
        self._drop = FileDropFilter(self.load_file, [card, self.path_edit],
                                    enabled=self.choose_button.isEnabled)
        self.clear_button = QPushButton('Clear')
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.clicked.connect(self.reset)
        choose_row.addWidget(self.clear_button)
        choose_row.addWidget(self.choose_button)
        card_layout.addLayout(choose_row)

        self.file_note = _label('')
        self.file_note.setVisible(False)
        card_layout.addWidget(self.file_note)

        # encryption choice
        self.enc_box = QWidget()
        self.enc_box.setObjectName('cardPage')
        enc = QVBoxLayout(self.enc_box)
        enc.setContentsMargins(0, 4, 0, 0)
        enc.setSpacing(6)
        enc.addWidget(_label('Encryption', 'fieldLabel'))
        self.enc_group = QButtonGroup(self)
        self.enc_buttons = {}
        for mode, text in (('open', 'Not encrypted'), ('aes', 'Password (AES)')):
            b = QPushButton(text)
            b.setObjectName('checkToggle')
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            self.enc_group.addButton(b)
            self.enc_buttons[mode] = b
            enc.addWidget(b)
        self.open_page = QWidget()
        self.open_page.setObjectName('cardPage')
        lay = QVBoxLayout(self.open_page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(_label('⚠ Anyone who hears or records the sound can read the file.',
                             state='weak'))
        enc.addWidget(self.open_page)
        self.aes_page = QWidget()
        self.aes_page.setObjectName('cardPage')
        lay = QVBoxLayout(self.aes_page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(_label('Password', 'fieldLabel'))
        self.aes_password = PasswordChooser('Password', confirm=True)
        self.aes_password.changed.connect(self._invalidate)
        lay.addWidget(self.aes_password)
        lay.addWidget(_label('Share the password through a secure channel, never over sound. The file also '
                             'opens in File Secure Suite 3.'))
        lay.addWidget(_label(UNRECOVERABLE_WARNING, state='weak'))
        enc.addWidget(self.aes_page)
        for mode, b in self.enc_buttons.items():
            b.toggled.connect(lambda checked, m=mode: checked and self._enc_changed(m))
        self.enc_buttons['open'].setChecked(True)
        self._enc_changed('open')
        self.enc_box.setVisible(False)
        card_layout.addWidget(self.enc_box)

        self.estimate_label = _label('')
        self.estimate_label.setVisible(False)
        card_layout.addWidget(self.estimate_label)

        self.send_button = QPushButton('Start transmission')
        self.send_button.setObjectName('primaryButton')
        self.send_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.send_button.setEnabled(False)
        self.send_button.clicked.connect(self._start)
        card_layout.addWidget(self.send_button)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.progress.setTextVisible(True)
        card_layout.addWidget(self.progress)
        stop_row = QHBoxLayout()
        stop_row.addStretch(1)
        self.stop_button = QPushButton('Stop transmission')
        self.stop_button.setVisible(False)
        self.stop_button.clicked.connect(self._stop)
        stop_row.addWidget(self.stop_button)
        card_layout.addLayout(stop_row)
        root.addWidget(card)

        self.status = StatusStrip()
        root.addWidget(self.status)

    # -- choosing ----------------------------------------------------------
    def _choose_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, 'Choose the file to send', APP_DIR,
            'Files that can be sent (*.txt *.pem *.fss3pub *.fss3key *.fss3);;Text file (*.txt);;'
            'Key file (*.pem *.fss3pub *.fss3key);;Encrypted with a password (*.fss3)')
        if path:
            self.load_file(path)

    def _invalidate(self, *_):
        self._frames = None

    def load_file(self, path: str):
        self.reset()
        self.path_edit.setText(path)
        try:
            self._file = load_send_file(path)
        except SonarError as e:
            self._file = None
            self.file_note.setText(str(e))
            _set_state(self.file_note, 'error')
            self.file_note.setVisible(True)
            log_operation('SEND', 'file', 'REFUSED', detail=log_reason(e))
            return
        name, data = self._file
        note = f'✓ {name}, {len(data)} bytes.'
        if self.is_ready_fss3():
            self.file_note.setText(note + ' It is already encrypted and opens with its own '
                                          'password.')
            _set_state(self.file_note, 'ok')
            self.file_note.setVisible(True)
            self.enc_box.setVisible(False)
            self._update_estimate()
            return
        if contains_private_key(data) or name.lower().endswith('.fss3key'):
            note += (' This is a private key with its own password. Send it only if necessary and '
                     'never share its password over sound.')
        self.file_note.setText(note)
        _set_state(self.file_note, 'ok')
        self.file_note.setVisible(True)
        self.enc_box.setVisible(True)
        self._update_estimate()

    def _enc_changed(self, mode: str):
        self._frames = None
        self.open_page.setVisible(mode == 'open')
        self.aes_page.setVisible(mode == 'aes')
        self._update_estimate()

    def is_ready_fss3(self) -> bool:
        return bool(self._file) and self._file[0].lower().endswith('.fss3')

    def enc_mode(self) -> str:
        if self.is_ready_fss3():
            return 'ready'
        return 'aes' if self.enc_buttons['aes'].isChecked() else 'open'

    def _payload_size(self) -> int:
        name, data = self._file
        if self.is_ready_fss3():
            return len(data)
        size = len(name.encode('utf-8')) + 1 + len(data)
        if self.enc_mode() == 'aes':
            size += FSS3_OVERHEAD
        return size

    def _update_estimate(self):
        if not self._file:
            return
        if ggwave is None:
            self.estimate_label.setText(audio_available())
            _set_state(self.estimate_label, 'error')
            self.estimate_label.setVisible(True)
            self.send_button.setEnabled(False)
            return
        packets, seconds = estimate_transfer(self._payload_size())
        text = f'{packets} data packets. Estimated time {format_duration(seconds)}.'
        if packets > 21:
            text += (' If some packets are lost, send the file again. The receiver keeps those '
                     'already received.')
        problem = audio_available()
        _set_state(self.estimate_label, '')
        if problem:
            text += '\n' + problem
            _set_state(self.estimate_label, 'error')
        self.estimate_label.setText(text)
        self.estimate_label.setVisible(True)
        self.send_button.setEnabled(problem is None)

    def reset(self):
        if self._worker is not None:
            return
        self._file = None
        self._frames = None
        self._waveforms = []
        self.path_edit.clear()
        for w in (self.file_note, self.estimate_label):
            w.setVisible(False)
            w.setText('')
        _set_state(self.estimate_label, '')
        self.aes_password.clear()
        self.enc_buttons['open'].setChecked(True)
        self.enc_box.setVisible(False)
        self.send_button.setEnabled(False)
        self.progress.setVisible(False)
        self.status.clear()

    def build(self) -> tuple:
        """(frames, audit label). Encrypts with the password when asked."""
        name, data = self._file
        if self.is_ready_fss3():
            return build_frames(TYPE_FSS3, ready_fss3_container(data)), 'file (FSS3, carried as it is)'
        payload = text_file_payload(name, data)
        if self.enc_mode() == 'open':
            return build_frames(TYPE_TEXT_FILE, payload), 'file (not encrypted)'
        if not self.aes_password.refresh():
            raise SonarError(password_problem(self.aes_password.text())
                             or 'Repeat the password to confirm it.')
        blob = fss3_encrypt(payload, CONTENT_FILE, self.aes_password.text(),
                            self.aes_password.kind())
        return build_frames(TYPE_FSS3, blob), 'file (AES)'

    # -- transmission ------------------------------------------------------
    def _start(self):
        if not self._file or self._worker is not None:
            return
        if self._frames is None and self.enc_mode() == 'aes' \
                and not self.aes_password.confirm_weak(self):
            return
        try:
            if self._frames is None:
                # Built once; sending again re-uses the very same packets (same encryption),
                # so the receiver can complete an earlier incomplete transfer.
                self._frames = self.build()
            frames, label = self._frames
        except SonarError as e:
            self.status.show_error('File not sent', str(e))
            return
        if not AudioLock.acquire('send'):
            self.status.show_error('Audio busy', AudioLock.busy_message())
            return
        answer = QMessageBox.question(
            self, 'Start transmission',
            'Is the other device already listening? On the other device, open File, Receive and start '
            'listening.',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            AudioLock.release('send')
            return
        self._sent_label = label
        self._waveforms = [frame_waveform(f) for f in frames]
        self.status.clear()
        self.progress.setRange(0, len(self._waveforms))
        self.progress.setValue(0)
        self.progress.setFormat('Sending %v / %m')
        self.progress.setVisible(True)
        self.stop_button.setVisible(True)
        for b in (self.send_button, self.choose_button, self.clear_button):
            b.setEnabled(False)
        self._stopped = False
        self._worker = SendWorker(self._waveforms)
        self._worker.progress.connect(self._show_progress)
        self._worker.finished.connect(self._done)
        self._worker.failed.connect(self._failed)
        self._thread = start_worker(self, self._worker)

    def _show_progress(self, done: int, _total: int):
        self.progress.setValue(done)

    def _stop(self):
        if self._worker is not None:
            self._stopped = True
            self._worker.stop()

    def _end(self):
        AudioLock.release('send')
        self._worker = None
        self.stop_button.setVisible(False)
        for b in (self.choose_button, self.clear_button):
            b.setEnabled(True)
        self.send_button.setEnabled(bool(self._file))

    def _done(self):
        self._end()
        if self._stopped:
            self.progress.setFormat('Stopped')
            self.status.show_error('Transmission stopped',
                                   'The receiver has only a part of the file. Send it again to complete it.')
            log_operation('SEND', self._sent_label, 'STOPPED')
            return
        self.progress.setFormat('Sent')
        self.status.show_success('File sent', 'The receiver sees whether the file is complete. If some '
                                              'packets are missing, press Start transmission again.')
        log_operation('SEND', self._sent_label, 'SUCCESS')

    def _failed(self, message: str):
        self._end()
        self.progress.setVisible(False)
        self.status.show_error('Transmission failed', message)
        log_operation('SEND', self._sent_label or '-', 'FAILED', detail=log_reason(message))

    def busy(self) -> bool:
        return self._worker is not None


class ReceivePanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._assembler = TransferAssembler()
        self._thread = None
        self._worker = None
        self._file = None          # (name, data) of a received or decrypted file
        self._container = None     # received FSS3 container still to decrypt
        self._encrypted = None     # the FSS3 container received (for "Copy as FSS3 text")
        self._encrypted_path = ''

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        card = QFrame()
        card.setObjectName('card')
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(8)
        card_layout.addWidget(_label('Listening', 'cardTitle'))
        card_layout.addWidget(_label('Start listening before the other device starts sending. Received '
                                     'files are saved automatically and never overwrite others.'))
        self.listen_button = QPushButton('Start listening')
        self.listen_button.setObjectName('primaryButton')
        self.listen_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.listen_button.clicked.connect(self._toggle_listening)
        card_layout.addWidget(self.listen_button)
        self.listen_note = _label('')
        card_layout.addWidget(self.listen_note)
        self.meter = ListeningMeter()
        card_layout.addWidget(self.meter)
        self.audio_test = AudioTestBox()
        card_layout.addWidget(self.audio_test)
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        card_layout.addWidget(self.progress)
        root.addWidget(card)

        # -- an encrypted file saved earlier ------------------------------------
        card = QFrame()
        card.setObjectName('card')
        open_layout = QVBoxLayout(card)
        open_layout.setContentsMargins(18, 16, 18, 16)
        open_layout.setSpacing(8)
        open_layout.addWidget(_label('Open an .fss3 file', 'cardTitle'))
        open_layout.addWidget(_label('Open an encrypted file received earlier, or made by File Secure Suite 3 '
                                     'or QRVaultLink with a password.'))
        open_row = QHBoxLayout()
        open_row.addStretch(1)
        self.open_file_button = QPushButton('Choose file')
        self.open_file_button.clicked.connect(self._choose_fss3)
        open_row.addWidget(self.open_file_button)
        open_layout.addLayout(open_row)
        root.addWidget(card)

        # -- a text pasted from another app of the ecosystem --------------------
        card = QFrame()
        card.setObjectName('card')
        paste_layout = QVBoxLayout(card)
        paste_layout.setContentsMargins(18, 16, 18, 16)
        paste_layout.setSpacing(8)
        paste_layout.addWidget(_label('Paste a text', 'cardTitle'))
        paste_layout.addWidget(_label('Paste an FSS3 message, SonarLink packets copied from another sound '
                                      'receiver, or the text of QRVaultLink QR codes.'))
        self.paste_edit = QPlainTextEdit()
        self.paste_edit.setMinimumHeight(70)
        self.paste_edit.setPlaceholderText('Paste the text here')
        paste_layout.addWidget(self.paste_edit)
        paste_buttons = QHBoxLayout()
        paste_buttons.addStretch(1)
        paste_button = QPushButton('Paste')
        paste_button.clicked.connect(lambda: self.paste_edit.setPlainText(QGuiApplication.clipboard().text()))
        paste_buttons.addWidget(paste_button)
        paste_clear = QPushButton('Clear')
        paste_clear.clicked.connect(self.paste_edit.clear)
        paste_buttons.addWidget(paste_clear)
        open_text_button = QPushButton('Open')
        open_text_button.setObjectName('primaryButton')
        open_text_button.clicked.connect(self.open_text)
        paste_buttons.addWidget(open_text_button)
        paste_layout.addLayout(paste_buttons)
        root.addWidget(card)

        # -- received file -----------------------------------------------------
        self.file_card = QFrame()
        self.file_card.setObjectName('resultCard')
        file_layout = QVBoxLayout(self.file_card)
        file_layout.setContentsMargins(18, 16, 18, 16)
        file_layout.setSpacing(8)
        self.file_title = _label('', 'cardTitle')
        file_layout.addWidget(self.file_title)
        self.file_info = _label('')
        file_layout.addWidget(self.file_info)
        self.file_path = QLabel('')
        self.file_path.setTextFormat(Qt.TextFormat.PlainText)
        self.file_path.setObjectName('fieldNote')
        self.file_path.setWordWrap(True)
        self.file_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        file_layout.addWidget(self.file_path)
        # decryption (FSS3, password)
        self.decrypt_box = QWidget()
        self.decrypt_box.setObjectName('cardPage')
        dec = QVBoxLayout(self.decrypt_box)
        dec.setContentsMargins(0, 0, 0, 0)
        dec.setSpacing(6)
        dec.addWidget(_label('Password', 'fieldLabel'))
        self.dec_password = PasswordField('Password')
        dec.addWidget(self.dec_password)
        self.dec_note = _label('')
        self.dec_note.setVisible(False)
        dec.addWidget(self.dec_note)
        self.decrypt_button = QPushButton('Decrypt')
        self.decrypt_button.setObjectName('primaryButton')
        self.decrypt_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.decrypt_button.clicked.connect(self._decrypt)
        dec.addWidget(self.decrypt_button)
        file_layout.addWidget(self.decrypt_box)
        # content
        self.content_box = QWidget()
        self.content_box.setObjectName('cardPage')
        cont = QVBoxLayout(self.content_box)
        cont.setContentsMargins(0, 0, 0, 0)
        cont.setSpacing(6)
        cont.addWidget(_label('Content', 'fieldLabel'))
        self.content_view = QPlainTextEdit()
        self.content_view.setReadOnly(True)
        self.content_view.setMinimumHeight(120)
        cont.addWidget(self.content_view)
        file_layout.addWidget(self.content_box)
        file_buttons = QHBoxLayout()
        file_buttons.addStretch(1)
        self.fss3_button = QPushButton('Copy as FSS3 text')
        self.fss3_button.clicked.connect(self._copy_fss3)
        self.fss3_button.setVisible(False)
        file_buttons.addWidget(self.fss3_button)
        self.discard_file_button = QPushButton('Clear')
        self.discard_file_button.clicked.connect(self._close_file)
        file_buttons.addWidget(self.discard_file_button)
        file_layout.addLayout(file_buttons)
        self.file_card.setVisible(False)
        root.addWidget(self.file_card)

        self.status = StatusStrip()
        root.addWidget(self.status)
        folder_row = QHBoxLayout()
        folder_row.addStretch(1)
        self.open_folder_button = QPushButton('Open received folder')
        self.open_folder_button.clicked.connect(lambda: open_folder(RECEIVED_DIR))
        folder_row.addWidget(self.open_folder_button)
        root.addLayout(folder_row)

    # -- listening ---------------------------------------------------------
    def _toggle_listening(self):
        if self._worker is not None:
            self.stop_listening()
            return
        problem = audio_available()
        if problem:
            self.status.show_error('Audio not available', problem)
            return
        if not AudioLock.acquire('receive'):
            self.status.show_error('Audio busy', AudioLock.busy_message())
            return
        self.status.clear()
        self._assembler.reset()
        self._worker = ListenWorker()
        self._worker.frame.connect(self.handle_frame)
        self._worker.frame.connect(self.meter.heard)
        self._worker.level.connect(self.meter.set_level)
        self._worker.level.connect(self._check_timeout)
        self._worker.device.connect(self.meter.set_device)
        self.meter.start()
        self._worker.failed.connect(self._failed)
        self._worker.finished.connect(self._listening_ended)
        self._thread = start_worker(self, self._worker)
        self.listen_button.setText('Stop listening')
        self.listen_note.setText('Waiting for a transmission.')
        _set_state(self.listen_note, 'ok')

    def stop_listening(self):
        if self._worker is not None:
            self._worker.stop()

    def _listening_ended(self):
        AudioLock.release('receive')
        self._worker = None
        self.listen_button.setText('Start listening')
        self.listen_note.setText('')
        _set_state(self.listen_note, '')
        self.progress.setVisible(False)
        self.meter.stop()

    def _failed(self, message: str):
        self.status.show_error('Listening failed', message)
        log_operation('RECEIVE', '-', 'FAILED', detail=log_reason(message))

    def _check_timeout(self, *_):
        if self._assembler.timed_out():
            self._handle_event(self._assembler.finish())

    # -- frames (also called directly by tests) -----------------------------
    def handle_frame(self, text: str):
        self._handle_event(self._assembler.feed(text))

    def _handle_event(self, event):
        kind = event[0]
        if kind == 'header':
            _, data_type, count, resumed = event
            self.status.clear()
            text = f'Receiving {KNOWN_TYPES[data_type]}.'
            if resumed:
                text += (f' {resumed} of {count} packets were already received in an earlier '
                         'attempt.')
            self.listen_note.setText(text)
            self.progress.setRange(0, count)
            self.progress.setValue(resumed)
            self.progress.setFormat('Packets %v / %m')
            self.progress.setVisible(True)
        elif kind == 'data':
            self.progress.setValue(event[1])
        elif kind == 'error':
            self.progress.setVisible(False)
            self.listen_note.setText('Waiting for a transmission.'
                                     if self._worker is not None else '')
            self.status.show_error('Nothing was saved', event[1])
            log_operation('RECEIVE', '-', 'FAILED', detail=log_reason(event[1]))
        elif kind == 'done':
            _, data_type, payload = event
            self.progress.setVisible(False)
            if data_type == TYPE_TEXT_FILE:
                self._show_text_file(payload)
            elif data_type == TYPE_FSS3:
                self._show_container(payload)
        # 'ignored' frames (noise, chat, SonarLink 2 signals) are not shown

    # -- files ---------------------------------------------------------------
    def _open_file_card(self, title: str, info: str):
        self.stop_listening()
        self.file_title.setText(title)
        self.file_info.setText(info)
        _set_state(self.file_info, 'ok')
        self.dec_note.setVisible(False)
        self.dec_password.clear()
        self.file_card.setVisible(True)
        QTimer.singleShot(60, self._bring_into_view)      # after the layout has grown

    def _bring_into_view(self):
        """On a small window the card opens below the visible part of the page."""
        area = self.parentWidget()
        while area is not None and not isinstance(area, QScrollArea):
            area = area.parentWidget()
        if area is None or self.file_card.isHidden():
            return
        last = self.content_box if self.decrypt_box.isHidden() else self.decrypt_button
        area.ensureWidgetVisible(last, 0, 24)
        area.ensureWidgetVisible(self.file_title, 0, 24)

    def _show_text_file(self, payload: bytes):
        try:
            name, data = split_file_payload(payload)
            check_received(name, data)
            path = save_received_file(name, data)[0]
        except (SonarError, OSError, ValueError) as e:
            self.status.show_error('Nothing was saved', str(e))
            log_operation('RECEIVE', 'file (not encrypted)', 'REFUSED', detail=log_reason(e))
            return
        self._file, self._container, self._encrypted = (name, data), None, None
        self.fss3_button.setVisible(False)       # it belongs to encrypted content only
        self._open_file_card('File received, not encrypted',
                             f'✓ {name}, {len(data)} bytes. Integrity verified.')
        self.file_path.setText(f'Saved in\n{path}')
        self.decrypt_box.setVisible(False)
        self._show_content()
        log_operation('RECEIVE', 'file (not encrypted)', 'SAVED')

    def _choose_fss3(self):
        folder = RECEIVED_FILES_DIR if os.path.isdir(RECEIVED_FILES_DIR) else APP_DIR
        path, _ = QFileDialog.getOpenFileName(self, 'Choose the .fss3 file', folder,
                                              'Encrypted with a password (*.fss3);;All files (*)')
        if path:
            self.open_fss3_file(path)

    def open_fss3_file(self, path: str):
        """An .fss3 already on the disk: only read, with no second copy of it."""
        try:
            if os.path.getsize(path) > MAX_FSS3_CONTAINER:
                raise SonarError('The file is too large.')
            with open(path, 'rb') as f:
                blob = ready_fss3_container(f.read())
        except (SonarError, OSError, ValueError) as e:
            self.status.show_error('The file cannot be opened', 'It cannot be read. Check that it still exists.'
                                   if isinstance(e, OSError) else str(e))
            log_operation('OPEN', 'file (AES)', 'REFUSED', detail=log_reason(e))
            return
        self.status.clear()
        self._show_container(blob, os.path.abspath(path))

    def _show_container(self, blob: bytes, opened_from: str = ''):
        """opened_from: the .fss3 is already on the disk, there."""
        try:
            fss3_content_type(blob)
            marker = hashlib.sha256(blob).hexdigest()[:8].upper()
            path = opened_from or save_received(RECEIVED_FILES_DIR, f'received_{marker}.fss3', blob)[0]
        except (SonarError, OSError, ValueError) as e:
            self.status.show_error('Nothing was saved', str(e))
            log_operation('RECEIVE', 'file (AES)', 'REFUSED', detail=log_reason(e))
            return
        self._file, self._container, self._encrypted = None, blob, blob
        self._encrypted_path = path
        self.fss3_button.setVisible(True)
        if opened_from:
            self._open_file_card('Encrypted file', 'Enter the password to open it.')
            self.file_path.setText(f'File\n{path}')
        else:
            self._open_file_card('Encrypted content received',
                                 '✓ Integrity verified. Enter the password to open it.')
            self.file_path.setText(f'Encrypted copy saved in\n{path}')
        self.decrypt_box.setVisible(True)
        self.content_view.clear()
        self.content_box.setVisible(False)
        self.dec_password.edit.setFocus()
        log_operation('OPEN' if opened_from else 'RECEIVE', 'file (AES)', 'SUCCESS' if opened_from else 'SAVED')

    def _decrypt(self):
        if self._container is None:
            return
        try:
            if not self.dec_password.text():
                raise SonarError('Enter the password.')
            content_type, plaintext = fss3_decrypt(self._container, self.dec_password.text())
            if content_type == CONTENT_FILE:
                name, data = split_file_payload(plaintext)
            else:
                name, data = 'text.txt', plaintext
            check_received(name, data)
            path = save_received_file(name, data)[0]
        except (SonarError, OSError, ValueError) as e:
            self.dec_note.setText(str(e))
            _set_state(self.dec_note, 'error')
            self.dec_note.setVisible(True)
            log_operation('DECRYPT', 'file', 'FAILED', detail=log_reason(e))
            return
        self.dec_password.clear()
        self._file = (name, data)
        self._container = None
        self.file_title.setText('Content decrypted')
        self.file_info.setText(f'✓ {name}, {len(data)} bytes.')
        self.file_path.setText(f'Saved in\n{path}\n\nEncrypted copy\n{self._encrypted_path}')
        self.decrypt_box.setVisible(False)
        self._show_content()
        log_operation('DECRYPT', 'file', 'SAVED')

    def _show_content(self):
        name, data = self._file
        text = readable_text(data)
        self.content_view.setPlainText(text if text is not None else
                                       'This is not a text file. Open the saved copy with its program. '
                                       'Keys open in File Secure Suite 3.')
        self.content_box.setVisible(True)

    def _copy_fss3(self):
        if self._encrypted is None:
            return
        QGuiApplication.clipboard().setText(eco_fss3_armor(self._encrypted))
        _flash_button_text(self.fss3_button, 'Copied')

    def open_text(self):
        """A pasted FSS3 message, SonarLink packets or QRVaultLink QR text: shown like a received file."""
        text = self.paste_edit.toPlainText()
        if not text.strip():
            self.status.show_error('Nothing to open', 'Paste a text first.')
            return
        try:
            found = eco_read_text(text)
            if found is not None and 'container' in found:
                ready_fss3_container(found['container'])
        except (EcoTextError, SonarError) as e:
            self.status.show_error('The text cannot be opened', str(e))
            return
        if found is None:
            self.status.show_error('The text cannot be opened', 'It does not contain an FSS3 message, '
                                   'SonarLink packets or the text of a QRVaultLink QR code.')
            return
        self.status.clear()
        if 'container' in found:
            self._show_container(found['container'])
        else:
            name = found['name'] if found['file'] else 'text.txt'
            self._show_text_file(text_file_payload(name, found['plain']))
        if self.status.isHidden():               # opened: the pasted text is no longer needed
            self.paste_edit.clear()
            self.file_title.setText(('Encrypted content' if 'container' in found else 'Content not encrypted')
                                    + ('' if found['source'] == 'FSS3' else f' from {found["source"]}'))

    def clear_all(self):
        """The pasted text, the content shown and its password. Listening goes on, and the packets of an
        incomplete transfer are kept."""
        self.paste_edit.clear()
        self._close_file()
        self.status.clear()

    def _close_file(self):
        self._encrypted = None
        self.fss3_button.setVisible(False)
        self._file = self._container = None
        self.content_view.clear()
        self.dec_password.clear()
        self.file_path.clear()
        self.file_card.setVisible(False)


def add_clear_all(root: QVBoxLayout, action, what: str) -> QPushButton:
    """The 'Clear all' button at the end of a page and, below it, what it clears (as in File
    Secure Suite 3 and QRVaultLink): both on the right."""
    button = QPushButton('Clear all')
    button.clicked.connect(lambda: action())
    row = QHBoxLayout()
    row.addStretch(1)
    row.addWidget(button)
    root.addLayout(row)
    note = _label(f'Clears {what} on this page. Saved files are not deleted.')
    note.setAlignment(Qt.AlignmentFlag.AlignRight)
    root.addWidget(note)
    return button


class FilePanel(QWidget):
    """Send and receive keys and small text files over sound."""

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(12)
        root.addWidget(_label('File', 'panelHeading'))
        root.addWidget(_label('<b>Send or receive small files over sound, without network, cable or '
                              'Bluetooth.</b>', 'panelSubheading'))
        root.addWidget(_label(AUDIO_TIPS))
        toggle_row = QHBoxLayout()
        self.toggle_group = QButtonGroup(self)
        self.send_toggle = QPushButton('Send')
        self.receive_toggle = QPushButton('Receive')
        for b in (self.send_toggle, self.receive_toggle):
            b.setObjectName('checkToggle')
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            self.toggle_group.addButton(b)
            toggle_row.addWidget(b)
        root.addLayout(toggle_row)
        self.send_panel = SendPanel()
        self.receive_panel = ReceivePanel()
        root.addWidget(self.send_panel)
        root.addWidget(self.receive_panel)
        self.clear_all_button = add_clear_all(
            root, self._clear_all, 'the file, the pasted text, the password and the received content')
        root.addStretch(1)
        self.send_toggle.toggled.connect(lambda checked: checked and self._show(send=True))
        self.receive_toggle.toggled.connect(lambda checked: checked and self._show(send=False))
        self.send_toggle.setChecked(True)
        self._show(send=True)

    def _clear_all(self):
        """Send and Receive together. A transmission in progress is never interrupted."""
        if self.send_panel.busy():
            self.send_panel.status.show_error('Transmission in progress', 'Stop the transmission first.')
            return
        self.send_panel.reset()
        self.receive_panel.clear_all()

    def _show(self, send: bool):
        if send:
            self.receive_panel.stop_listening()
        self.send_panel.setVisible(send)
        self.receive_panel.setVisible(not send)


class FileDropFilter(QObject):
    """Accepts one local file dragged from Windows Explorer (or any file manager)
    onto the watched widgets and passes its path to `callback`. `enabled`, if
    given, is checked first so drops are ignored while a transfer is running."""

    def __init__(self, callback, widgets, enabled=None, parent=None):
        super().__init__(parent or widgets[0])
        self._callback, self._enabled = callback, enabled
        for w in widgets:
            w.setAcceptDrops(True)
            w.installEventFilter(self)

    @staticmethod
    def _local_file(event):
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return None
        urls = [u for u in mime.urls() if u.isLocalFile()]
        if len(urls) != 1:
            return None
        path = urls[0].toLocalFile()
        return path if os.path.isfile(path) else None

    def eventFilter(self, obj, event):
        kind = event.type()
        if kind in (QEvent.Type.DragEnter, QEvent.Type.DragMove):
            if self._local_file(event) and (self._enabled is None or self._enabled()):
                event.acceptProposedAction()
            else:
                event.ignore()
            return True
        if kind == QEvent.Type.Drop:
            path = self._local_file(event)
            if path and (self._enabled is None or self._enabled()):
                event.acceptProposedAction()
                self._callback(path)
            else:
                event.ignore()
            return True
        return super().eventFilter(obj, event)


DROP_HINT = 'Drag a file here or press Choose'


class MessageEdit(QPlainTextEdit):
    """Multi-line message box: Enter sends, Shift+Enter starts a new line."""
    returnPressed = Signal()

    def __init__(self, max_length: int = 400, parent=None):
        super().__init__(parent)
        self._max_length = max_length
        self.textChanged.connect(self._limit)

    def _limit(self):
        text = self.toPlainText()
        if len(text) > self._max_length:
            cursor = self.textCursor()
            position = min(cursor.position(), self._max_length)
            self.blockSignals(True)
            self.setPlainText(text[:self._max_length])
            self.blockSignals(False)
            cursor = self.textCursor()
            cursor.setPosition(position)
            self.setTextCursor(cursor)

    def keyPressEvent(self, event):
        if (event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                and not event.modifiers() & Qt.KeyboardModifier.ShiftModifier):
            self.returnPressed.emit()
            return
        super().keyPressEvent(event)

    def text(self) -> str:
        return self.toPlainText()


class PasswordField(QWidget):
    """A password line edit with a Show/Hide toggle (as in File Secure Suite)."""

    def __init__(self, placeholder: str = '', parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setPlaceholderText(placeholder)
        self.toggle = QToolButton()
        self.toggle.setText('Show')
        self.toggle.setCheckable(True)
        self.toggle.toggled.connect(self._on_toggle)
        self.clear_button = QToolButton()
        self.clear_button.setText('Clear')
        self.clear_button.clicked.connect(self.clear)
        layout.addWidget(self.edit, 1)
        layout.addWidget(self.toggle)
        layout.addWidget(self.clear_button)

    def _on_toggle(self, checked: bool):
        self.edit.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)
        self.toggle.setText('Hide' if checked else 'Show')

    def text(self) -> str:
        return self.edit.text()

    def clear(self):
        self.edit.clear()
        self.toggle.setChecked(False)


CLIPBOARD_CLEAR_SECONDS = 15


class PasswordChooser(QWidget):
    """Password for encryption and for new private keys. Three options: the
    user's own password (preselected), random characters, or a passphrase,
    both generated by the engine and regenerable. The strength is shown but
    never blocks: the only hard rule is 12-128 characters."""

    changed = Signal()

    OWN, CHARACTERS, PASSPHRASE = 'own', 'characters', 'passphrase'

    def __init__(self, placeholder: str = 'Password', confirm: bool = False, parent=None):
        super().__init__(parent)
        self._generated = ''
        self._clipboard_value: Optional[str] = None
        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self._clear_clipboard)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        options = QHBoxLayout()
        options.setSpacing(6)
        self.option_group = QButtonGroup(self)
        self.option_group.setExclusive(True)
        self.option_buttons = {}
        for key, label in ((self.OWN, 'My password'), (self.CHARACTERS, 'Random characters'),
                           (self.PASSPHRASE, 'Passphrase')):
            button = QPushButton(label)
            button.setObjectName('checkToggle')
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.option_group.addButton(button)
            self.option_buttons[key] = button
            options.addWidget(button)
        options.addStretch(1)
        layout.addLayout(options)
        self.option_note = QLabel('')
        self.option_note.setTextFormat(Qt.TextFormat.PlainText)
        self.option_note.setObjectName('fieldNote')
        self.option_note.setWordWrap(True)
        layout.addWidget(self.option_note)

        self.field = PasswordField(placeholder)
        layout.addWidget(self.field)
        self.edit = self.field.edit
        self.strength_bar = QProgressBar()
        self.strength_bar.setObjectName('strengthBar')
        self.strength_bar.setRange(0, 100)
        self.strength_bar.setTextVisible(False)
        self.strength_bar.setFixedHeight(6)
        self.strength_bar.setVisible(False)
        layout.addWidget(self.strength_bar)

        generated_row = QHBoxLayout()
        generated_row.setContentsMargins(0, 0, 0, 0)
        self.setObjectName('transparentRow')
        generated_row.addStretch(1)
        self.regenerate_button = QPushButton('Generate another')
        self.regenerate_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.regenerate_button.clicked.connect(self._generate)
        self.copy_button = QPushButton('Copy')
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_button.clicked.connect(self._copy)
        for button in (self.regenerate_button, self.copy_button):
            button.setMinimumHeight(34)
            generated_row.addWidget(button)
        self.generated_row = QWidget()
        self.generated_row.setObjectName('transparentRow')
        self.generated_row.setLayout(generated_row)
        layout.addWidget(self.generated_row)

        self.confirm_field = PasswordField('Repeat the password') if confirm else None
        if self.confirm_field is not None:
            layout.addWidget(self.confirm_field)
            self.confirm_field.edit.textChanged.connect(self._on_text)

        self.hint = QLabel('')
        self.hint.setTextFormat(Qt.TextFormat.PlainText)
        self.hint.setObjectName('fieldNote')
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)
        if self.confirm_field is not None:        # Clear empties both fields
            self.field.clear_button.clicked.connect(self.confirm_field.clear)

        self.option_buttons[self.OWN].setChecked(True)
        self.option_group.buttonToggled.connect(self._on_option)
        self.edit.textChanged.connect(self._on_text)
        self._sync_option_ui()
        self.refresh()

    # --- options ------------------------------------------------------------
    def option(self) -> str:
        for key, button in self.option_buttons.items():
            if button.isChecked():
                return key
        return self.OWN

    def _on_option(self, _button, checked: bool):
        if not checked:
            return
        if self.option() == self.OWN:
            self._generated = ''
            self.field.clear()
            if self.confirm_field is not None:
                self.confirm_field.clear()
        else:
            self._generate()
        self._sync_option_ui()
        self._on_text()

    def _sync_option_ui(self):
        option = self.option()
        self.generated_row.setVisible(option != self.OWN)
        notes = {
            self.OWN: 'Enter your own password, from 12 to 128 characters. The strength shown '
                      'below is only an estimate.',
            self.CHARACTERS: 'The program generated 12 random characters (about '
                             f'{GENERATED_CHARACTERS_BITS:g} bits). Keep a copy in a safe place.',
            self.PASSPHRASE: 'The program generated 6 random words (about '
                             f'{GENERATED_PASSPHRASE_BITS:g} bits). A passphrase is easier to '
                             'remember and to read aloud. Keep a copy in a safe place.',
        }
        self.option_note.setText(notes[option])

    def _generate(self):
        if self.option() == self.CHARACTERS:
            value = generate_characters()
        else:
            value = generate_passphrase()
        self._generated = value
        self.edit.setText(value)
        self.field.toggle.setChecked(True)
        if self.confirm_field is not None:
            self.confirm_field.clear()
        self.copy_button.setText('Copy')

    def _copy(self):
        value = self.text()
        if not value:
            return
        QGuiApplication.clipboard().setText(value)
        self._clipboard_value = value
        self._clipboard_timer.start(CLIPBOARD_CLEAR_SECONDS * 1000)
        _flash_button_text(self.copy_button, f"Copied for {CLIPBOARD_CLEAR_SECONDS} seconds")

    def _clear_clipboard(self):
        if self._clipboard_value is not None and \
                QGuiApplication.clipboard().text() == self._clipboard_value:
            QGuiApplication.clipboard().clear()
        self._clipboard_value = None

    # --- values ---------------------------------------------------------------
    def text(self) -> str:
        return self.field.text()

    def is_generated(self) -> bool:
        return bool(self._generated) and self.text() == self._generated

    def kind(self) -> int:
        """PASSWORD_PASSPHRASE only for an unmodified generated passphrase."""
        if self.option() == self.PASSPHRASE and self.is_generated():
            return PASSWORD_PASSPHRASE
        return PASSWORD_FREE

    def _evaluation(self):
        return evaluate_password(self.text())

    def is_weak(self) -> bool:
        return bool(self.text()) and not self.is_generated() and self._evaluation().level == 'weak'

    def confirm_weak(self, parent: QWidget) -> bool:
        """Ask before using a weak password. Returns True to go on."""
        if not self.is_weak():
            return True
        evaluation = self._evaluation()
        details = '\n'.join('• ' + note for note in evaluation.notes)
        answer = QMessageBox.question(
            parent, 'Weak password',
            (f"This password is weak, about {evaluation.bits:.0f} bits. Someone who obtains the encrypted "
             'content could guess it.\n')
            + (f'\n{details}\n' if details else '')
            + ('\n'
               'A generated password or passphrase is much stronger. Do you want to use this '
               'one anyway?'),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def _on_text(self, *_):
        if self._generated and self.text() != self._generated:
            # An edited generated password becomes the user's own password.
            self._generated = ''
            self.option_group.blockSignals(True)
            self.option_buttons[self.OWN].setChecked(True)
            self.option_group.blockSignals(False)
            self._sync_option_ui()
        self.refresh()
        self.changed.emit()

    def refresh(self) -> bool:
        """Update the hint; True when the password can be used (12-128
        characters and, if asked, confirmed). Strength never blocks."""
        password = self.text()
        length = len(unicodedata.normalize('NFC', password))
        valid = False
        self._sync_repeat()
        self._update_strength_bar(password, length)
        if not password:
            message, state = '', ''
        elif length < PASSWORD_MIN_LENGTH:
            message, state = (f"The password needs at least {PASSWORD_MIN_LENGTH} characters. You have entered {length}."), 'error'
        elif length > PASSWORD_MAX_LENGTH:
            message, state = f"The password can have at most {PASSWORD_MAX_LENGTH} characters.", 'error'
        else:
            valid = True
            if self.is_generated():
                bits = (GENERATED_PASSPHRASE_BITS if self.option() == self.PASSPHRASE
                        else GENERATED_CHARACTERS_BITS)
                message, state = f"Strong password, generated by the program. About {bits:g} bits.", 'ok'
            else:
                evaluation = self._evaluation()
                notes = (' ' + ' '.join(evaluation.notes)) if evaluation.notes else ''
                if evaluation.level == 'strong':
                    message, state = (f"Strong password. Estimated strength about {evaluation.bits:.0f} bits."
                                      + notes), 'ok'
                elif evaluation.level == 'medium':
                    message, state = ((f"Medium password. Estimated strength about {evaluation.bits:.0f} bits. A longer or generated "
                                       'password is safer.') + notes), 'weak'
                else:
                    message, state = ((f"Weak password. Estimated strength about {evaluation.bits:.0f} bits. The program will ask you to "
                                       'confirm it.') + notes), 'error'
            if self._needs_repeat():
                confirmation = self.confirm_field.text()
                if not confirmation:
                    message += ' Repeat it below.'
                    valid = False
                elif confirmation != password:
                    message, state, valid = 'The two passwords do not match.', 'error', False
                else:
                    message += ' Confirmed.'
        self.hint.setProperty('state', state)
        self.hint.setText(message)
        self.hint.setVisible(bool(message))
        self.hint.style().unpolish(self.hint)
        self.hint.style().polish(self.hint)
        return valid

    def _needs_repeat(self) -> bool:
        """The password written by the user is entered twice, as in File Secure Suite 3. The one
        generated by the program is not: it cannot contain a typing mistake. If it is edited,
        it becomes the user's own."""
        if self.confirm_field is None:
            return False
        if self.option() == self.OWN:
            return True
        password = self.text()
        return bool(password) and password != self._generated

    def _sync_repeat(self):
        on = self._needs_repeat()
        if self.confirm_field is None or self.confirm_field.isHidden() != on:
            return
        self.confirm_field.setVisible(on)
        if not on:
            self.confirm_field.clear()

    def set_entry_only(self):
        """Only a field to type an existing password (used for decryption)."""
        self._entry_only = True
        for button in self.option_buttons.values():
            button.setVisible(False)
        for widget in (self.option_note, self.generated_row, self.strength_bar, self.hint):
            widget.setVisible(False)

    def _update_strength_bar(self, password: str, length: int):
        if getattr(self, '_entry_only', False):
            self.strength_bar.setVisible(False)
            return
        if not password:
            self.strength_bar.setVisible(False)
            return
        if self.is_generated():
            bits, level = GENERATED_PASSPHRASE_BITS, 'strong'
        else:
            evaluation = self._evaluation()
            bits, level = evaluation.bits, evaluation.level
        if length < PASSWORD_MIN_LENGTH:
            level = 'weak'
        self.strength_bar.setValue(int(min(bits, 90) / 90 * 100))
        self.strength_bar.setProperty('level', level)
        self.strength_bar.style().unpolish(self.strength_bar)
        self.strength_bar.style().polish(self.strength_bar)
        self.strength_bar.setVisible(True)

    def clear(self):
        self._generated = ''
        self.option_group.blockSignals(True)
        self.option_buttons[self.OWN].setChecked(True)
        self.option_group.blockSignals(False)
        self.field.clear()
        if self.confirm_field is not None:
            self.confirm_field.clear()
        self._sync_option_ui()
        self.refresh()


def human_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f'{n / (1024 * 1024):.1f} MB'
    if n >= 1024:
        return f'{n / 1024:.1f} KB'
    return f'{n} bytes'


_clipboard_timer = None
_clipboard_expected = None


def _clear_clipboard_if_unchanged():
    clipboard = QGuiApplication.clipboard()
    if _clipboard_expected and clipboard.text() == _clipboard_expected:
        clipboard.clear()


def copy_sensitive(text: str):
    """Copy decrypted text; the clipboard is emptied after 15 seconds if it still
    holds exactly that text (as in File Secure Suite)."""
    global _clipboard_timer, _clipboard_expected
    QGuiApplication.clipboard().setText(text)
    _clipboard_expected = text
    if _clipboard_timer is None:
        _clipboard_timer = QTimer()
        _clipboard_timer.setSingleShot(True)
        _clipboard_timer.timeout.connect(_clear_clipboard_if_unchanged)
    _clipboard_timer.start(CLIPBOARD_CLEAR_SECONDS * 1000)


def _right_row(*widgets) -> QHBoxLayout:
    row = QHBoxLayout()
    row.addStretch(1)
    for w in widgets:
        row.addWidget(w)
    return row


def single_file(paths: list) -> str:
    """The one file dropped on a text box, or a clear reason why it cannot be used."""
    if len(paths) != 1:
        raise SonarError('Add one file at a time.')
    if not os.path.isfile(paths[0]):
        raise SonarError('Folders are not accepted. Choose one file.')
    return paths[0]


class TextDropEdit(QPlainTextEdit):
    """Text box that hands files dragged or pasted onto it to `on_files(paths)`, instead of
    writing their address in the text. Texts and web links are inserted as usual."""

    def __init__(self, on_files, on_pasted=None, parent=None):
        super().__init__(parent)
        self._on_files = on_files
        self._on_pasted = on_pasted      # optional: called after a text is pasted or dropped
        self._placeholder = ''

    @staticmethod
    def _files(mime) -> list:
        return [u.toLocalFile() for u in mime.urls() if u.isLocalFile()] if mime.hasUrls() else []

    def _mark(self, on: bool):
        if on and self.property('state') != 'drop':
            self._placeholder = self.placeholderText()
            self.setPlaceholderText('Drop the file here')
            _set_state(self, 'drop')
        elif not on and self.property('state') == 'drop':
            self.setPlaceholderText(self._placeholder)
            _set_state(self, '')

    def dragEnterEvent(self, event):
        if self._files(event.mimeData()):
            event.acceptProposedAction()
            self._mark(True)
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event):
        if self._files(event.mimeData()):
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dragLeaveEvent(self, event):
        self._mark(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event):
        self._mark(False)
        paths = self._files(event.mimeData())
        if paths:
            event.acceptProposedAction()
            self._on_files(paths)
        else:
            super().dropEvent(event)

    def insertFromMimeData(self, source):
        paths = self._files(source)
        if paths:
            self._on_files(paths)
        else:
            if self._on_pasted and self.textCursor().atEnd() and self.toPlainText()[-1:] not in ('', '\n'):
                self.insertPlainText('\n')      # QR texts of a set pasted one after the other
            super().insertFromMimeData(source)
            if self._on_pasted:
                self._on_pasted()


class ResultTextBox(QWidget):
    """A recovered text: read-only box, Copy (auto-clearing) and Save text…"""

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setMinimumHeight(120)
        lay.addWidget(self.view)
        self.copy_button = QPushButton('Copy')
        self.copy_button.clicked.connect(self._copy)
        self.save_button = QPushButton('Save text')
        self.save_button.clicked.connect(self._save)
        self.clear_button = QPushButton('Clear')
        self.clear_button.clicked.connect(self.clear)
        lay.addLayout(_right_row(self.clear_button, self.save_button, self.copy_button))
        lay.addWidget(_label('The text is saved only if you press Save text. Copied text is removed from the '
                             'clipboard after 15 seconds.'))
        self.on_saved = None      # optional callbacks: (path), (reason), ()
        self.on_error = None
        self.on_cleared = None
        self.clear_button.clicked.connect(lambda: self.on_cleared and self.on_cleared())
        self.setVisible(False)

    def show_text(self, text: str):
        self.view.setPlainText(text)
        self.setVisible(True)

    def _copy(self):
        copy_sensitive(self.view.toPlainText())
        _flash_button_text(self.copy_button, 'Copied')

    def _save(self):
        try:
            ensure_private_directory(RECEIVED_FILES_DIR)
            default = os.path.join(RECEIVED_FILES_DIR, f'text_{timestamp()}.txt')
            path, _ = QFileDialog.getSaveFileName(self, 'Save the text', default, 'Text (*.txt)')
            if not path:
                return
            write_atomic(path, self.view.toPlainText().encode('utf-8'))
        except (OSError, ValueError) as e:
            if self.on_error:
                self.on_error(str(e))
            return
        if self.on_saved:
            self.on_saved(path)
        _flash_button_text(self.save_button, 'Saved')

    def clear(self):
        self.view.clear()
        self.setVisible(False)


class PasswordEntry(QWidget):
    """Only a field to type the password of content to open."""

    def __init__(self, parent=None):
        super().__init__(parent)
        p = QVBoxLayout(self)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(_label('Password', 'fieldLabel'))
        self.password = PasswordField('Enter the password')
        p.addWidget(self.password)
        self.hint = _label('')
        self.hint.setVisible(False)
        p.addWidget(self.hint)

    def clear(self):
        self.password.clear()
        self.hint.setVisible(False)


class FilePickRow(QWidget):
    """Read-only path + Choose… button; a file can also be dragged onto it.
    `chosen` is emitted after a file is set, by either way."""
    chosen = Signal()
    cleared = Signal()

    def __init__(self, caption: str, file_filter: str, parent=None):
        super().__init__(parent)
        self.setObjectName('cardPage')
        self._caption, self._filter = caption, file_filter
        self.path_edit = QLineEdit()
        self.path_edit.setReadOnly(True)
        self.path_edit.setPlaceholderText(DROP_HINT)
        self.clear_button = QPushButton('Clear')
        self.clear_button.clicked.connect(self._clear_clicked)
        self.button = QPushButton('Choose…')
        self.button.clicked.connect(self._choose)
        line = QHBoxLayout(self)
        line.setContentsMargins(0, 0, 0, 0)
        line.setSpacing(6)
        line.addWidget(self.path_edit, 1)
        line.addWidget(self.clear_button)
        line.addWidget(self.button)
        self._drop = FileDropFilter(self.set_path, [self, self.path_edit],
                                    enabled=self.button.isEnabled)

    def _choose(self):
        path, _ = QFileDialog.getOpenFileName(self, self._caption, APP_DIR, self._filter)
        if path:
            self.set_path(path)

    def set_path(self, path: str):
        self.path_edit.setText(path)
        self.chosen.emit()

    def _clear_clicked(self):
        self.path_edit.clear()
        self.cleared.emit()

    def path(self) -> str:
        return self.path_edit.text()

    def clear(self):
        self.path_edit.clear()


MODE_TITLES = {'open': 'Chat not encrypted', 'aes': 'Chat with password'}


class ChatPanel(QWidget):
    """Chat over sound: open, or with a password (AES, FSS3 format). The
    password is typed once per chat and kept in memory only; the conversation is
    saved only on request."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._mode = ''
        self._password = None
        self._password_kind = PASSWORD_FREE
        self._recent_sent = []          # (time, text) of plain texts we sent, to ignore their echo
        self._listen_worker = None
        self._listen_thread = None
        self._send_worker = None
        self._send_thread = None
        self._thread = None
        self._queue = []
        self._assembler = ChatAssembler()
        self._transcript = []
        self._sent = 0
        self._received = 0

        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(12)
        root.addWidget(_label('Chat', 'panelHeading'))
        root.addWidget(_label('<b>Exchange short messages over sound, with or without a '
                              'password.</b>', 'panelSubheading'))
        root.addWidget(_label(AUDIO_TIPS + ' Wait until the other person has finished sending before '
                              'you send.'))

        # -- setup -----------------------------------------------------------
        self.setup_card = QFrame()
        self.setup_card.setObjectName('card')
        setup = QVBoxLayout(self.setup_card)
        setup.setContentsMargins(18, 16, 18, 16)
        setup.setSpacing(8)
        setup.addWidget(_label('Encryption', 'cardTitle'))
        mode_row = QVBoxLayout()
        mode_row.setSpacing(6)
        self.mode_group = QButtonGroup(self)
        self.mode_buttons = {}
        for mode, text in (('open', 'Not encrypted'),
                           ('aes', 'Password (AES)')):
            b = QPushButton(text)
            b.setObjectName('checkToggle')
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            self.mode_group.addButton(b)
            self.mode_buttons[mode] = b
            mode_row.addWidget(b)
        setup.addLayout(mode_row)
        self.mode_stack = QWidget()
        self.mode_stack.setObjectName('cardPage')
        self._mode_layout = QVBoxLayout(self.mode_stack)
        self._mode_layout.setContentsMargins(0, 0, 0, 0)
        self._mode_pages = []
        setup.addWidget(self.mode_stack)

        # open
        page = QWidget()
        page.setObjectName('cardPage')
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(_label('⚠ Anyone who hears or records the sound can read the messages.',
                             state='weak'))
        lay.addStretch(1)
        self._mode_pages.append(page)
        self._mode_layout.addWidget(page)
        # aes
        page = QWidget()
        page.setObjectName('cardPage')
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(_label('Both people enter the same password. Share it through a secure channel, never '
                             'over sound.'))
        lay.addWidget(_label('Password', 'fieldLabel'))
        self.aes_password = PasswordChooser('Password')
        lay.addWidget(self.aes_password)
        self.aes_note = _label('The password stays in memory only during the chat and is never saved.')
        lay.addWidget(self.aes_note)
        self._mode_pages.append(page)
        self._mode_layout.addWidget(page)
        self.start_button = QPushButton('Start chat')
        self.start_button.setObjectName('primaryButton')
        self.start_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_button.clicked.connect(self._start_clicked)
        setup.addWidget(self.start_button)
        setup.addSpacing(6)
        self.audio_test = AudioTestBox()
        setup.addWidget(self.audio_test)
        root.addWidget(self.setup_card)

        for i, mode in enumerate(('open', 'aes')):
            self.mode_buttons[mode].toggled.connect(
                lambda checked, i=i: checked and self._show_mode_page(i))
        self.mode_buttons['open'].setChecked(True)
        self._show_mode_page(0)

        # -- session ---------------------------------------------------------
        self.session_card = QFrame()
        self.session_card.setObjectName('card')
        session = QVBoxLayout(self.session_card)
        session.setContentsMargins(18, 16, 18, 16)
        session.setSpacing(8)
        self.session_title = _label('', 'cardTitle')
        session.addWidget(self.session_title)
        self.session_note = _label('')
        session.addWidget(self.session_note)
        self.meter = ListeningMeter()
        session.addWidget(self.meter)
        self.transcript_view = QPlainTextEdit()
        self.transcript_view.setReadOnly(True)
        self.transcript_view.setMinimumHeight(220)
        session.addWidget(self.transcript_view, 3)
        session.addWidget(_label('Message', 'fieldLabel'))
        self.message_edit = MessageEdit(400)
        self.message_edit.setPlaceholderText('Type a message. Enter sends it, Shift+Enter '
                                             'starts a new line')
        self.message_edit.setMinimumHeight(130)
        self.message_edit.textChanged.connect(self._update_counter)
        self.message_edit.returnPressed.connect(self._send_message)
        session.addWidget(self.message_edit, 2)
        self.counter_note = _label('')
        session.addWidget(self.counter_note)
        self.send_button = QPushButton('Send message')
        self.send_button.setObjectName('primaryButton')
        self.send_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.send_button.clicked.connect(self._send_message)
        session.addWidget(self.send_button)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.clear_message_button = QPushButton('Clear message')
        self.clear_message_button.clicked.connect(self.message_edit.clear)
        actions.addWidget(self.clear_message_button)
        self.save_button = QPushButton('Save conversation')
        self.save_button.clicked.connect(self._save_conversation)
        actions.addWidget(self.save_button)
        self.end_button = QPushButton('End chat')
        self.end_button.clicked.connect(self.end_chat)
        actions.addWidget(self.end_button)
        session.addLayout(actions)
        session.addWidget(_label('End chat clears the conversation and the password. To keep the conversation, '
                                 'save it first.'))
        self.session_card.setVisible(False)
        root.addWidget(self.session_card)

        self.status = StatusStrip()
        root.addWidget(self.status)
        root.addStretch(1)

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._check_expired)

    def _show_mode_page(self, index: int):
        """Show only the chosen mode's fields: hidden pages take no space, so the
        Start button sits right below the visible one."""
        for i, page in enumerate(self._mode_pages):
            page.setVisible(i == index)

    def current_mode(self) -> str:
        for mode, b in self.mode_buttons.items():
            if b.isChecked():
                return mode
        return 'aes'

    # -- start / end -------------------------------------------------------
    def _start_clicked(self):
        self.status.clear()
        mode = self.current_mode()
        if mode == 'aes':
            password = self.aes_password.text()
            problem = password_problem(password)
            if problem:
                self.status.show_error('Chat not started', problem)
                return
            if not self.aes_password.confirm_weak(self):
                return
            self._begin('aes', password=password, password_kind=self.aes_password.kind())
        else:
            self._begin('open')

    def _begin(self, mode: str, password: Optional[str] = None,
               password_kind: int = PASSWORD_FREE):
        problem = audio_available()
        if problem:
            self.status.show_error('Audio not available', problem)
            return
        if not AudioLock.acquire('chat'):
            self.status.show_error('Audio busy', AudioLock.busy_message())
            return
        self._mode = mode
        self._password = password
        self._password_kind = password_kind
        self._assembler = ChatAssembler()
        self._transcript, self._queue = [], []
        self._sent = self._received = 0
        self.transcript_view.clear()
        self.session_title.setText(MODE_TITLES[mode])
        if mode == 'open':
            self.session_note.setText('⚠ Anyone who hears or records the sound can read these messages.')
            _set_state(self.session_note, 'weak')
        else:
            self.session_note.setText('The messages are encrypted with your password.')
            _set_state(self.session_note, 'ok')
        # clear the setup field: the password is now only in memory
        self.aes_password.clear()
        self.setup_card.setVisible(False)
        self.session_card.setVisible(True)
        self.message_edit.clear()
        self._update_counter()
        self._start_listening()
        self._timer.start()
        log_operation('CHAT', mode, 'STARTED')
        self.message_edit.setFocus()

    def _start_listening(self):
        self._listen_worker = ListenWorker()
        self._listen_worker.frame.connect(self.handle_frame)
        self._listen_worker.frame.connect(self.meter.heard)
        self._listen_worker.level.connect(self.meter.set_level)
        self._listen_worker.device.connect(self.meter.set_device)
        self._listen_worker.failed.connect(self._listen_failed)
        self.meter.start()
        self._listen_thread = start_worker(self, self._listen_worker)
        self._thread = self._listen_thread

    def _listen_failed(self, message: str):
        if self._mode:
            self._add_line('', message)
            self.meter.stop()

    def end_chat(self):
        if not self._mode:
            return
        if self._send_worker is not None:
            self._send_worker.stop()
        if self._listen_worker is not None:
            self._listen_worker.stop()
        for thread in (self._send_thread, self._listen_thread):
            if thread is not None:
                thread.quit()
                thread.wait(3000)
        self._send_worker = self._listen_worker = None
        self._send_thread = self._listen_thread = self._thread = None
        self._timer.stop()
        self.meter.stop()
        self._recent_sent = []
        AudioLock.release('chat')
        log_operation('CHAT', self._mode, 'ENDED',
                      detail=f'sent {self._sent}, received {self._received}')
        self._mode = ''
        self._password = None
        self._password_kind = PASSWORD_FREE
        self._transcript, self._queue = [], []
        self.transcript_view.clear()
        self.message_edit.clear()
        self.session_card.setVisible(False)
        self.setup_card.setVisible(True)

    def running(self) -> bool:
        return bool(self._mode)

    # -- sending -----------------------------------------------------------
    def _update_counter(self):
        if not self._mode:
            return
        packets = packets_needed(self.message_edit.text(), self._mode)
        limit = CHAT_MAX_FRAMES['O' if self._mode == 'open' else 'A']
        if packets == 0:
            self.counter_note.setText(f'Up to {limit} packets per message. Each one takes about 9 seconds.')
            _set_state(self.counter_note, '')
        elif packets <= limit:
            self.counter_note.setText(f'{packets} packet{"s" if packets > 1 else ""}, '
                                      f'about {packets * 9} seconds')
            _set_state(self.counter_note, '')
        else:
            self.counter_note.setText(f'The message is too long. It needs {packets} packets and the '
                                      f'limit is {limit}.')
            _set_state(self.counter_note, 'error')
        self.send_button.setEnabled(0 < packets <= limit)

    def _build_message(self, text: str) -> tuple:
        if self._mode == 'open':
            chunks = _split_text_by_bytes(text, FRAME_TEXT_LIMIT)
            if len(chunks) > CHAT_MAX_FRAMES['O']:
                raise SonarError(f'The message is too long. It needs {len(chunks)} packets and the '
                                 f'limit is {CHAT_MAX_FRAMES["O"]}. Shorten it or split it.')
            now = time.monotonic()
            self._recent_sent += [(now, c.strip()) for c in chunks]
            return None, chunks
        return frames_for('A', _b64_slices(fss3_encrypt(text.encode('utf-8'), CONTENT_TEXT,
                                                        self._password, self._password_kind)))

    def _send_message(self):
        text = self.message_edit.text().strip()
        if not text or not self._mode:
            return
        try:
            message_id, frames = self._build_message(text)
        except SonarError as e:
            self.counter_note.setText(str(e))
            _set_state(self.counter_note, 'error')
            return
        self.message_edit.clear()
        self._enqueue(message_id, frames, 'You', text)

    def _enqueue(self, message_id: Optional[str], frames: list, who: str, text: str):
        if message_id:
            self._assembler.own_ids.add(message_id)
        index = len(self._transcript)
        self._add_line(who, text + '   (waiting)' if self._send_worker else text + '   (sending)')
        self._queue.append((index, who, text, frames))
        self._pump()

    def _pump(self):
        if self._send_worker is not None or not self._queue:
            return
        index, who, text, frames = self._queue.pop(0)
        self._current = (index, who, text)
        self._set_line(index, who, text + '   (sending)')
        self._send_worker = SendWorker([frame_waveform(f) for f in frames])
        self._send_worker.finished.connect(self._message_sent)
        self._send_worker.failed.connect(self._send_failed)
        self._send_thread = start_worker(self, self._send_worker)

    def _message_sent(self):
        self._send_worker = None
        if not self._mode:
            return
        index, who, text = self._current
        if who == 'You':
            self._sent += 1
        self._set_line(index, who, text + '   (✓ sent)')
        self._pump()

    def _send_failed(self, message: str):
        self._send_worker = None
        if not self._mode:
            return
        index, who, text = self._current
        self._set_line(index, who, f'{text}   (✗ not sent)')
        self._add_line('', message)
        self._pump()

    # -- receiving (also called directly by tests) -------------------------
    def _is_own_echo(self, text: str) -> bool:
        now = time.monotonic()
        self._recent_sent = [(t, c) for t, c in self._recent_sent if now - t < 60]
        for i, (t, c) in enumerate(self._recent_sent):
            if c == text:
                del self._recent_sent[i]
                return True
        return False

    def handle_frame(self, text: str):
        if not self._mode:
            return
        if not text.startswith('SL3|'):
            # Plain ggwave text: Waver app, SonarLink 2.0 open chat, our own echo
            text = text.strip()
            if not text or self._is_own_echo(text):
                return
            self._received += 1
            self._add_line('Them' if self._mode == 'open' else 'Them (not encrypted)', text)
            return
        event = self._assembler.feed(text)
        if event is None:
            return
        kind, payload = event
        if kind == 'O':
            self._received += 1
            self._add_line('Them (not encrypted)' if self._mode != 'open' else 'Them', payload)
            return
        if kind in ('K', 'R'):
            self._add_line('', 'You received a message from an RSA chat of an earlier SonarLink. This '
                               'version does not use keys.')
            return
        if self._mode != 'aes':
            self._add_line('', 'You received an encrypted message. To read it, start a chat with the '
                               'password.')
            return
        try:
            blob = base64.b64decode(payload, validate=True)
        except ValueError:
            self._add_line('', 'You received a damaged message. Ask the other person to send it again.')
            return
        try:
            if not is_fss3(blob):
                raise SonarError('You received a message from an earlier SonarLink. The other person needs '
                                 'to update SonarLink.')
            content_type, plaintext = fss3_decrypt(blob, self._password)
            if content_type != CONTENT_TEXT:
                raise SonarError('You received an encrypted file. Files are received on the File page.')
            self._received += 1
            self._add_line('Them', plaintext.decode('utf-8', errors='replace'))
        except WrongSecretError:
            self._add_line('', 'You received a message encrypted with a different password.')
        except SonarError as e:
            self._add_line('', str(e))

    def _check_expired(self):
        for kind, got, total in self._assembler.expired():
            if kind in ('K', 'R'):
                continue
            self._add_line('', f'You received only {got} of {total} packets of a message. Ask the other '
                               'person to send it again.')

    # -- transcript --------------------------------------------------------
    def _add_line(self, who: str, text: str):
        self._transcript.append((datetime.datetime.now().strftime('%H:%M:%S'), who, text))
        self._render()

    def _set_line(self, index: int, who: str, text: str):
        if 0 <= index < len(self._transcript):
            self._transcript[index] = (self._transcript[index][0], who, text)
            self._render()

    @staticmethod
    def _format(line) -> str:
        t, who, text = line
        return f'[{t}] {text}' if not who else f'[{t}] {who}: {text}'

    def _render(self):
        self.transcript_view.setPlainText('\n'.join(self._format(l) for l in self._transcript))
        bar = self.transcript_view.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _save_conversation(self):
        if not self._transcript:
            self.status.show_error('Nothing to save', 'The conversation is empty.')
            return
        ensure_private_directory(RECEIVED_DIR)
        suggested = unique_path(RECEIVED_DIR, f'chat_{self._mode}_{timestamp()}.txt')
        path, _ = QFileDialog.getSaveFileName(self, 'Save conversation', suggested,
                                              'Text file (*.txt)')
        if not path:
            return
        header = (f'SonarLink {APP_VERSION}\n{MODE_TITLES[self._mode]}\nSaved '
                  f'{datetime.datetime.now().isoformat(timespec="seconds")}\n' + '=' * 60 + '\n')
        try:
            write_atomic(path, (header + '\n'.join(self._format(l) for l in self._transcript)
                                + '\n').encode('utf-8'))
        except (OSError, ValueError) as e:
            self.status.show_error('The conversation was not saved', str(e))
            return
        self.status.show_success('Conversation saved', path)
        _flash_button_text(self.save_button, 'Saved')
        log_operation('CHAT', self._mode, 'SAVED')



class AuditLogPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._full_log = ''
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(14)
        root.addWidget(_label('Audit log', 'panelHeading'))
        root.addWidget(_label('<b>The log records which operations were performed and when. It never '
                              'contains messages, file names or passwords.</b>', 'panelSubheading'))
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        refresh = QPushButton('Refresh')
        refresh.clicked.connect(self.refresh)
        buttons.addWidget(refresh)
        open_logs = QPushButton('Open logs folder')
        open_logs.clicked.connect(lambda: open_folder(LOG_DIR))
        buttons.addWidget(open_logs)
        root.addLayout(buttons)
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText('Filter, for example FAILED, SEND or RECEIVE')
        self.filter_edit.textChanged.connect(self._apply_filter)
        root.addWidget(self.filter_edit)
        self.viewer = QPlainTextEdit()
        self.viewer.setReadOnly(True)
        root.addWidget(self.viewer, 1)
        self.refresh()

    def refresh(self):
        self._full_log = get_audit_log()
        self._apply_filter()

    def _apply_filter(self):
        query = self.filter_edit.text().strip().lower()
        if query:
            matches = [l for l in self._full_log.splitlines() if query in l.lower()]
            shown = '\n'.join(matches) if matches else 'No entries match this filter.'
        else:
            shown = self._full_log
        self.viewer.setPlainText(shown)
        bar = self.viewer.verticalScrollBar()
        bar.setValue(bar.maximum())


def _soft_wrap(text: str, every: int = 10) -> str:
    """Zero-width spaces every N characters so a long token (the LNURL) can wrap.
    Display only: the clipboard always gets the real address."""
    return '\u200b'.join(text[i:i + every] for i in range(0, len(text), every))


def credits_qr_pixmap(module_size: int = 4) -> QPixmap:
    quiet = 4
    side = (len(CREDITS_QR_MATRIX) + quiet * 2) * module_size
    image = QImage(side, side, QImage.Format.Format_RGB32)
    image.fill(0xffffffff)
    for row, bits in enumerate(CREDITS_QR_MATRIX):
        for column, bit in enumerate(bits):
            if bit == '1':
                x0 = (column + quiet) * module_size
                y0 = (row + quiet) * module_size
                for y in range(y0, y0 + module_size):
                    for x in range(x0, x0 + module_size):
                        image.setPixel(x, y, 0xff000000)
    return QPixmap.fromImage(image)


class AboutPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(12)
        root.addWidget(_label('About', 'panelHeading'))
        root.addWidget(_label(
            '<b>Exchange messages and small files over sound, without network, cable or Bluetooth. '
            'SonarLink works together with File Secure Suite and QRVaultLink.</b>',
            'panelSubheading'))

        root.addWidget(_label('Features', 'cardTitle'))
        root.addWidget(_label(
            '• Chat over sound, with or without a password. The chat without a password also works '
            'with the ggwave Waver app\n'
            '• Text files up to 1 KB and key files up to 4 KB sent over sound\n'
            '• Encrypted messages and files hidden in WAV audio files\n'
            '• Encrypted content that also opens in File Secure Suite 3 and QRVaultLink, on computer '
            'and phone', 'fieldNote'))

        root.addWidget(_label('Security', 'cardTitle'))
        root.addWidget(_label(
            '• FSS3 format with Argon2id and AES-256-GCM\n'
            '• Your own password, random characters or a passphrase\n'
            '• A private key is accepted only if it has its own password\n'
            '• Without a password, anyone who hears or records the sound can read the content', 'fieldNote'))

        root.addWidget(_label('A note on responsible use', 'cardTitle'))
        root.addWidget(_label(
            ('SonarLink is a neutral tool that protects privacy. The person who uses it is'
             ' responsible for how it is used. Please use it responsibly and lawfully. The '
             'software is open source and is provided as it is, without warranty. The author'
             ' accepts no liability for how others choose to use it.'), 'fieldNote'))

        root.addWidget(_label('Open source', 'cardTitle'))
        root.addWidget(_label(
            ('SonarLink is available under the MIT license. Encrypted content uses the '
             'documented FSS3 format of File Secure Suite and can be decrypted independently'
             ' of this program. The sound is encoded with ggwave by Georgi '
             'Gerganov, under the MIT license. Guide, formats and source code are at '
             'github.com/marianopeluso/SonarLink'), 'fieldNote'))

        root.addSpacing(10)
        root.addWidget(_label('Support the project', 'cardTitle'))
        root.addWidget(_label(('If you find SonarLink useful, you can support the project with a Lightning '
                               'Network donation.'), 'fieldNote'))
        donation_card = QFrame()
        donation_card.setObjectName('card')
        donation_row = QHBoxLayout(donation_card)
        qr = QLabel()
        qr.setPixmap(credits_qr_pixmap(module_size=4))
        donation_row.addWidget(qr, 0, Qt.AlignmentFlag.AlignTop)
        donation_info = QVBoxLayout()
        address = QLabel(_soft_wrap(CREDITS_LNURL))
        address.setObjectName('fingerprint')
        address.setWordWrap(True)
        address.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        donation_info.addWidget(address)
        self.copy_address_button = QPushButton('Copy Lightning address')
        self.copy_address_button.clicked.connect(self._copy_address)
        donation_info.addWidget(self.copy_address_button)
        donation_info.addStretch(1)
        donation_row.addLayout(donation_info, 1)
        root.addWidget(donation_card)
        root.addStretch(1)

    def _copy_address(self):
        QGuiApplication.clipboard().setText(CREDITS_LNURL)
        _flash_button_text(self.copy_address_button, 'Copied')


SEND_AS_DOCUMENT = ('⚠ Send the WAV as a document. If it is converted, compressed or edited, the hidden '
                    'content is lost.')


class RevealedCard(QWidget):
    """The hidden content in two steps, as in QRVaultLink: the password, then only the content.
    A message is shown and saved only on request, a file is saved at once."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('cardPage')
        self._blob = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self.title = _label('', 'cardTitle')
        lay.addWidget(self.title)
        self.entry = PasswordEntry()
        self.entry.setObjectName('cardPage')
        self.entry.password.edit.returnPressed.connect(self._open)
        lay.addWidget(self.entry)
        self.open_button = QPushButton('Open')
        self.open_button.setObjectName('primaryButton')
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self._open)
        lay.addWidget(self.open_button)
        self.status = StatusStrip()
        lay.addWidget(self.status)
        self.text_box = ResultTextBox()
        self.text_box.setObjectName('cardPage')
        self.text_box.on_saved = self._text_saved
        self.text_box.on_error = lambda reason: self.status.show_error('Cannot save the text', reason)
        self.text_box.on_cleared = self._text_cleared
        lay.addWidget(self.text_box)
        self.folder_button = QPushButton('Open folder')
        self.folder_button.clicked.connect(lambda: open_folder(RECEIVED_FILES_DIR))
        self.folder_button.setVisible(False)
        lay.addLayout(_right_row(self.folder_button))
        self.setVisible(False)

    def set_blob(self, blob: bytes):
        self.clear()
        self._blob = blob
        self._ask()
        self.setVisible(True)

    def _ask(self):
        self.title.setText('Enter the password')
        self.entry.setVisible(True)
        self.open_button.setVisible(True)
        self.entry.password.edit.setFocus()

    def _open(self):
        if self._blob is None:
            return
        self.status.clear()
        try:
            password = self.entry.password.text()
            if not password:
                raise SonarError('Enter the password.')
            content_type, plaintext = fss3_decrypt(self._blob, password)
            if content_type == CONTENT_TEXT:
                kind = 'text'
                self.text_box.show_text(plaintext.decode('utf-8'))
                self.title.setText('Message')
            else:
                kind = 'file'
                name, data = split_file_payload(plaintext)
                check_received(name, data)
                path = save_received_file(name, data)[0]
                detail = f'Saved in\n{path}'
                warn = risky_file_note(name)
                if warn:
                    detail += '\n⚠ ' + warn
                self.title.setText('File')
                self.status.show_success(name, detail + '\nThe saved file is not encrypted.')
                self.folder_button.setVisible(True)
        except (SonarError, OSError, ValueError) as e:
            self.status.show_error('Cannot open it', str(e))
            log_operation('WAV reveal', 'content (aes)', 'error', '', log_reason(str(e)))
            return
        self.entry.clear()
        self.entry.setVisible(False)          # second step: only the content
        self.open_button.setVisible(False)
        log_operation('WAV reveal', f'{kind} (aes)', 'ok', '', '')

    def _text_saved(self, path: str):
        self.status.show_success('Text saved', f'Saved in\n{path}')

    def _text_cleared(self):
        """Clear on the message: back to the password."""
        self.status.clear()
        if self._blob is not None:
            self._ask()

    def clear(self):
        self._blob = None
        self.entry.clear()
        self.text_box.clear()
        self.status.clear()
        self.folder_button.setVisible(False)
        self.setVisible(False)


class WavPanel(QWidget):
    """Hide an encrypted message or a small file inside a 16-bit PCM WAV, and reveal it again. The
    same steps as the PNG page of QRVaultLink. The WAV is read from the file, not by listening."""

    MESSAGE_OR_FILE = 'Each WAV contains a message or a file.'

    def __init__(self, parent=None):
        super().__init__(parent)
        self._secret_file = None     # (name, data)
        self._capacity = 0
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 28, 32, 28)
        root.setSpacing(12)
        root.addWidget(_label('WAV', 'panelHeading'))
        root.addWidget(_label(
            '<b>Hide a message or a small file in a WAV audio file, or reveal hidden content.</b>',
            'panelSubheading'))
        root.addWidget(_label(SEND_AS_DOCUMENT, state='weak'))
        root.addWidget(_label(UNRECOVERABLE_WARNING, state='weak'))
        root.addWidget(collapsible_note(
            'Hide\n'
            '1. Choose a cover audio, an uncompressed 16-bit PCM WAV. The program creates a copy and '
            'never changes the original.\n'
            '2. Enter a message or load a file up to 2 MB. Each WAV contains one or the other.\n'
            '3. Choose a password and press Create the WAV. The result is saved in the wav folder and '
            'can be renamed.\n'
            '\n'
            'Reveal\n'
            '1. Choose the original WAV file. The program checks at once whether it contains hidden '
            'content.\n'
            '2. Enter the password and press Open.\n'
            '\n'
            'Security\n'
            '• The hidden content is always encrypted. Hiding it avoids attention, while the password '
            'protects it.\n'
            '• A longer audio leaves fewer traces. Use one that is much longer than needed.\n'
            '\n'
            'Delivery\n'
            '• Send the WAV as a document. In WhatsApp choose Attach and then Document.\n'
            '• The content is read from the file. Playing the WAV near another device does not transfer '
            'it.\n'
            '• Converting the WAV to MP3, editing it or saving it again destroys the hidden content.'))

        self.tab_group, self.tab_buttons = self._toggles(root, (('hide', 'Hide'), ('reveal', 'Reveal')))
        self.hide_card = self._build_hide_card()
        self.reveal_card = self._build_reveal_card()
        root.addWidget(self.hide_card)
        root.addWidget(self.reveal_card)
        self.status = StatusStrip()
        root.addWidget(self.status)
        self.clear_all_button = add_clear_all(
            root, self._clear_all, 'the audio files, the content, the password and the results')
        root.addStretch(1)
        self.tab_buttons['hide'].toggled.connect(lambda c: c and self._show_tab('hide'))
        self.tab_buttons['reveal'].toggled.connect(lambda c: c and self._show_tab('reveal'))
        self.tab_buttons['hide'].setChecked(True)
        self._show_tab('hide')

    def _toggles(self, layout, options) -> tuple:
        """Exclusive buttons in a row: (group, {key: button})."""
        group, buttons, row = QButtonGroup(self), {}, QHBoxLayout()
        for key, text in options:
            b = QPushButton(text)
            b.setObjectName('checkToggle')
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            group.addButton(b)
            buttons[key] = b
            row.addWidget(b)
        layout.addLayout(row)
        return group, buttons

    @staticmethod
    def _card() -> tuple:
        card = QFrame()
        card.setObjectName('card')
        lay = QVBoxLayout(card)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(8)
        return card, lay

    # ================================================================ Hide

    def _build_hide_card(self) -> QFrame:
        card, lay = self._card()
        lay.addWidget(_label('1. Cover audio', 'cardTitle'))
        lay.addWidget(_label('Uncompressed 16-bit PCM WAV. The original is never changed.'))
        self.cover_pick = FilePickRow('Choose the cover WAV', 'WAV audio (*.wav);;All files (*)')
        self.cover_pick.chosen.connect(self._cover_changed)
        self.cover_pick.cleared.connect(self._cover_changed)
        lay.addWidget(self.cover_pick)
        self.cover_note = _label('')
        self.cover_note.setVisible(False)
        lay.addWidget(self.cover_note)

        lay.addWidget(_label('2. What to hide', 'cardTitle'))
        self.what_group, self.what = self._toggles(lay, (('text', 'A message'), ('file', 'A file')))
        self.what_note = _label(self.MESSAGE_OR_FILE)
        lay.addWidget(self.what_note)
        self.msg_page = QWidget()
        self.msg_page.setObjectName('cardPage')
        p = QVBoxLayout(self.msg_page)
        p.setContentsMargins(0, 0, 0, 0)
        self.msg_edit = TextDropEdit(self._files_dropped)
        self.msg_edit.setPlaceholderText('Type or paste a message, or drag a file here')
        self.msg_edit.setMinimumHeight(80)
        self.msg_edit.setMaximumHeight(130)
        self.msg_edit.textChanged.connect(self._update_estimate)
        p.addWidget(self.msg_edit)
        clear_message = QPushButton('Clear')
        clear_message.clicked.connect(self.msg_edit.clear)
        p.addLayout(_right_row(clear_message))
        lay.addWidget(self.msg_page)
        self.file_page = QWidget()
        self.file_page.setObjectName('cardPage')
        p = QVBoxLayout(self.file_page)
        p.setContentsMargins(0, 0, 0, 0)
        p.addWidget(_label('Up to 2 MB. Programs and scripts are not accepted.'))
        self.file_pick = FilePickRow('Choose the file to hide', 'All files (*)')
        self.file_pick.chosen.connect(self._file_changed)
        self.file_pick.cleared.connect(self._file_changed)
        p.addWidget(self.file_pick)
        self.file_note = _label('')
        self.file_note.setVisible(False)
        p.addWidget(self.file_note)
        lay.addWidget(self.file_page)

        lay.addWidget(_label('3. Password', 'cardTitle'))
        self.aes_password = PasswordChooser('Password', confirm=True)
        lay.addWidget(self.aes_password)
        lay.addWidget(_label('Share the password through a secure channel, never together with the WAV.'))
        self.estimate_label = _label('')
        self.estimate_label.setVisible(False)
        lay.addWidget(self.estimate_label)
        self.hide_button = QPushButton('Create the WAV')
        self.hide_button.setObjectName('primaryButton')
        self.hide_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.hide_button.clicked.connect(self._do_hide)
        lay.addWidget(self.hide_button)
        lay.addWidget(_label('The WAV is saved in the wav folder.'))
        self.open_wav_button = QPushButton('Open wav folder')
        self.open_wav_button.clicked.connect(lambda: open_folder(WAV_DIR))
        lay.addLayout(_right_row(self.open_wav_button))

        for b in self.what.values():
            b.toggled.connect(lambda c: c and self._what_changed())
        self.what['text'].setChecked(True)
        return card

    def _kind(self) -> str:
        return 'file' if self.what['file'].isChecked() else 'text'

    def _what_changed(self):
        text = self._kind() == 'text'
        self.msg_page.setVisible(text)
        self.file_page.setVisible(not text)
        self._note(self.MESSAGE_OR_FILE)
        self._update_estimate()

    def _note(self, text: str, state: str = ''):
        self.what_note.setText(text)
        _set_state(self.what_note, state)

    def _files_dropped(self, paths: list):
        """A file dragged or pasted on the message box: it is loaded in 'A file', the message stays."""
        try:
            path = single_file(paths)
        except SonarError as e:
            self._note(f'⚠ {e}', 'error')
            return
        self.what['file'].setChecked(True)
        self.file_pick.set_path(path)
        if self._secret_file and self.msg_edit.toPlainText().strip():
            self._note('File selected. Your message is still available in A message.', 'ok')

    def _cover_changed(self):
        self.status.clear()
        self._capacity = 0
        path = self.cover_pick.path()
        if path:
            try:
                self._capacity = carrier_capacity_bytes(wav_sample_count(path))
                self.cover_note.setText(f'This audio can hide about {human_size(self._capacity)}.')
                _set_state(self.cover_note, '')
            except SonarError as e:
                self.cover_note.setText(f'⚠ {e}')
                _set_state(self.cover_note, 'error')
        self.cover_note.setVisible(bool(path))
        self._update_estimate()

    def _file_changed(self):
        self.status.clear()
        self._secret_file = None
        path = self.file_pick.path()
        if path:
            try:
                self._secret_file = self._load_secret(path)
                name, data = self._secret_file
                notes = [f'{human_size(len(data))}. The file will be hidden with the name {name}.']
                warn = risky_file_note(name)
                if warn:
                    notes.append('⚠ ' + warn)
                if private_key_unprotected(data):
                    notes.append('⚠ ' + UNPROTECTED_KEY_MESSAGE)
                self.file_note.setText('\n'.join(notes))
                _set_state(self.file_note, 'weak' if len(notes) > 1 else '')
            except SonarError as e:
                self.file_note.setText(f'⚠ {e}')
                _set_state(self.file_note, 'error')
        self.file_note.setVisible(bool(path))
        self._update_estimate()

    def _load_secret(self, path: str) -> tuple:
        size = _regular_file_size(path)
        if size == 0:
            raise SonarError('This file is empty.')
        if size > MAX_SECRET_BYTES:
            raise SonarError(f'This file is {human_size(size)}. The limit is 2 MB.')
        try:
            data = read_limited(path, MAX_SECRET_BYTES)
        except (OSError, ValueError) as e:
            raise SonarError(f'Could not read the file. {e}')
        name = transfer_name(path)
        ensure_not_executable(name, data)
        return name, data

    def _payload(self) -> tuple:
        """(plaintext, FSS3 content type, raw content) of what is to be hidden."""
        if self._kind() == 'text':
            text = self.msg_edit.toPlainText()
            if len(text) > MAX_MESSAGE_CHARS:
                raise SonarError(f'The message is too long. The limit is {MAX_MESSAGE_CHARS:,} characters.')
            data = text.encode('utf-8')
            return data, CONTENT_TEXT, data
        if not self._secret_file:
            return b'', CONTENT_FILE, b''
        name, data = self._secret_file
        return text_file_payload(name, data), CONTENT_FILE, data

    def _update_estimate(self, *_):
        if not hasattr(self, 'estimate_label'):
            return
        try:
            payload = self._payload()[0]
        except SonarError:
            payload = b''
        if not payload or not self._capacity:
            self.estimate_label.setVisible(False)
            return
        need = len(payload) + FSS3_OVERHEAD
        if need > self._capacity:
            self.estimate_label.setText(f'⚠ The content needs about {human_size(need)} and the audio can hold '
                                        f'about {human_size(self._capacity)}. Choose a longer audio.')
            _set_state(self.estimate_label, 'error')
        else:
            msg = f'The content uses about {human_size(need)} of the {human_size(self._capacity)} available.'
            if need / self._capacity > 0.25:
                msg += ' A longer audio hides it better.'
            self.estimate_label.setText(msg)
            _set_state(self.estimate_label, '')
        self.estimate_label.setVisible(True)

    def _do_hide(self):
        self.status.clear()
        kind = self._kind()
        label = f'{kind} (aes)'
        try:
            cover = self.cover_pick.path()
            if not cover:
                raise SonarError('Choose the cover audio first.')
            payload, content_type, raw = self._payload()
            if not raw.strip():
                raise SonarError('Enter a message first.' if kind == 'text' else 'Choose a file first.')
            if private_key_unprotected(raw):
                raise SonarError(UNPROTECTED_KEY_MESSAGE)
            if not self.aes_password.refresh():
                raise SonarError(password_problem(self.aes_password.text()) or 'Repeat the password.')
            if not self.aes_password.confirm_weak(self):
                return
            self.status.show_info('Creating the WAV')
            QApplication.processEvents()
            blob = fss3_encrypt(payload, content_type, self.aes_password.text(), self.aes_password.kind())
            ensure_private_directory(WAV_DIR)
            stem = os.path.splitext(transfer_name(os.path.basename(cover)))[0]
            out = unique_path(WAV_DIR, stamped_name(stem + '_x.wav'))
            hide_blob_in_wav(cover, blob, out)
        except SonarError as e:
            self.status.show_error('Cannot create the WAV', str(e))
            log_operation('WAV hide', label, 'error', '', log_reason(str(e)))
            return
        except (OSError, ValueError, MemoryError) as e:
            self.status.show_error('Cannot save the WAV', str(e))
            log_operation('WAV hide', label, 'error', '', 'file write error')
            return
        self.aes_password.clear()
        self.status.show_success('WAV created',
                                 f'The WAV contains your encrypted {"message" if kind == "text" else "file"}.\n'
                                 f'Saved in\n{out}\n\n{SEND_AS_DOCUMENT}')
        log_operation('WAV hide', label, 'ok', '', '')

    # ================================================================ Reveal

    def _build_reveal_card(self) -> QFrame:
        card, lay = self._card()
        lay.addWidget(_label('WAV to read', 'cardTitle'))
        self.reveal_pick = FilePickRow('Choose the WAV', 'WAV audio (*.wav);;All files (*)')
        self.reveal_pick.chosen.connect(self._reveal_changed)
        self.reveal_pick.cleared.connect(self._reveal_changed)
        lay.addWidget(self.reveal_pick)
        self.reveal_info = _label('')
        self.reveal_info.setVisible(False)
        lay.addWidget(self.reveal_info)
        self.revealed = RevealedCard()
        lay.addWidget(self.revealed)
        return card

    def _reveal_changed(self):
        """As soon as a WAV is chosen: check it, then ask for the password."""
        self.status.clear()
        self.revealed.clear()
        path = self.reveal_pick.path()
        if not path:
            self.reveal_info.setVisible(False)
            return
        try:
            blob = reveal_blob_from_wav(path)
            if not is_fss3(blob):
                raise SonarError('This WAV was made with an earlier SonarLink. Open it with that version.')
            fss3_content_type(blob)
        except SonarError as e:
            self.reveal_info.setText(f'⚠ {e}')
            _set_state(self.reveal_info, 'error')
            self.reveal_info.setVisible(True)
            log_operation('WAV reveal', 'audio', 'error', '', log_reason(str(e)))
            return
        self.reveal_info.setText('✓ Hidden content found.')
        _set_state(self.reveal_info, 'ok')
        self.reveal_info.setVisible(True)
        self.revealed.set_blob(blob)

    # ================================================================ helpers

    def _clear_all(self):
        """Hide and Reveal together. The files already saved stay in their folders."""
        self.cover_pick.clear()
        self._cover_changed()
        self.msg_edit.clear()
        self.file_pick.clear()
        self._file_changed()
        self.aes_password.clear()
        self.reveal_pick.clear()
        self._reveal_changed()
        self._note(self.MESSAGE_OR_FILE)

    def _show_tab(self, key: str):
        self.status.clear()
        self.hide_card.setVisible(key == 'hide')
        self.reveal_card.setVisible(key == 'reveal')



class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f'SonarLink {APP_VERSION}')
        screen = QGuiApplication.primaryScreen()
        available = screen.availableGeometry() if screen else None
        width = min(1000, int(available.width() * 0.9)) if available else 960
        height = min(800, int(available.height() * 0.9)) if available else 760
        self.resize(max(560, width), max(420, height))
        self.setMinimumSize(560, 420)

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)

        sidebar = QWidget()
        sidebar.setObjectName('sidebar')
        sidebar.setMinimumWidth(145)
        sidebar.setMaximumWidth(300)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(16, 24, 16, 16)
        side.setSpacing(6)
        side.addWidget(_label('SonarLink', 'appLabel'))
        side.addWidget(_label('AIR-GAPPED TRANSFER\nCHAT AND FILES', 'sidebarCaption'))
        side.addSpacing(20)

        self.file_panel = FilePanel()
        self.send_panel = self.file_panel.send_panel
        self.receive_panel = self.file_panel.receive_panel
        self.chat_panel = ChatPanel()
        self.wav_panel = WavPanel()
        self.audit_panel = AuditLogPanel()
        self.about_panel = AboutPanel()
        self.stack = QStackedWidget()
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav = {}
        pages = [('Chat', self.chat_panel), ('File', self.file_panel),
                 ('WAV', self.wav_panel),
                 ('Audit log', self.audit_panel), ('About', self.about_panel)]
        for name, panel in pages:
            button = QPushButton(name)
            button.setMinimumHeight(42)
            button.setObjectName('navItem')
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            page = self._scroll_page(panel)
            self.stack.addWidget(page)
            self.nav_group.addButton(button)
            button.toggled.connect(lambda checked, p=page, n=name: checked and self._show(n, p))
            self.nav[name] = button
            side.addWidget(button)
        self.nav['Chat'].setChecked(True)
        side.addStretch(1)
        version = _label(f'SonarLink {APP_VERSION}\nFSS3 compatible', 'versionLabel')
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addWidget(version)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(sidebar)
        splitter.addWidget(self.stack)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([190, max(370, width - 190)])
        outer.addWidget(splitter, 1)

    @staticmethod
    def _scroll_page(panel: QWidget) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(panel)
        return scroll

    def _show(self, name: str, page: QWidget):
        if name != 'File':
            self.receive_panel.stop_listening()
        if name == 'Audit log':
            self.audit_panel.refresh()
        self.stack.setCurrentWidget(page)

    def closeEvent(self, event):
        """Stops every audio operation and waits for its thread: Qt aborts the program if a
        thread is still running when the window is destroyed."""
        self.send_panel._stop()
        self.receive_panel.stop_listening()
        self.chat_panel.end_chat()
        for box in self.findChildren(AudioTestBox):
            box.stop()
        for thread in self.findChildren(QThread):
            thread.quit()
            thread.wait(8000)
        super().closeEvent(event)


# Point sizes avoid invalid font metrics on some Qt platforms.
APP_STYLESHEET = """
QWidget#transparentRow {
    background-color: transparent;
}
QProgressBar#strengthBar {
    border: none;
    border-radius: 3px;
    background-color: #e2e8f0;
    max-height: 6px;
}
QProgressBar#strengthBar::chunk {
    border-radius: 3px;
    background-color: #94a3b8;
}
QProgressBar#strengthBar[level="weak"]::chunk {
    background-color: #dc2626;
}
QProgressBar#strengthBar[level="medium"]::chunk {
    background-color: #d97706;
}
QProgressBar#strengthBar[level="strong"]::chunk {
    background-color: #16a34a;
}
* {
    font-family: "Inter", "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Noto Sans", sans-serif;
    font-size: 10.5pt;
    color: #172033;
}
QMainWindow, QWidget {
    background-color: #f4f7fb;
}
#sidebar {
    background-color: #0f172a;
    border-right: 1px solid #1e293b;
}
#appLabel {
    background: transparent;
    font-size: 15pt;
    font-weight: 700;
    color: #ffffff;
}
#sidebarCaption {
    background: transparent;
    font-size: 8pt;
    font-weight: 700;
    letter-spacing: 1px;
    color: #7dd3fc;
}
#versionLabel {
    background: transparent;
    font-size: 8.5pt;
    color: #94a3b8;
}
QSplitter::handle {
    background-color: #dbe3ec;
    width: 5px;
}
QSplitter::handle:hover {
    background-color: #60a5fa;
}
QPushButton#navItem, QPushButton#navDisabled {
    text-align: left;
    padding: 10px 14px;
    border-radius: 8px;
    border: none;
    background: transparent;
    color: #cbd5e1;
    font-size: 10.5pt;
    font-weight: 600;
}
QPushButton#navItem:hover {
    background-color: #1e293b;
    color: #ffffff;
}
QPushButton#navItem:checked {
    background-color: #2563eb;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#navDisabled {
    color: #64748b;
}
#panelHeading {
    font-size: 21pt;
    font-weight: 700;
    color: #0f172a;
}
#panelSubheading {
    font-size: 10.5pt;
    color: #64748b;
}
#phaseBadge {
    background-color: #dbeafe;
    color: #1d4ed8;
    border: 1px solid #bfdbfe;
    border-radius: 10px;
    padding: 3px 11px;
    font-size: 9pt;
    font-weight: 700;
}
#fieldLabel {
    font-size: 10pt;
    font-weight: 700;
    color: #334155;
    margin-top: 6px;
}
#fieldNote {
    font-size: 9.5pt;
    color: #64748b;
}
#fieldNote[state="error"] {
    color: #b42318;
    font-weight: 600;
}
#fieldNote[state="ok"] {
    color: #067647;
    font-weight: 600;
}
#fieldNote[state="weak"] {
    color: #b45309;
    font-weight: 600;
}
#cardTitle {
    font-size: 12pt;
    font-weight: 700;
    color: #0f172a;
}
#card, #resultCard {
    background-color: #ffffff;
    border: 1px solid #d8e0ea;
    border-radius: 12px;
}
#modeToggle {
    background-color: #e8eef6;
    border: 1px solid #d8e0ea;
    border-radius: 10px;
    padding: 3px;
}
QPushButton#modeLeft, QPushButton#modeRight {
    border: none;
    background: transparent;
    padding: 9px 24px;
    border-radius: 7px;
    color: #64748b;
    font-weight: 700;
    font-size: 10.5pt;
}
QPushButton#modeLeft:hover, QPushButton#modeRight:hover {
    color: #1d4ed8;
}
QPushButton#modeLeft:checked, QPushButton#modeRight:checked {
    background-color: #2563eb;
    color: #ffffff;
}
QPushButton#checkToggle {
    text-align: left;
    background-color: #f8fafc;
    border: 1px solid #d8e0ea;
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 10pt;
    font-weight: 600;
    color: #334155;
}
QPushButton#checkToggle:hover {
    border-color: #93c5fd;
    color: #1d4ed8;
}
QPushButton#checkToggle:checked {
    background-color: #eff6ff;
    border-color: #60a5fa;
    color: #1d4ed8;
}
#dropZone {
    background-color: #f8fafc;
    border: 2px dashed #b8c5d4;
    border-radius: 12px;
    padding: 20px;
}
#dropZone[dragActive="true"] {
    border: 2px dashed #2563eb;
    background-color: #eff6ff;
}
#dropIcon {
    font-size: 25pt;
    font-weight: 300;
    color: #3b82f6;
}
#dropHint {
    font-size: 13pt;
    font-weight: 700;
    color: #0f172a;
}
#dropSub {
    font-size: 10pt;
    color: #64748b;
}
QPushButton#browseButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 18px;
    font-weight: 700;
    font-size: 10pt;
}
QPushButton#browseButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #eff6ff;
}
#fileChip {
    background-color: #ffffff;
    border: 1px solid #d8e0ea;
    border-radius: 9px;
}
#fileTypeBadge {
    background-color: #dbeafe;
    color: #1d4ed8;
    border-radius: 5px;
    padding: 4px 6px;
    font-size: 7.5pt;
    font-weight: 800;
}
#fileChipName {
    font-weight: 700;
    font-size: 10.5pt;
    color: #172033;
}
#fileChipSize {
    color: #64748b;
    font-size: 9.5pt;
}
QToolButton#fileChipRemove {
    border: none;
    background: transparent;
    color: #64748b;
    font-weight: 700;
    font-size: 12pt;
    padding: 2px 8px;
}
QToolButton#fileChipRemove:hover {
    color: #b42318;
    background-color: #fef2f2;
}
QLineEdit, QComboBox, QPlainTextEdit {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 11px;
    font-size: 10pt;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QLineEdit:hover, QComboBox:hover, QPlainTextEdit:hover {
    border-color: #94a3b8;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {
    border: 1.5px solid #3b82f6;
}
QLineEdit[readOnly="true"] {
    color: #475569;
    background-color: #f8fafc;
}
QComboBox::drop-down {
    border: none;
    width: 28px;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    selection-background-color: #dbeafe;
    selection-color: #1e3a8a;
    padding: 4px;
}
QToolButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 10pt;
}
QToolButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
}
QToolButton:checked {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #eff6ff;
}
#fingerprint {
    font-family: "Cascadia Mono", "SFMono-Regular", "Consolas", "Noto Sans Mono", monospace;
    font-size: 9pt;
    color: #64748b;
}
#fingerprint[state="ok"] {
    color: #0f766e;
}
#fingerprint[state="error"] {
    color: #b42318;
}
QPushButton#primaryButton {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #2563eb;
    border-radius: 9px;
    padding: 13px;
    font-size: 11.5pt;
    font-weight: 700;
    margin-top: 6px;
}
QPushButton#primaryButton:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
    color: #ffffff;
}
QPushButton#primaryButton:pressed {
    background-color: #1e40af;
    border-color: #1e40af;
}
QPushButton#primaryButton:disabled {
    background-color: #e2e8f0;
    border-color: #e2e8f0;
    color: #94a3b8;
}
QProgressBar {
    background-color: #dbe3ec;
    border: none;
    border-radius: 4px;
    height: 8px;
    color: transparent;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 4px;
}
#statusStrip {
    border-radius: 10px;
    padding: 2px;
}
#statusStrip[state="success"] {
    background-color: #ecfdf5;
    border: 1px solid #a7f3d0;
}
#statusStrip[state="error"] {
    background-color: #fef2f2;
    border: 1px solid #fecaca;
}
#statusTitle {
    font-weight: 700;
    font-size: 11.5pt;
    color: #0f172a;
}
#statusStrip[state="success"] #statusTitle {
    color: #047857;
}
#statusStrip[state="error"] #statusTitle {
    color: #b42318;
}
#statusDetail {
    color: #475569;
    font-size: 9.5pt;
}
QPushButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 9px 14px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton:hover {
    border-color: #60a5fa;
    color: #1d4ed8;
    background-color: #f8fbff;
}
QPushButton:pressed {
    background-color: #eff6ff;
}
QPushButton:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea > QWidget > QWidget {
    background-color: #f4f7fb;
}
QScrollBar:vertical {
    background: transparent;
    width: 20px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #b8c5d4;
    border-radius: 9px;
    min-height: 36px;
}
QScrollBar::handle:vertical:hover {
    background: #94a3b8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 20px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #b8c5d4;
    border-radius: 9px;
    min-width: 36px;
}
QScrollBar::handle:horizontal:hover {
    background: #94a3b8;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
#card QLabel, #resultCard QLabel, QWidget#cardPage, QWidget#cardPage QLabel {
    background: transparent;
}
QToolButton#linkButton, QToolButton#linkButton:checked {
    border: none;
    background: transparent;
    color: #2563eb;
    font-weight: 600;
    padding: 0px;
}
QToolButton#linkButton:hover {
    color: #1d4ed8;
    text-decoration: underline;
}
QPlainTextEdit[state="drop"] {
    border: 2px dashed #2563eb;
    background-color: #eff6ff;
}
"""


def main():
    app = QApplication(sys.argv)
    base_font = QFont('Segoe UI', 10)
    base_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    app.setFont(base_font)
    app.setStyleSheet(APP_STYLESHEET)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
