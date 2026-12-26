"""Clean-room protocol implementation for the Goodix 27c6:5301 ("Milan F" / GF3208) reader.

Pure Python standard library only. Enforces a strict command allowlist so
flash/erase/key-writing opcodes can never be encoded or transmitted.
"""

from __future__ import annotations

import struct
from typing import Iterable, List, Optional, Tuple

# Safe, read/config/capture-only command opcodes.
CMD_NOP = 0x00
CMD_GET_IMAGE = 0x20
CMD_SLEEP = 0x60
CMD_READ_REG = 0x82
CMD_UPLOAD_CONFIG = 0x90
CMD_RESET = 0xA2
CMD_READ_OTP = 0xA6
CMD_FIRMWARE_VERSION = 0xA8
CMD_ACK = 0xB0

ALLOWED_COMMANDS = frozenset(
    {
        CMD_NOP,
        CMD_GET_IMAGE,
        CMD_SLEEP,
        CMD_READ_REG,
        CMD_UPLOAD_CONFIG,
        CMD_RESET,
        CMD_READ_OTP,
        CMD_FIRMWARE_VERSION,
    }
)

# Explicitly documented dangerous opcodes (write flash, erase, option bytes, keys).
BLOCKED_COMMANDS = frozenset({0xA4, 0xE0, 0xE2, 0xF0, 0xF4, 0xF8})

PKT_SIZE = 64
CHECKSUM_SEED = 0xAA
NO_CHECKSUM = 0x88

ACK_FLAG_OK = 0x01
ACK_FLAG_NEED_CONFIG = 0x02

CHIP_ID_MILAN_F = 0x2202
CONFIG_LEN = 256
CONFIG_BODY_LEN = 254

IMG_WIDTH = 108
IMG_HEIGHT = 88
IMG_PIXELS = IMG_WIDTH * IMG_HEIGHT  # 9504
IMG_HEADER_BYTES = 5
IMG_PACKED_BYTES = (IMG_PIXELS * 12) // 8  # 14256
IMG_CRC_BYTES = 4
IMG_PAYLOAD_BYTES = IMG_HEADER_BYTES + IMG_PACKED_BYTES + IMG_CRC_BYTES  # 14265

SCRAMBLE_SEED = 0x12345678

# 254-byte base hardware register configuration table for chip ID 0x2202 (Milan F).
# The final two bytes of the 256-byte upload buffer hold the negated 16-bit checksum.
BASE_CONFIG_2202 = bytes(
    [
        0x08, 0x11, 0x54, 0x65, 0x24, 0x89, 0x24, 0xAD, 0x1C, 0xC9, 0x1C, 0xE5,
        0x04, 0xE9, 0x04, 0xED, 0x13, 0xBA, 0x00, 0x01, 0x00, 0xCA, 0x00, 0x07,
        0x00, 0x84, 0x00, 0x80, 0x81, 0x86, 0x00, 0x80, 0x8C, 0x88, 0x00, 0x80,
        0x97, 0x8A, 0x00, 0x80, 0xB0, 0x8C, 0x00, 0x80, 0x86, 0x8E, 0x00, 0x80,
        0x8C, 0x90, 0x00, 0x80, 0xA0, 0x92, 0x00, 0x80, 0xB3, 0x94, 0x00, 0x80,
        0x84, 0x96, 0x00, 0x80, 0x88, 0x98, 0x00, 0x80, 0xA0, 0x9A, 0x00, 0x80,
        0xB8, 0x56, 0x00, 0x08, 0x28, 0x58, 0x00, 0x48, 0x00, 0x70, 0x00, 0x01,
        0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x26, 0x00, 0x00,
        0x12, 0xD0, 0x00, 0x00, 0x00, 0x20, 0x01, 0x02, 0x04, 0x20, 0x00, 0x10,
        0x40, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x01,
        0x04, 0x5C, 0x00, 0x80, 0x00, 0x28, 0x02, 0x00, 0x00, 0x2A, 0x02, 0x00,
        0x00, 0x82, 0x00, 0x80, 0x15, 0x20, 0x01, 0x82, 0x04, 0x20, 0x00, 0x10,
        0x40, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14, 0x00, 0x80, 0x00, 0x01,
        0x04, 0x5C, 0x00, 0x00, 0x01, 0x28, 0x02, 0x00, 0x00, 0x2A, 0x02, 0x00,
        0x00, 0x82, 0x00, 0x80, 0x15, 0x20, 0x01, 0x08, 0x04, 0x22, 0x00, 0x10,
        0x08, 0x80, 0x00, 0x01, 0x00, 0x5C, 0x00, 0x80, 0x00, 0x28, 0x02, 0x00,
        0x00, 0x2A, 0x02, 0x00, 0x00, 0x82, 0x00, 0x80, 0x15, 0x20, 0x01, 0x08,
        0x04, 0x5C, 0x00, 0x80, 0x00, 0x50, 0x00, 0x01, 0x05, 0x52, 0x00, 0x08,
        0x00, 0x54, 0x00, 0x10, 0x01, 0x28, 0x02, 0x00, 0x00, 0x2A, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]
)

assert len(BASE_CONFIG_2202) == CONFIG_BODY_LEN


def compute_checksum(header_and_payload: bytes) -> int:
    """Compute the Goodix message checksum byte."""
    return (CHECKSUM_SEED - sum(header_and_payload)) & 0xFF


def verify_checksum(frame: bytes) -> bool:
    """Verify a complete Goodix message frame (cmd + size LE16 + payload + cksum)."""
    if len(frame) < 4:
        return False
    cksum = frame[-1]
    if cksum == NO_CHECKSUM:
        return True
    return cksum == compute_checksum(frame[:-1])


def encode_message(cmd: int, payload: bytes = b"", use_checksum: bool = True) -> bytes:
    """Encode a safe host-to-MCU message frame.

    Raises ValueError for any command outside ALLOWED_COMMANDS.
    """
    if cmd in BLOCKED_COMMANDS:
        raise ValueError(f"Refusing blocked flash/erase/key command 0x{cmd:02x}")
    if cmd not in ALLOWED_COMMANDS:
        raise ValueError(f"Refusing non-allowlisted command 0x{cmd:02x}")

    size = len(payload) + 1
    if size > 0xFFFF:
        raise ValueError(f"Payload too large: {len(payload)} bytes")

    body = bytes([cmd]) + struct.pack("<H", size) + payload
    cksum = compute_checksum(body) if use_checksum else NO_CHECKSUM
    return body + bytes([cksum])


def decode_message(frame: bytes, check_checksum: bool = True) -> Tuple[int, bytes]:
    """Decode a reassembled message frame into (cmd, payload)."""
    if len(frame) < 4:
        raise ValueError(f"Message too short: {len(frame)} bytes")
    cmd = frame[0]
    size = struct.unpack_from("<H", frame, 1)[0]
    expected_len = 3 + size
    if len(frame) < expected_len:
        raise ValueError(
            f"Truncated message: got {len(frame)} bytes, expected {expected_len}"
        )
    frame = frame[:expected_len]
    if check_checksum and not verify_checksum(frame):
        raise ValueError(
            f"Bad checksum for cmd 0x{cmd:02x}: got 0x{frame[-1]:02x}, "
            f"expected 0x{compute_checksum(frame[:-1]):02x}"
        )
    return cmd, frame[3:-1]


def packetize(message: bytes) -> List[bytes]:
    """Split a message into 64-byte USB/CDC-ACM packets padded with zeroes."""
    if not message:
        raise ValueError("Cannot packetize empty message")
    cmd = message[0]
    packets: List[bytes] = []

    first = message[:PKT_SIZE]
    packets.append(first.ljust(PKT_SIZE, b"\x00"))

    offset = len(first)
    cont_header = bytes([cmd | 0x01])
    while offset < len(message):
        chunk = message[offset : offset + (PKT_SIZE - 1)]
        packets.append((cont_header + chunk).ljust(PKT_SIZE, b"\x00"))
        offset += len(chunk)
    return packets


class MessageReassembler:
    """Incremental 64-byte packet reassembler for Goodix MCU messages."""

    def __init__(self) -> None:
        self._cmd: Optional[int] = None
        self._expected_len: int = 0
        self._buf = bytearray()

    def reset(self) -> None:
        self._cmd = None
        self._expected_len = 0
        self._buf.clear()

    def feed(self, packet: bytes) -> Optional[bytes]:
        """Feed one 64-byte packet. Returns the full message when complete."""
        if len(packet) != PKT_SIZE:
            raise ValueError(f"Expected {PKT_SIZE}-byte packet, got {len(packet)}")

        if self._cmd is None:
            cmd = packet[0]
            size = struct.unpack_from("<H", packet, 1)[0]
            if size < 1:
                raise ValueError(f"Invalid message size {size} for cmd 0x{cmd:02x}")
            self._cmd = cmd
            self._expected_len = 3 + size
            self._buf.clear()
            self._buf.extend(packet)
        else:
            expected_cont = self._cmd | 0x01
            if packet[0] != expected_cont:
                actual = packet[0]
                self.reset()
                raise ValueError(
                    f"Unexpected continuation byte 0x{actual:02x}, "
                    f"expected 0x{expected_cont:02x}"
                )
            self._buf.extend(packet[1:])

        if len(self._buf) >= self._expected_len:
            msg = bytes(self._buf[: self._expected_len])
            self.reset()
            return msg
        return None


def reassemble_packets(packets: Iterable[bytes]) -> bytes:
    """Reassemble a single complete message from an iterable of 64-byte packets."""
    r = MessageReassembler()
    for pkt in packets:
        msg = r.feed(pkt)
        if msg is not None:
            return msg
    raise ValueError("Incomplete message: ran out of packets")


def parse_ack(payload: bytes) -> Tuple[int, int]:
    """Parse a 0xB0 ACK payload into (acked_cmd, flags)."""
    if len(payload) < 2:
        raise ValueError(f"ACK payload too short: {len(payload)} bytes")
    return payload[0], payload[1]


def parse_chip_id(reg_bytes: bytes) -> int:
    """Parse 4 bytes read from register 0x0000 into the 24-bit chip ID.

    Each 16-bit pair is swapped first (e.g. 02 a0 00 22 -> a0 02 22 00),
    then assembled as swapped[1] | (swapped[2] << 8) | (swapped[3] << 16).
    """
    if len(reg_bytes) < 4:
        raise ValueError(f"Need at least 4 register bytes, got {len(reg_bytes)}")
    swapped = (reg_bytes[1], reg_bytes[0], reg_bytes[3], reg_bytes[2])
    return swapped[1] | (swapped[2] << 8) | (swapped[3] << 16)


def parse_otp_calibration(otp: bytes) -> Optional[Tuple[int, int]]:
    """Derive (tcode, diff) calibration parameters from 32-byte OTP dump."""
    if len(otp) < 0x18:
        return None
    val = otp[0x16]
    inv = otp[0x17]
    if val == 0 or (val + inv) != 0xFF:
        return None
    tcode = ((val >> 4) + 1) * 16
    diff = ((((val & 0x0F) + 2) * 0x6400 // tcode) // 3) >> 4
    return tcode, diff


def _patch_section_tag(
    cfg: bytearray, offset: int, size: int, tag: int, value: int, high_byte_only: bool = False
) -> bool:
    """Patch a (tag LE16, value LE16) entry inside a config section."""
    if offset + size > CONFIG_BODY_LEN:
        raise ValueError(f"Config section out of bounds: {offset}+{size}")
    patched = False
    end = offset + size
    for pos in range(offset, end - 3, 4):
        entry_tag = struct.unpack_from("<H", cfg, pos)[0]
        if entry_tag == tag:
            if high_byte_only:
                cfg[pos + 3] = value & 0xFF
            else:
                struct.pack_into("<H", cfg, pos + 2, value & 0xFFFF)
            patched = True
    return patched


def build_config(otp: Optional[bytes] = None) -> bytes:
    """Build the 256-byte sensor configuration block, patched from OTP if valid."""
    cfg = bytearray(BASE_CONFIG_2202) + bytearray(2)
    if otp is not None:
        calib = parse_otp_calibration(otp)
        if calib is not None:
            tcode, diff = calib
            _patch_section_tag(cfg, cfg[9], cfg[10], 0x005C, tcode, high_byte_only=False)
            _patch_section_tag(cfg, cfg[5], cfg[6], 0x0082, diff, high_byte_only=True)

    words = struct.unpack_from("<127H", cfg, 0)
    total = (0xA5A5 + sum(words)) & 0xFFFF
    cksum = (-total) & 0xFFFF
    struct.pack_into("<H", cfg, CONFIG_BODY_LEN, cksum)
    return bytes(cfg)


def verify_config_checksum(cfg: bytes) -> bool:
    """Verify the 16-bit negated checksum at the end of a 256-byte config block."""
    if len(cfg) != CONFIG_LEN:
        return False
    words = struct.unpack("<128H", cfg)
    return ((0xA5A5 + sum(words)) & 0xFFFF) == 0


def lfsr_keystream_word(state: int) -> Tuple[int, int]:
    """Advance the Goodix 32-bit LFSR and return (keystream_le16_word, next_state)."""
    s = state & 0xFFFFFFFF
    r9 = ((s >> 1) ^ s) & 0xFFFFFFFF

    out = ((s >> 15) & 0x2000) | (s & 0x1000000)
    out >>= 1
    out |= s & 0x20000
    out >>= 2
    out |= s & 0x1000
    out >>= 3
    out |= ((s >> 7) ^ s) & 0x80000
    out >>= 1
    out |= ((s >> 15) ^ s) & 0x4000
    out >>= 2
    out |= s & 0x2000
    out >>= 1
    out |= ((s >> 14) ^ s) & 0x200
    out >>= 1
    out |= r9 & 0x40
    out |= s & 0x20
    out >>= 1
    out |= ((s >> 16) ^ ((s << 3) & 0xFFFFFFFF)) & 0x4000
    out |= ((s >> 9) ^ ((s << 8) & 0xFFFFFFFF)) & 0x800
    out |= ((s >> 20) ^ ((s << 1) & 0xFFFFFFFF)) & 0x4
    out |= (((s << 6) & 0xFFFFFFFF) ^ (s >> 7)) & 0x100
    out |= (s & 0x100) << 7
    out |= s & 0x1

    next_state = ((((r9 >> 30) ^ (s >> 10) ^ s) & 1) << 31) | (s >> 1)
    word = ((out >> 8) & 0xFF) | ((out & 0xFF) << 8)
    return word & 0xFFFF, next_state & 0xFFFFFFFF


def descramble(data: bytes, seed: int = SCRAMBLE_SEED) -> bytes:
    """XOR-descramble (or scramble, self-inverse) 16-bit LE words with the Goodix LFSR."""
    out = bytearray(data)
    state = seed & 0xFFFFFFFF
    for i in range(0, len(out) - 1, 2):
        word, state = lfsr_keystream_word(state)
        out[i] ^= word & 0xFF
        out[i + 1] ^= (word >> 8) & 0xFF
    return bytes(out)


def crc32_mpeg2(data: bytes) -> int:
    """Compute CRC-32/MPEG-2 (poly 0x04C11DB7, init 0xFFFFFFFF, MSB-first, no xorout)."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return crc


def _swap_crc_bytes_be(crc4: bytes) -> int:
    """Interpret trailing 4 CRC bytes as b[2], b[3], b[0], b[1] big-endian."""
    return (crc4[2] << 24) | (crc4[3] << 16) | (crc4[0] << 8) | crc4[1]


def check_image_crc(payload: bytes) -> dict:
    """Check trailing 4-byte CRC against raw and descrambled image buffers for diagnostics."""
    if len(payload) != IMG_PAYLOAD_BYTES:
        raise ValueError(
            f"Expected {IMG_PAYLOAD_BYTES}-byte image payload, got {len(payload)}"
        )
    raw_pixels = payload[IMG_HEADER_BYTES : IMG_HEADER_BYTES + IMG_PACKED_BYTES]
    raw_crc = payload[IMG_HEADER_BYTES + IMG_PACKED_BYTES :]

    descrambled_full = descramble(raw_pixels + raw_crc)
    dec_pixels = descrambled_full[:IMG_PACKED_BYTES]
    dec_crc = descrambled_full[IMG_PACKED_BYTES:]

    crc_of_raw = crc32_mpeg2(raw_pixels)
    crc_of_dec = crc32_mpeg2(dec_pixels)

    raw_swapped = _swap_crc_bytes_be(raw_crc)
    dec_swapped = _swap_crc_bytes_be(dec_crc)
    raw_be = struct.unpack(">I", raw_crc)[0]
    raw_le = struct.unpack("<I", raw_crc)[0]
    dec_be = struct.unpack(">I", dec_crc)[0]
    dec_le = struct.unpack("<I", dec_crc)[0]

    matches = []
    for name, calc, stored in (
        ("raw_data_vs_raw_swapped", crc_of_raw, raw_swapped),
        ("raw_data_vs_dec_swapped", crc_of_raw, dec_swapped),
        ("dec_data_vs_raw_swapped", crc_of_dec, raw_swapped),
        ("dec_data_vs_dec_swapped", crc_of_dec, dec_swapped),
        ("raw_data_vs_raw_be", crc_of_raw, raw_be),
        ("raw_data_vs_raw_le", crc_of_raw, raw_le),
        ("dec_data_vs_dec_be", crc_of_dec, dec_be),
        ("dec_data_vs_dec_le", crc_of_dec, dec_le),
    ):
        if calc == stored:
            matches.append(name)

    return {
        "crc_of_raw": crc_of_raw,
        "crc_of_dec": crc_of_dec,
        "raw_crc_bytes": raw_crc.hex(),
        "dec_crc_bytes": dec_crc.hex(),
        "raw_swapped": raw_swapped,
        "dec_swapped": dec_swapped,
        "matches": matches,
        "ok": bool(matches),
    }


def unpack_12bit(raw: bytes) -> List[int]:
    """Unpack 12-bit packed pixel data (4 pixels per 6 bytes) into integer values."""
    if len(raw) % 6 != 0:
        raise ValueError(f"Packed data length must be a multiple of 6, got {len(raw)}")
    pixels: List[int] = []
    for i in range(0, len(raw), 6):
        b0, b1, b2, b3, b4, b5 = raw[i : i + 6]
        pixels.append(((b0 & 0x0F) << 8) | b1)
        pixels.append((b3 << 4) | (b0 >> 4))
        pixels.append(((b5 & 0x0F) << 8) | b2)
        pixels.append((b4 << 4) | (b5 >> 4))
    return pixels


def ridge_contrast(
    frame: List[int], background: List[int], width: int = IMG_WIDTH, height: int = IMG_HEIGHT
) -> float:
    """Mean absolute horizontal neighbour difference of (background - frame)."""
    if len(frame) != width * height or len(background) != width * height:
        raise ValueError("Frame/background size mismatch")
    total = 0
    count = 0
    for y in range(height):
        row = y * width
        prev = background[row] - frame[row]
        for x in range(1, width):
            cur = background[row + x] - frame[row + x]
            total += abs(cur - prev)
            prev = cur
            count += 1
    return total / count if count else 0.0


def save_pgm(
    pixels: List[int],
    width: int,
    height: int,
    path: str,
    normalize: bool = True,
) -> None:
    """Write an 8-bit binary PGM (P5) image."""
    if len(pixels) != width * height:
        raise ValueError(f"Expected {width * height} pixels, got {len(pixels)}")
    if normalize:
        lo = min(pixels)
        hi = max(pixels)
        span = hi - lo
        if span == 0:
            data = bytes([0] * len(pixels))
        else:
            data = bytes(max(0, min(255, ((p - lo) * 255) // span)) for p in pixels)
    else:
        data = bytes(max(0, min(255, p >> 4)) for p in pixels)

    header = f"P5\n{width} {height}\n255\n".encode("ascii")
    with open(path, "wb") as f:
        f.write(header)
        f.write(data)
