#!/usr/bin/env python3
"""Read/capture-only hardware probe for the Goodix 27c6:5301 ("Milan F" / GF3208) reader.

Uses only the Python 3 standard library over the CDC-ACM device (/dev/ttyACM0).
Never sends flash, erase, option-byte, or key-writing commands.
"""

from __future__ import annotations

import argparse
import os
import select
import struct
import sys
import termios
import time
from typing import Optional, Tuple

import protocol


class SerialTransport:
    """Minimal raw POSIX termios transport for /dev/ttyACM*."""

    def __init__(self, device: str, timeout: float = 2.0) -> None:
        self.device = device
        self.timeout = timeout
        self.fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        self._configure_raw()

    def _configure_raw(self) -> None:
        attrs = termios.tcgetattr(self.fd)
        # cfmakeraw equivalent
        attrs[0] &= ~(
            termios.IGNBRK
            | termios.BRKINT
            | termios.PARMRK
            | termios.ISTRIP
            | termios.INLCR
            | termios.IGNCR
            | termios.ICRNL
            | termios.IXON
        )
        attrs[1] &= ~termios.OPOST
        attrs[2] &= ~(termios.CSIZE | termios.PARENB | termios.CSTOPB)
        attrs[2] |= termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] &= ~(
            termios.ECHO
            | termios.ECHONL
            | termios.ICANON
            | termios.ISIG
            | termios.IEXTEN
        )
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "SerialTransport":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def drain(self, idle_timeout: float = 0.15, max_bytes: int = 65536) -> int:
        """Discard stale bytes left by ModemManager AT probing."""
        drained = 0
        deadline = time.monotonic() + 2.0
        while drained < max_bytes and time.monotonic() < deadline:
            r, _, _ = select.select([self.fd], [], [], idle_timeout)
            if not r:
                break
            chunk = os.read(self.fd, 4096)
            if not chunk:
                break
            drained += len(chunk)
        return drained

    def write_packet(self, pkt: bytes) -> None:
        if len(pkt) != protocol.PKT_SIZE:
            raise ValueError(f"Expected {protocol.PKT_SIZE}-byte packet")
        view = memoryview(pkt)
        sent = 0
        deadline = time.monotonic() + self.timeout
        while sent < len(pkt):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out writing to device")
            _, w, _ = select.select([], [self.fd], [], remaining)
            if not w:
                raise TimeoutError("Timed out waiting for writable device")
            n = os.write(self.fd, view[sent:])
            sent += n

    def read_packet(self, timeout: Optional[float] = None) -> bytes:
        timeout = self.timeout if timeout is None else timeout
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while len(buf) < protocol.PKT_SIZE:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Timed out reading packet (got {len(buf)}/{protocol.PKT_SIZE} bytes)"
                )
            r, _, _ = select.select([self.fd], [], [], remaining)
            if not r:
                raise TimeoutError(
                    f"Timed out reading packet (got {len(buf)}/{protocol.PKT_SIZE} bytes)"
                )
            chunk = os.read(self.fd, protocol.PKT_SIZE - len(buf))
            if not chunk:
                continue
            buf.extend(chunk)
        return bytes(buf)


class GoodixProbe:
    """High-level safe command client for Goodix 27c6:5301."""

    def __init__(self, transport: SerialTransport) -> None:
        self.tx = transport
        self.reassembler = protocol.MessageReassembler()

    def send_command(
        self,
        cmd: int,
        payload: bytes = b"",
        expect_reply: bool = True,
        timeout: float = 2.0,
        verify_reply_checksum: bool = True,
    ) -> Tuple[int, Optional[bytes]]:
        msg = protocol.encode_message(cmd, payload)
        for pkt in protocol.packetize(msg):
            self.tx.write_packet(pkt)

        # Read ACK (0xB0)
        ack_flags = self._read_ack_for(cmd, timeout=timeout)
        if not expect_reply:
            return ack_flags, None

        reply_cmd, reply_payload = self._read_message(
            timeout=timeout, verify_checksum=verify_reply_checksum
        )
        if reply_cmd != cmd:
            raise RuntimeError(
                f"Unexpected reply cmd 0x{reply_cmd:02x} for request 0x{cmd:02x}"
            )
        return ack_flags, reply_payload

    def _read_message(
        self, timeout: float = 2.0, verify_checksum: bool = True
    ) -> Tuple[int, bytes]:
        self.reassembler.reset()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for complete message")
            pkt = self.tx.read_packet(timeout=remaining)
            raw_msg = self.reassembler.feed(pkt)
            if raw_msg is not None:
                return protocol.decode_message(
                    raw_msg, check_checksum=verify_checksum
                )

    def _read_ack_for(self, expected_cmd: int, timeout: float = 2.0) -> int:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out waiting for ACK of 0x{expected_cmd:02x}")
            cmd, payload = self._read_message(timeout=remaining, verify_checksum=True)
            if cmd != protocol.CMD_ACK:
                raise RuntimeError(
                    f"Expected ACK (0xB0) for 0x{expected_cmd:02x}, got 0x{cmd:02x}"
                )
            acked_cmd, flags = protocol.parse_ack(payload)
            if acked_cmd != expected_cmd:
                raise RuntimeError(
                    f"ACK cmd mismatch: expected 0x{expected_cmd:02x}, got 0x{acked_cmd:02x}"
                )
            if not (flags & protocol.ACK_FLAG_OK):
                raise RuntimeError(
                    f"Command 0x{expected_cmd:02x} not acknowledged (flags=0x{flags:02x})"
                )
            return flags

    def nop(self) -> int:
        flags, _ = self.send_command(protocol.CMD_NOP, b"\x00\x00", expect_reply=False)
        return flags

    def firmware_version(self) -> str:
        _, payload = self.send_command(protocol.CMD_FIRMWARE_VERSION, b"\x00\x00")
        assert payload is not None
        parts = [p.decode("ascii", errors="replace") for p in payload.split(b"\x00") if p]
        return ", ".join(parts)

    def reset(self) -> bytes:
        _, payload = self.send_command(protocol.CMD_RESET, b"\x01\x14")
        assert payload is not None
        return payload

    def read_reg(self, addr: int, length: int) -> bytes:
        payload_req = struct.pack("<BHH", 0x00, addr, length)
        _, payload = self.send_command(protocol.CMD_READ_REG, payload_req)
        assert payload is not None
        return payload

    def read_chip_id(self) -> Tuple[int, bytes]:
        raw = self.read_reg(0x0000, 4)
        return protocol.parse_chip_id(raw), raw

    def read_otp(self) -> bytes:
        _, payload = self.send_command(protocol.CMD_READ_OTP, b"\x00\x00")
        assert payload is not None
        return payload

    def upload_config(self, cfg: bytes) -> bytes:
        _, payload = self.send_command(protocol.CMD_UPLOAD_CONFIG, cfg)
        assert payload is not None
        return payload

    def get_image_payload(self) -> bytes:
        _, payload = self.send_command(
            protocol.CMD_GET_IMAGE,
            b"\x01\x00",
            timeout=3.0,
            verify_reply_checksum=False,
        )
        assert payload is not None
        return payload

    def sleep(self) -> int:
        flags, _ = self.send_command(protocol.CMD_SLEEP, b"\x01\x00", expect_reply=False)
        return flags


def _print_stats(label: str, pixels: list[int]) -> None:
    mean = sum(pixels) / len(pixels)
    print(f"  {label}: min={min(pixels)} max={max(pixels)} mean={mean:.1f}")


def _print_crc(label: str, payload: bytes) -> None:
    info = protocol.check_image_crc(payload)
    status = "MATCH" if info["ok"] else "NO_MATCH"
    print(
        f"  {label} CRC32/MPEG-2 [{status}]: "
        f"calc_raw=0x{info['crc_of_raw']:08x} calc_dec=0x{info['crc_of_dec']:08x} "
        f"raw_tail={info['raw_crc_bytes']} dec_tail={info['dec_crc_bytes']}"
    )
    if info["matches"]:
        print(f"    matched conventions: {', '.join(info['matches'])}")


def cmd_info(args: argparse.Namespace) -> int:
    with SerialTransport(args.device) as tx:
        drained = tx.drain()
        if drained:
            print(f"Drained {drained} stale byte(s) from {args.device}")

        probe = GoodixProbe(tx)
        try:
            nop_flags = probe.nop()
            print(f"NOP ACK flags: 0x{nop_flags:02x}")

            fw = probe.firmware_version()
            print(f"Firmware: {fw}")

            reset_reply = probe.reset()
            print(f"Reset reply: {reset_reply.hex(' ')}")

            chip_id, raw_id = probe.read_chip_id()
            print(f"Chip ID: 0x{chip_id:04x} (raw reg 0x0000: {raw_id.hex(' ')})")

            otp = probe.read_otp()
            print(f"OTP ({len(otp)} bytes): {otp.hex(' ')}")

            calib = protocol.parse_otp_calibration(otp)
            if calib is not None:
                tcode, diff = calib
                print(
                    f"OTP calibration: valid (otp[0x16]=0x{otp[0x16]:02x}, "
                    f"otp[0x17]=0x{otp[0x17]:02x}) -> tcode={tcode}, diff=0x{diff:02x}"
                )
            else:
                print("OTP calibration: not present or checksum mismatch (using base config)")
        finally:
            try:
                probe.sleep()
                print("Sensor placed in sleep mode.")
            except Exception as exc:
                print(f"Warning: sleep command failed: {exc}", file=sys.stderr)
    return 0


def _capture_decoded_frame(probe: GoodixProbe) -> Tuple[bytes, list[int]]:
    payload = probe.get_image_payload()
    if len(payload) != protocol.IMG_PAYLOAD_BYTES:
        raise RuntimeError(
            f"Unexpected image payload length {len(payload)} "
            f"(expected {protocol.IMG_PAYLOAD_BYTES})"
        )
    raw_pixels = payload[
        protocol.IMG_HEADER_BYTES : protocol.IMG_HEADER_BYTES + protocol.IMG_PACKED_BYTES
    ]
    descrambled = protocol.descramble(raw_pixels)
    return payload, protocol.unpack_12bit(descrambled)


def cmd_capture(args: argparse.Namespace) -> int:
    os.makedirs(args.out, exist_ok=True)
    with SerialTransport(args.device) as tx:
        drained = tx.drain()
        if drained:
            print(f"Drained {drained} stale byte(s) from {args.device}")

        probe = GoodixProbe(tx)
        try:
            probe.nop()
            fw = probe.firmware_version()
            print(f"Firmware: {fw}")
            probe.reset()

            chip_id, raw_id = probe.read_chip_id()
            print(f"Chip ID: 0x{chip_id:04x} (raw: {raw_id.hex(' ')})")
            if chip_id != protocol.CHIP_ID_MILAN_F:
                raise RuntimeError(
                    f"Unsupported chip ID 0x{chip_id:04x} (expected 0x{protocol.CHIP_ID_MILAN_F:04x})"
                )

            otp = probe.read_otp()
            cfg = protocol.build_config(otp)
            reply = probe.upload_config(cfg)
            print(f"Config uploaded (reply: {reply.hex(' ')})")

            print("Capturing empty-sensor baseline frame...")
            base_payload, baseline = _capture_decoded_frame(probe)
            _print_crc("Baseline", base_payload)
            _print_stats("Baseline", baseline)
            base_mean = sum(baseline) / len(baseline)

            base_path = os.path.join(args.out, "baseline.pgm")
            protocol.save_pgm(
                baseline, protocol.IMG_WIDTH, protocol.IMG_HEIGHT, base_path, normalize=True
            )
            print(f"Saved {base_path}")

            print(
                f"\nPlace a finger firmly on the power-button sensor within {args.wait:.0f}s..."
            )
            deadline = time.monotonic() + args.wait
            best_contrast = 0.0
            best_frame: Optional[list[int]] = None
            best_payload: Optional[bytes] = None
            threshold = args.threshold

            while time.monotonic() < deadline:
                payload, frame = _capture_decoded_frame(probe)
                contrast = protocol.ridge_contrast(frame, baseline)
                mean_drop = base_mean - (sum(frame) / len(frame))
                print(
                    f"  poll: contrast={contrast:5.1f}  mean_drop={mean_drop:6.1f}",
                    flush=True,
                )
                if contrast > best_contrast:
                    best_contrast = contrast
                    best_frame = frame
                    best_payload = payload
                if contrast >= threshold:
                    print(f"Finger detected (contrast={contrast:.1f} >= {threshold:.1f})!")
                    break
                time.sleep(0.05)

            if best_frame is None or best_payload is None:
                print("No frames captured.")
                return 1

            _print_crc("Finger", best_payload)
            _print_stats("Finger raw", best_frame)

            raw_path = os.path.join(args.out, "finger_raw.pgm")
            protocol.save_pgm(
                best_frame, protocol.IMG_WIDTH, protocol.IMG_HEIGHT, raw_path, normalize=True
            )

            diff = [b - f for b, f in zip(baseline, best_frame)]
            diff_path = os.path.join(args.out, "finger_diff.pgm")
            protocol.save_pgm(
                diff, protocol.IMG_WIDTH, protocol.IMG_HEIGHT, diff_path, normalize=True
            )
            print(f"Saved {raw_path} and {diff_path} (best contrast={best_contrast:.1f})")
        finally:
            try:
                probe.sleep()
                print("Sensor placed in sleep mode.")
            except Exception as exc:
                print(f"Warning: sleep command failed: {exc}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safe read/capture-only hardware probe for Goodix 27c6:5301 (Milan F)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Query firmware, chip ID, and OTP calibration.")
    p_info.add_argument("--device", default="/dev/ttyACM0", help="CDC-ACM device path.")
    p_info.set_defaults(func=cmd_info)

    p_cap = sub.add_parser(
        "capture", help="Upload RAM config, capture baseline and finger PGM images."
    )
    p_cap.add_argument("--device", default="/dev/ttyACM0", help="CDC-ACM device path.")
    p_cap.add_argument("--out", default="captures", help="Output directory for PGM files.")
    p_cap.add_argument(
        "--wait", type=float, default=15.0, help="Seconds to wait for finger placement."
    )
    p_cap.add_argument(
        "--threshold",
        type=float,
        default=18.0,
        help="Ridge-contrast threshold for finger detection.",
    )
    p_cap.set_defaults(func=cmd_capture)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
