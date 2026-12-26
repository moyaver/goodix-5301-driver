"""Unit tests for the Goodix 27c6:5301 clean-room protocol module."""

import os
import struct
import tempfile
import unittest

import protocol


class TestGoodix5301Protocol(unittest.TestCase):
    def test_checksum_and_verify(self):
        frame = protocol.encode_message(protocol.CMD_NOP, b"\x00\x00")
        self.assertEqual(frame[0], protocol.CMD_NOP)
        self.assertEqual(struct.unpack_from("<H", frame, 1)[0], 3)
        self.assertEqual(frame[-1], (0xAA - sum(frame[:-1])) & 0xFF)
        self.assertTrue(protocol.verify_checksum(frame))

        corrupted = bytearray(frame)
        corrupted[-1] ^= 0xFF
        self.assertFalse(protocol.verify_checksum(bytes(corrupted)))

        no_cksum = protocol.encode_message(
            protocol.CMD_GET_IMAGE, b"\x01\x00", use_checksum=False
        )
        self.assertEqual(no_cksum[-1], protocol.NO_CHECKSUM)
        self.assertTrue(protocol.verify_checksum(no_cksum))

    def test_blocked_and_unknown_commands_rejected(self):
        for bad_cmd in (0xA4, 0xE0, 0xE2, 0xF0, 0xF4, 0xF8, 0x12, 0xFE):
            with self.assertRaises(ValueError):
                protocol.encode_message(bad_cmd, b"\x00")

    def test_packetize_and_reassemble_single_and_multi(self):
        # Single packet with stale trailing padding bytes
        small = protocol.encode_message(protocol.CMD_FIRMWARE_VERSION, b"\x00\x00")
        pkts = protocol.packetize(small)
        self.assertEqual(len(pkts), 1)
        self.assertEqual(len(pkts[0]), protocol.PKT_SIZE)
        noisy = pkts[0][: len(small)] + b"\xAB" * (protocol.PKT_SIZE - len(small))
        reassembled = protocol.reassemble_packets([noisy])
        self.assertEqual(reassembled, small)
        cmd, payload = protocol.decode_message(reassembled)
        self.assertEqual(cmd, protocol.CMD_FIRMWARE_VERSION)
        self.assertEqual(payload, b"\x00\x00")

        # Multi-packet (256-byte config upload)
        cfg = protocol.build_config()
        msg = protocol.encode_message(protocol.CMD_UPLOAD_CONFIG, cfg)
        pkts = protocol.packetize(msg)
        self.assertGreater(len(pkts), 4)
        for p in pkts[1:]:
            self.assertEqual(p[0], protocol.CMD_UPLOAD_CONFIG | 0x01)
            self.assertEqual(len(p), protocol.PKT_SIZE)
        reassembled = protocol.reassemble_packets(pkts)
        self.assertEqual(reassembled, msg)
        cmd, payload = protocol.decode_message(reassembled)
        self.assertEqual(cmd, protocol.CMD_UPLOAD_CONFIG)
        self.assertEqual(payload, cfg)

    def test_parse_ack(self):
        acked_cmd, flags = protocol.parse_ack(bytes([protocol.CMD_NOP, 0x03]))
        self.assertEqual(acked_cmd, protocol.CMD_NOP)
        self.assertEqual(flags, 0x03)
        with self.assertRaises(ValueError):
            protocol.parse_ack(b"\x00")

    def test_parse_chip_id(self):
        self.assertEqual(protocol.parse_chip_id(bytes([0x02, 0xA0, 0x00, 0x22])), 0x2202)
        with self.assertRaises(ValueError):
            protocol.parse_chip_id(b"\x01\x02")

    def test_build_config_checksum_and_otp_patch(self):
        base = protocol.build_config()
        self.assertEqual(len(base), protocol.CONFIG_LEN)
        self.assertTrue(protocol.verify_config_checksum(base))

        # Construct synthetic valid OTP: otp[0x16]=0x23 -> tcode=(2+1)*16=48
        # diff = (((3+2) * 0x6400 // 48) // 3) >> 4
        otp = bytearray(32)
        otp[0x16] = 0x23
        otp[0x17] = 0xFF - 0x23
        expected_tcode = ((0x23 >> 4) + 1) * 16
        expected_diff = ((((0x23 & 0x0F) + 2) * 0x6400 // expected_tcode) // 3) >> 4

        patched = protocol.build_config(bytes(otp))
        self.assertEqual(len(patched), protocol.CONFIG_LEN)
        self.assertTrue(protocol.verify_config_checksum(patched))

        # Tag 0x005C in section at (cfg[9], cfg[10]) -> byte 205 (val LE16)
        self.assertEqual(struct.unpack_from("<H", patched, 205)[0], 0x005C)
        self.assertEqual(struct.unpack_from("<H", patched, 207)[0], expected_tcode)

        # Tag 0x0082 in section at (cfg[5], cfg[6]) -> byte 169 (high byte of val)
        self.assertEqual(struct.unpack_from("<H", patched, 169)[0], 0x0082)
        self.assertEqual(patched[171], base[171])
        self.assertEqual(patched[172], expected_diff & 0xFF)

    def test_descramble_self_inverse_and_deterministic(self):
        sample = bytes(range(64))
        s1 = protocol.descramble(sample)
        s2 = protocol.descramble(sample)
        self.assertEqual(s1, s2)
        self.assertNotEqual(s1, sample)
        self.assertEqual(protocol.descramble(s1), sample)

    def test_unpack_12bit(self):
        # Craft 4 distinct 12-bit pixels: p0=0x123, p1=0x456, p2=0x789, p3=0xABC
        p0, p1, p2, p3 = 0x123, 0x456, 0x789, 0xABC
        b0 = ((p1 & 0x0F) << 4) | ((p0 >> 8) & 0x0F)
        b1 = p0 & 0xFF
        b2 = p2 & 0xFF
        b3 = (p1 >> 4) & 0xFF
        b4 = (p3 >> 4) & 0xFF
        b5 = ((p3 & 0x0F) << 4) | ((p2 >> 8) & 0x0F)
        self.assertEqual(protocol.unpack_12bit(bytes([b0, b1, b2, b3, b4, b5])), [p0, p1, p2, p3])

        full = bytes(protocol.IMG_PACKED_BYTES)
        self.assertEqual(len(protocol.unpack_12bit(full)), protocol.IMG_PIXELS)

    def test_crc32_mpeg2_standard_vector(self):
        self.assertEqual(protocol.crc32_mpeg2(b"123456789"), 0x0376E6E7)

    def test_save_pgm(self):
        width, height = 8, 4
        pixels = list(range(0, width * height * 100, 100))
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "test.pgm")
            protocol.save_pgm(pixels, width, height, out, normalize=True)
            with open(out, "rb") as f:
                data = f.read()
        expected_header = f"P5\n{width} {height}\n255\n".encode("ascii")
        self.assertTrue(data.startswith(expected_header))
        self.assertEqual(len(data), len(expected_header) + width * height)


if __name__ == "__main__":
    unittest.main()
