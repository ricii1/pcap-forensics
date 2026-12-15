import unittest

from pcaptools.extract import find_strings


class ExtractTest(unittest.TestCase):
    def test_ascii_and_utf16_with_offsets(self):
        data = b"\x00\x01hello!\x00\x02" + "secret".encode("utf-16le")
        self.assertEqual(find_strings(data, 6), [(2, "ascii", "hello!"), (10, "utf16le", "secret")])

    def test_utf16_auto_detects_le_and_be_without_shifted_duplicates(self):
        le_bytes = "HelloWorld".encode("utf-16le")
        be_bytes = "BigEndian!".encode("utf-16be")
        data = b"\x01" + le_bytes + b"\x02\x03" + be_bytes + b"\x04"
        expected = [
            (1, "utf16le", "HelloWorld"),
            (1 + len(le_bytes) + 2, "utf16be", "BigEndian!"),
        ]
        self.assertEqual(find_strings(data, 6, "utf16"), expected)
        self.assertEqual(find_strings(data, 6, "both"), expected)

    def test_utf16be_tie_breakers_bom_and_null_terminator(self):
        with_bom = b"\xfe\xff" + "secret".encode("utf-16be") + b"\x00"
        self.assertEqual(find_strings(with_bom, 6, "utf16"), [(2, "utf16be", "secret")])

        with_null_term = b"\x01" + "secret".encode("utf-16be") + b"\x00\x00\x01"
        self.assertEqual(find_strings(with_null_term, 6, "utf16"), [(1, "utf16be", "secret")])

        le_with_bom = b"\xff\xfe" + "secret".encode("utf-16le") + b"\x00\x00"
        self.assertEqual(find_strings(le_with_bom, 6, "utf16"), [(2, "utf16le", "secret")])

    def test_encoding_filter_and_min_len(self):
        data = b"abc\x01" + "wxyz".encode("utf-16le") + b"\x02" + "pqrs".encode("utf-16be")
        self.assertEqual(find_strings(data, 3, "ascii"), [(0, "ascii", "abc")])
        self.assertEqual(find_strings(data, 3, "utf16le"), [
            (4, "utf16le", "wxyz"),
            (14, "utf16le", "pqr"),
        ])
        self.assertEqual(find_strings(data, 3, "utf16be"), [
            (5, "utf16be", "xyz"),
            (13, "utf16be", "pqrs"),
        ])
        self.assertEqual(find_strings(data, 3, "utf16"), [
            (4, "utf16le", "wxyz"),
            (13, "utf16be", "pqrs"),
        ])
        self.assertEqual(find_strings(data, 5), [])

    def test_length_prefix_trim_moves_offset(self):
        data = b"\x00" + bytes([40]) + b"A" * 40
        self.assertEqual(find_strings(data, 6), [(2, "ascii", "A" * 40)])
        self.assertEqual(find_strings(data, 6, trim=False), [(1, "ascii", "(" + "A" * 40)])

    def test_invalid_arguments_raise_value_error(self):
        with self.assertRaises(ValueError):
            find_strings(b"hello!", 6, "utf32")
        with self.assertRaises(ValueError):
            find_strings(b"hello!", 0)
        with self.assertRaises(ValueError):
            find_strings("not bytes", 6)


if __name__ == "__main__":
    unittest.main()
