"""Tests for CSV field sanitization in lib/munin_csv.py."""

import csv
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.munin_csv import (
    CSV_FIELD_ORDER,
    CSV_FIELD_ORDER_MALICIOUS_FILTER,
    CSV_FIELD_ORDER_VT_DETECTIONS,
    CSV_FIELDS_HASHES,
    VENDORS,
    sanitizeCSVField,
    writeCSV,
    writeCSVHeader,
)
import lib.munin_vt as munin_vt


class TestCSVSanitization(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.csv_path = os.path.join(self.temp_dir.name, "results.csv")

    def _hugin_field_order(self):
        excluded = {
            "Hybrid Analysis Sample", "MalShare Sample", "MISP", "MISP Events",
            "VALHALLA", "Comment", "Virus", "URLhaus", "User Comments",
        }
        order = [f for f in CSV_FIELD_ORDER if f not in excluded and f not in CSV_FIELDS_HASHES]
        order.extend(CSV_FIELD_ORDER_VT_DETECTIONS)
        order.extend(CSV_FIELD_ORDER_MALICIOUS_FILTER)
        return order

    def test_bare_carriage_return_in_filename_does_not_split_row(self):
        field_order = self._hugin_field_order()
        info = munin_vt.getEmptyInfo()
        info.update({
            "hash": "970c82b9030b353eaafc1231f78e55942909a17e88ae4ef8f6675ff37022625a",
            "rating": "suspicious",
            "positives": 3,
            "filesize": "1.32 MB",
            "filenames": "=\x03\r\x15, =\x03%0D\x15",
            "first_submitted": "2026-09-07 19:17:58",
            "last_submitted": "2026-09-07 19:17:58",
            "filetype": "Win32 EXE",
            "matching_rule": "SUSP_UACBypass_CMSTPLUA_Dec26",
            "malicious_filter": "< 5",
        })

        writeCSVHeader(self.csv_path, field_order, include_vendors=False)
        self.assertTrue(writeCSV(info, self.csv_path, field_order, include_vendors=False))

        with open(self.csv_path, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh, delimiter=";"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Lookup Hash"], info["hash"])
        self.assertEqual(rows[0]["Matching Rule"], "SUSP_UACBypass_CMSTPLUA_Dec26")
        self.assertEqual(rows[0]["Malicious Filter"], "< 5")

        with open(self.csv_path, encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 2)

    def test_all_line_breaks_and_control_chars_are_sanitized(self):
        field_order = ["Lookup Hash", "File Names", "Signer", "Matching Rule"]
        info = {
            "hash": "a" * 64,
            "filenames": "a\r\nb\rc\nd\x0be\x0cf\x1cg\x1dh\x1ei\x85j\u2028k\u2029l\x00m\x01\x1b\x7fn",
            "signer": "北京万博科思征信服务有限公司; \"Inc.\"",
            "matching_rule": "RULE_OK",
        }

        writeCSVHeader(self.csv_path, field_order, include_vendors=False)
        self.assertTrue(writeCSV(info, self.csv_path, field_order, include_vendors=False))

        with open(self.csv_path, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh, delimiter=";"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Matching Rule"], "RULE_OK")
        self.assertEqual(rows[0]["File Names"], "a b c d e f g h i j k lmn")
        self.assertEqual(rows[0]["Signer"], '北京万博科思征信服务有限公司, \\"Inc.\\"')

        with open(self.csv_path, encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 2)

    def test_vendor_results_are_also_sanitized(self):
        field_order = ["Lookup Hash", "Matching Rule"]
        info = {
            "hash": "b" * 64,
            "matching_rule": "RULE_VENDORS",
            "vendor_results": {VENDORS[0]: "Trojan;\r\nBad\x00Name"},
        }

        writeCSVHeader(self.csv_path, field_order, include_vendors=True)
        self.assertTrue(writeCSV(info, self.csv_path, field_order, include_vendors=True))

        with open(self.csv_path, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh, delimiter=";"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][VENDORS[0]], "Trojan, BadName")

    def test_sanitize_csv_field_unit(self):
        self.assertEqual(sanitizeCSVField("a\r\nb"), "a b")
        self.assertEqual(sanitizeCSVField("a\rb"), "a b")
        self.assertEqual(sanitizeCSVField("a\nb"), "a b")
        self.assertEqual(sanitizeCSVField("a\x00b\x1a\x1bc"), "abc")
        self.assertEqual(sanitizeCSVField('a;"b"'), 'a,\\"b\\"')


if __name__ == "__main__":
    unittest.main()
