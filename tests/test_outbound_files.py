"""Boundary checks. Actual file delivery is verified in the Slack DM."""
import io
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from jsonschema import Draft202012Validator

from maple.action_session import conversation_actions
from maple.outbound_files import FileRejected, allowed_types, check_file


class OutboundFiles(unittest.TestCase):
    def test_send_only_has_a_flag_on_a_worker_result(self):
        def valid(enabled, **args):
            definition = conversation_actions(outgoing=enabled)["say"]
            return Draft202012Validator(definition.parameters).is_valid(args)

        self.assertTrue(valid(True, attachment=True))
        self.assertFalse(valid(False, attachment=True))
        for extra in ({"path": "report.pdf"}, {"delay_seconds": 1}, {"silent": True},
                      {"content": "hi"}, {"cron": "* * * * *"}):
            self.assertFalse(valid(True, attachment=True, **extra))
        self.assertTrue(valid(True, content="hello"))
        self.assertTrue(valid(True, silent=True))

    def test_config_can_only_narrow_supported_formats(self):
        with patch.dict("os.environ", MAPLE_OUTBOUND_FILE_TYPES=" .Txt, EXE ,bat,ps1, *"):
            self.assertEqual(allowed_types(), {"txt"})
            check_file("Report.TXT", b"hello")
            with self.assertRaises(FileRejected):
                check_file("Report.csv", b"hello")
        with patch.dict("os.environ", MAPLE_OUTBOUND_FILE_TYPES=""):
            self.assertFalse(allowed_types())

    def test_no_mismatched_names_or_active_content(self):
        for item in [("a.exe.txt", b"hello"), ("a.cmd", b"exit"), ("a.sh", b"exit"),
                     ("a.txt", b"#!/bin/sh"), ("a.csv", b'label," =1+1"'),
                     ("a.png", b"MZ"), ("a.jpg", b"invalid"), ("a.xlsx", b"PK"),
                     ("a.pdf", b"%PDF-1.4 /J#53 %%EOF"), ("a.pdf", b"%PDF-1.4\n%%EOF")]:
            with self.subTest(item=item), self.assertRaises(FileRejected):
                check_file(*item)

    def test_image_size_and_pixels(self):
        from PIL import Image
        from maple.outbound_files import image_for_delivery, MAX_IMAGE
        stream = io.BytesIO()
        Image.new("RGB", (900, 600), "blue").save(stream, format="PNG", compress_level=0)
        original = stream.getvalue()
        self.assertGreater(len(original), MAX_IMAGE)
        data = image_for_delivery(original)
        self.assertLessEqual(len(data), MAX_IMAGE)
        check_file("photo.jpg", data)
        self.assertEqual(image_for_delivery(data), data)
        with Image.open(io.BytesIO(data)) as image:
            self.assertEqual(image.size, (900, 600))
        with self.assertRaises(FileRejected):
            check_file("wrong.png", data)
        stream = io.BytesIO()
        Image.new("RGB", (8, 8)).save(stream, format="PNG")
        check_file("blue.png", stream.getvalue())
        corrupt = bytearray(stream.getvalue())
        corrupt[-17] ^= 1
        with self.assertRaises(FileRejected):
            check_file("bad.png", bytes(corrupt))

    def test_static_workbook_only(self):
        def book(extra=""):
            out = io.BytesIO()
            with ZipFile(out, "w") as z:
                z.writestr("[Content_Types].xml", "<Types/>")
                z.writestr("_rels/.rels", "<Relationships/>")
                z.writestr("xl/workbook.xml", '<workbook xmlns="urn:sheet"/>')
                z.writestr("xl/worksheets/sheet1.xml", '<worksheet xmlns="urn:sheet"/>')
                if extra:
                    z.writestr(extra, "macro")
            return out.getvalue()
        check_file("list.xlsx", book())
        with self.assertRaises(FileRejected):
            check_file("list.xlsx", book("xl/vbaProject.bin"))
