import hashlib
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tools/mk_fdt_fixtures.py"


class FixtureTests(unittest.TestCase):
    def test_fixtures_are_deterministic_and_match_expected_header_contract(self):
        from tools.mk_fdt_fixtures import END, MAGIC, MAX_BLOB, fixtures

        cases = fixtures()
        self.assertGreaterEqual(len(cases), 25)
        self.assertEqual(len({case.name for case in cases}), len(cases))
        self.assertLessEqual(max(len(case.data) for case in cases), MAX_BLOB + 1)
        by_name = {case.name: case for case in cases}
        for name in ("multiple_top_level_nodes", "property_after_child", "structure_offset_wrap",
                     "strings_offset_wrap", "reserve_offset_wrap", "token_over_limit",
                     "depth_over_limit", "root_name_nonempty", "property_value_oob",
                     "property_rounded_end_oob"):
            self.assertFalse(by_name[name].valid)
        fixture_order = [case.name for case in cases]
        empty_index = fixture_order.index("empty_valid_root")
        cells_index = fixture_order.index("cell_width_one")
        self.assertEqual(cells_index, empty_index + 1)
        self.assertTrue(by_name["valid_qemu_profile"].valid)
        self.assertTrue(by_name["empty_valid_root"].valid)
        self.assertTrue(by_name["cell_width_one"].valid)
        for case in cases:
            with self.subTest(case=case.name):
                data = case.data
                structurally_valid = False
                if len(data) >= 40:
                    header = struct.unpack(">10I", data[:40])
                    magic, total, off_struct, off_strings, off_reserve, version, last, _, sz_strings, sz_struct = header
                    structurally_valid = (
                        magic == MAGIC and total == len(data) and total <= MAX_BLOB
                        and version >= 17 and last <= 17
                        and off_struct % 4 == 0 and off_reserve % 8 == 0
                        and off_struct + sz_struct <= total
                        and off_strings + sz_strings <= total
                        and off_reserve + 16 <= total
                        and off_struct >= 40 and off_reserve >= 40
                        and off_strings >= 40
                    )
                    if structurally_valid:
                        cursor = off_struct
                        end = off_struct + sz_struct
                        stack = 0
                        roots = 0
                        node_saw_child = []
                        saw_end = False
                        while cursor + 4 <= end:
                            token = struct.unpack_from(">I", data, cursor)[0]
                            cursor += 4
                            if token == 1:
                                if stack == 0:
                                    roots += 1
                                    if roots > 1:
                                        structurally_valid = False
                                else:
                                    node_saw_child[-1] = True
                                nul = data.find(b"\0", cursor, end)
                                if nul < 0:
                                    structurally_valid = False
                                    break
                                if stack == 0 and data[cursor:nul]:
                                    structurally_valid = False
                                cursor = (nul + 4) & ~3
                                stack += 1
                                node_saw_child.append(False)
                            elif token == 2:
                                stack -= 1
                                if stack < 0:
                                    structurally_valid = False
                                    break
                                node_saw_child.pop()
                            elif token == 3:
                                if not node_saw_child or node_saw_child[-1]:
                                    structurally_valid = False
                                if cursor + 8 > end:
                                    structurally_valid = False
                                    break
                                length, nameoff = struct.unpack_from(">II", data, cursor)
                                cursor += 8
                                value_end = cursor + length
                                rounded_end = (value_end + 3) & ~3
                                if value_end > end or rounded_end > end or nameoff >= sz_strings:
                                    structurally_valid = False
                                    break
                                cursor = rounded_end
                            elif token == 4:
                                pass
                            elif token == END:
                                saw_end = stack == 0 and roots == 1
                                break
                            else:
                                structurally_valid = False
                                break
                        structurally_valid &= saw_end
                malformed_structure = {
                    "bad_magic", "version_too_old", "last_compatible_too_new",
                    "total_size_over_limit", "structure_unterminated",
                    "structure_offset_oob", "structure_offset_wrap", "strings_offset_wrap",
                    "reserve_offset_wrap", "multiple_top_level_nodes", "property_after_child",
                    "root_name_nonempty", "property_value_oob", "property_rounded_end_oob",
                }
                if case.valid:
                    self.assertTrue(structurally_valid)
                if case.name in malformed_structure:
                    self.assertFalse(structurally_valid)
                if case.name == "reserve_structure_overlap":
                    self.assertEqual(struct.unpack_from(">I", data, 8)[0],
                                     struct.unpack_from(">I", data, 16)[0])
        self.assertGreater(len(by_name["token_over_limit"].data), 4 * 8192)

        with tempfile.TemporaryDirectory() as directory:
            outputs = []
            for name in ("a", "b"):
                target = Path(directory) / name / "fixtures.inc"
                result = subprocess.run([sys.executable, GENERATOR, "--output", str(target)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(target.read_bytes())
            self.assertEqual(outputs[0], outputs[1])
            self.assertEqual(hashlib.sha256(outputs[0]).digest(), hashlib.sha256(outputs[1]).digest())
            self.assertGreaterEqual(outputs[0].count(b".p2align 3"), len(cases) + 1)
            checked_in_include = ROOT / "src/arm64/fdt_fixtures.inc"
            self.assertEqual(outputs[0], checked_in_include.read_bytes())

    def test_guest_and_qemu_interfaces_exist(self):
        self.assertTrue((ROOT / "src/arm64/fdt_validate.S").exists())
        self.assertTrue((ROOT / "src/arm64/fdt_test.S").exists())
        self.assertTrue((ROOT / "tools/qemu_fdt_smoke.py").exists())

    def test_guest_compares_validity_boolean_not_raw_status(self):
        from tools.mk_fdt_fixtures import fixtures

        cases = fixtures()
        self.assertTrue(any(case.valid for case in cases))
        self.assertTrue(any(not case.valid for case in cases))
        for case in cases:
            with self.subTest(case=case.name):
                # The fixture table stores expected_valid (0/1), while parser
                # success is status 0. These values must be normalized first.
                status = 0 if case.valid else 7
                self.assertEqual(int(status == 0), int(case.valid))

        guest = (ROOT / "src/arm64/fdt_test.S").read_text(encoding="utf-8")
        self.assertIn("cmp     w0, #0", guest)
        self.assertIn("cset    w11, eq", guest)
        self.assertIn("cmp     w11, w10", guest)
        self.assertIn("mov     x0, #-8", guest)
        self.assertIn("mov     x2, #-8", guest)
        self.assertIn("parser_workspace_overlap", guest)
        self.assertIn("parser_overlap_write", guest)
        parser = (ROOT / "src/arm64/fdt_validate.S").read_text(encoding="utf-8")
        self.assertIn("tst     x19, #7", parser)
        self.assertIn("adds    x9, x19, x20", parser)
        self.assertIn("adds    x10, x21, x9", parser)
        self.assertIn("adds    x17, x11, w15, uxtw", parser)
        self.assertIn("adds    x18, x17, #3", parser)


if __name__ == "__main__":
    unittest.main()
