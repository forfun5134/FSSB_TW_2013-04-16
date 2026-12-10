"""Regression tests for switchwalk tokenization, dispatcher fallthrough, and P2P loop extraction."""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cparse import ADDR2IDX, BODIES
from analyze_p2p import analyze_p2p_fn, layout_sig, norm_lsig
from switchwalk import extract_dispatcher, parse_cases, tokenize_stmts


class SwitchCaseFallthroughTests(unittest.TestCase):
    def test_consecutive_empty_labels_bind_to_the_next_action(self) -> None:
        cases = parse_cases(
            """
            case 1:
            case 2:
            case 3:
                dispatch_first();
                break;
            case 4:
                dispatch_second();
                break;
            default:
                fallback();
                break;
            """
        )
        self.assertEqual(
            cases,
            [
                ([1, 2, 3], [("stmt", "dispatch_first()"), ("stmt", "break")]),
                (4, [("stmt", "dispatch_second()"), ("stmt", "break")]),
                (None, [("stmt", "fallback()"), ("stmt", "break")]),
            ],
        )

    def test_explicit_break_does_not_fall_through_to_the_next_case(self) -> None:
        cases = parse_cases("case 5: break; case 6: dispatch(); break;")
        self.assertEqual(
            cases,
            [
                (5, [("stmt", "break")]),
                (6, [("stmt", "dispatch()"), ("stmt", "break")]),
            ],
        )

    def test_base_dispatcher_matches_all_decompiled_case_ids(self) -> None:
        # 66 hexadecimal case labels plus decimal comparisons for 5002 (!=),
        # 6171 (==), and 8214 (==). Keep this exact set as a guard against
        # silently dropping labels from long fallthrough groups.
        expected = {
            1024, 1032, 1501, 5002, 5504, 6057, 6082, 6171,
            6194, 6195, 6196, 6220, 6222, 6420, 6421, 6422, 6423,
            6827, 6828, 6894, 8066, 8214, 8281,
            8362, 8363, 8365, 8367, 8370, 8372, 8373, 8375, 8377,
            8378, 8381, 8385, 8387, 8388, 8390, 8392, 8394, 8395,
            8397, 8398, 8399, 8400, 8401, 8403, 8404, 8407, 8410,
            8413, 8414, 8416, 8417, 8418, 8419, 8421, 8422, 8424,
            8426, 8430, 8431, 8432, 8450, 8760, 9181, 9185, 10022,
            40003,
        }
        source_body = BODIES[ADDR2IDX["005EB290"]]
        source_cases = {
            int(value, 16)
            for value in re.findall(r"\bcase\s+(0x[0-9A-Fa-f]+)u?\s*:", source_body)
        }
        source_comparisons = {
            int(value)
            for value in re.findall(r"\ba2\s*(?:==|!=)\s*(\d+)\b", source_body)
        }
        self.assertEqual(len(source_cases), 66)
        self.assertEqual(source_comparisons, {5002, 6171, 8214})
        self.assertEqual(source_cases | source_comparisons, expected)

        result, _ = extract_dispatcher(source_body)
        actual = {pid for pid in result if isinstance(pid, int)}
        self.assertEqual(actual, source_cases | source_comparisons)
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), 69)
        self.assertEqual(
            {pid for pid, actions in result.items()
             if isinstance(pid, int) and any("SUB_5EB9C0" in a["calls"] for a in actions)},
            {
                5002, 8066, 8362, 8363, 8365, 8367, 8370, 8372, 8375,
                8385, 8388, 8390, 8392, 8394, 8395, 8397, 8398, 8399,
                8400, 8401, 8407, 8410, 8414, 8416, 8417, 8418, 8421,
                8422, 8424, 8426, 10022,
            },
        )

    def test_ida_pseudofunction_quotes_preserve_following_control_flow(self) -> None:
        # Hex-Rays' `name' pseudo-function delimiters are not C char literals.
        # Keep the surrounding call as a statement so later loops are tokenized.
        nodes = tokenize_stmts(
            """
            `eh vector constructor iterator'(
                v15, 0x10u, 2,
                (void (__thiscall *)(void *))sub_A59C90,
                (void (__thiscall *)(void *))sub_A4DA70);
            v17 = count;
            for (i = 0; i < v17; ++i) {
                read_byte(a2, &value);
            }
            `eh vector destructor iterator'(v15, 0x10u, 2, sub_A4DA70);
            """
        )
        self.assertEqual([node[0] for node in nodes], ["stmt", "stmt", "loop", "stmt"])
        self.assertEqual(nodes[2][1:3], ("for", "i = 0; i < v17; ++i"))
        self.assertEqual(nodes[2][3], [("stmt", "read_byte(a2, &value)")])

    def test_pid_1300_relay_writer_and_reader_preserve_counted_loops(self) -> None:
        # A4D770's PID 1300 relay writer has a two-byte header and writes two
        # bytes per container entry; A1CBE0 conditionally reads the same shape.
        # Keep the loop-bearing source layout, rather than treating the function
        # as four unrelated fixed bytes.
        writer = analyze_p2p_fn(ADDR2IDX["00A4D770"], mode="write")
        reader = analyze_p2p_fn(ADDR2IDX["00A1CBE0"], mode="read")
        self.assertEqual(
            layout_sig(writer["ops"]),
            "u8[1] u8[1] u8[1]*loop<until_break> u8[1]*loop<until_break>",
        )
        reader_layouts = {norm_lsig(path["layout"]) for path in reader["paths"] if path["layout"]}
        writer_layouts = {norm_lsig(path["layout"]) for path in writer["paths"] if path["layout"]}
        self.assertTrue(writer_layouts & reader_layouts, (writer_layouts, reader_layouts))
        self.assertTrue(all("loop<until_break>" in path["layout"] for path in writer["paths"] if path["ops"]))
        self.assertTrue(any(op["loop"] for op in writer["ops"]))


if __name__ == "__main__":
    unittest.main()
