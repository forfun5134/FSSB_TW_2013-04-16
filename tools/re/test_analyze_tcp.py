"""Regression tests for TCP payload offset and sender-loop analysis."""

import collections
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_tcp import (
    ADDR2IDX,
    analyze_tcp_reader,
    analyze_tcp_senders,
    combine_read_bounds,
    deref_casted_pointer_add,
    eval_ptr_expr,
    _contains_current_loop_break,
    _loop_trip_count,
)
from switchwalk import tokenize_stmts
from cparse import BODIES, FUNCS, eval_len_expr, find_calls, parse_locals
from gen_docs_tables import TCP_SEM, s2c_c2s_pid_label
from c2s_length_audit import compare_c2s_length_records


class CastedPointerArithmeticTests(unittest.TestCase):
    def test_byte_casted_count_is_at_wire_offset_four(self) -> None:
        # In sub_862A00, *((_BYTE *)a2 + 4) is the packet count byte.
        # a2 is declared int*, but the cast makes this a byte offset, not +16.
        expr = "*((_BYTE *)a2 + 4)"
        parsed = deref_casted_pointer_add(expr)
        self.assertEqual(parsed, (1, "(_BYTE *)a2 + 4"))
        self.assertEqual(
            eval_ptr_expr(parsed[1], {"a2": ("@payload", 0)}, {"a2": "int *"}, {}),
            ("@payload", 4),
        )
        reads = analyze_tcp_reader(ADDR2IDX["00862A00"])["reads"]
        self.assertIn((4, 1, "v36"), [(r["off"], r["width"], r["dst"]) for r in reads])
        self.assertNotIn((16, 1, "v36"), [(r["off"], r["width"], r["dst"]) for r in reads])

    def test_dynamic_minimum_survives_report_bound_merge(self) -> None:
        # sub_862A00 reads the 5B fixed header, then count × 6B. The S2C report
        # must not degrade this symbolic requirement to the old placeholder zero.
        reader = analyze_tcp_reader(ADDR2IDX["00862A00"])
        self.assertEqual(reader["min_len_needed"], "5+v36*6")
        self.assertEqual(combine_read_bounds(reader["min_len_needed"], []), "5+v36*6")
        self.assertEqual(
            combine_read_bounds(reader["min_len_needed"], [{"off": 8, "width": 4}]),
            "max(5+v36*6, 12)",
        )
        self.assertEqual(combine_read_bounds(5, [{"off": 4, "width": 4}]), 8)

    def test_actionslot_owned_list_has_u16_count_and_dynamic_nine_byte_read_bound(self) -> None:
        # sub_767910 reads u16 count + N rows of {i32 id, u8 type, i32 value}.
        # Keep this as a reader lower bound; it does not assert a complete wire length.
        reader = analyze_tcp_reader(ADDR2IDX["00767910"])
        self.assertEqual(reader["min_len_needed"], "2+v7*9")
        reads = reader["reads"]
        self.assertIn((0, 2, "v7"), [(r["off"], r["width"], r["dst"]) for r in reads])
        for expected in ((2, 4, "v5[0]"), (6, 1, "LOBYTE(v5[1])"), (7, 4, "v5[2]")):
            self.assertIn(expected, [(r["off"], r["width"], r["dst"]) for r in reads])
        self.assertTrue(all(r.get("loop") == ["loop<v7>"] for r in reads[1:]))

    def test_actionslot_secondary_lists_keep_eight_byte_dynamic_bounds(self) -> None:
        # 6889 and 6891 use separate S2C handlers/UI ranges, but each row is two i32 values.
        for address in ("00767B50", "00767E10"):
            with self.subTest(reader=address):
                reader = analyze_tcp_reader(ADDR2IDX[address])
                self.assertEqual(reader["min_len_needed"], "2+v17*8")
                reads = {(r["off"], r["width"], r["dst"]) for r in reader["reads"]}
                self.assertTrue({(0, 2, "v17"), (2, 4, "v15[0]"), (6, 4, "v15[2]")} <= reads)

    def test_actionslot_sender_fields_and_conditional_slot_byte(self) -> None:
        # sub_769B10 constructs 6892 as selector, button flag, and action id;
        # selector 1 extends the payload by one byte at offset 6.
        sender = BODIES[ADDR2IDX["00769B10"]]
        self.assertRegex(sender, r"v9\[0\]\s*=\s*a3;\s*v9\[1\]\s*=\s*a4;\s*v10\s*=\s*v8;")
        self.assertRegex(
            sender,
            r"if\s*\(\s*a3\s*==\s*1\s*\)\s*\{\s*v11\s*=\s*\+\+v14;\s*v7\s*=\s*&v12;",
        )
        self.assertIn("v7 = &v11;", sender)
        self.assertIn("v7 = &v12;", sender)
        self.assertIn("sub_C6E600(6892, v7 - v9, v9)", sender)
        self.assertIn("v14 = a2 - 5;", sender)
        record = next(
            record for record in json.loads(
                (Path(__file__).resolve().parent / "tcp_layouts.json").read_text(encoding="utf-8")
            )["c2s"]["6892"] if record["fn"] == "00769B10"
        )
        self.assertEqual(record["len"], "dyn(v7 - v9)")
        self.assertEqual(set(record["callers_1"]), {"00763EA0", "00765DC0"})
        locals_ = parse_locals(sender)
        start = locals_["v9"]["ebp"]
        self.assertEqual(
            (locals_["v11"]["ebp"] - start, locals_["v12"]["ebp"] - start),
            (6, 7),
        )
        second_caller = BODIES[ADDR2IDX["00765DC0"]]
        self.assertTrue(any(name == "sub_769B10" for _pos, name, _args, _statement in find_calls(second_caller, ["sub_769B10"])))

        caller = BODIES[ADDR2IDX["00763EA0"]]
        self.assertIn("sub_769B10(v52, NumBorrowedCores, v52[7414], 1)", caller)
        self.assertIn("sub_769B10(v52, v99, v98, 0)", caller)
        self.assertIn("v98 = 1;", caller)
        self.assertIn("v98 = 2;", caller)

    def test_actionslot_icon_templates_are_distinct_client_paths(self) -> None:
        # The inventory view and equipment-list view construct different icon names.
        self.assertIn('"a%d.png"', BODIES[ADDR2IDX["00768000"]])
        self.assertIn('"as%d.png"', BODIES[ADDR2IDX["00769080"]])

    def test_pointer_cast_scales_element_index(self) -> None:
        parsed = deref_casted_pointer_add("*((_DWORD *)a2 + 3)")
        self.assertEqual(parsed, (4, "(_DWORD *)a2 + 3"))
        self.assertEqual(
            eval_ptr_expr(parsed[1], {"a2": ("@payload", 0)}, {"a2": "int *"}, {}),
            ("@payload", 12),
        )

    def test_cast_after_address_expression_is_not_rewritten(self) -> None:
        # This is a different C expression: cast the computed address, rather than
        # cast the base pointer before applying pointer arithmetic.
        self.assertIsNone(deref_casted_pointer_add("*(_DWORD *)(a2 + 4)"))

        # The parser resolves pointer-pointer differences in byte offsets, but does
        # not guess the pointee scale for pointer-minus-integer expressions.
        locs = {"v5": {"ebp": -16, "arr": 4, "type": "int[4]"}}
        self.assertEqual(eval_len_expr("&v5[2] - &v5[1]", locs), 4)
        self.assertIsNone(eval_len_expr("&v5[1] - 1", locs))

    def test_idcheck_6009_bound_is_33_bytes_not_cast_scaled_132(self) -> None:
        # sub_6AE570 sets Src=(void *)(a2 + 33) after reading 15+16+2 bytes.
        # The cast is applied after integer address arithmetic, so treating it as
        # `((void *)a2 + 33)` incorrectly scales the cursor to byte 132.
        ptr_env = {"a2": ("@payload", 0)}
        self.assertEqual(
            eval_ptr_expr("(void *)(a2 + 33)", ptr_env, {"a2": "int"}, {}),
            ("@payload", 33),
        )
        reader = analyze_tcp_reader(ADDR2IDX["006AE570"])
        self.assertEqual(reader["min_len_needed"], 33)
        self.assertEqual(
            [(read["off"], read["width"]) for read in reader["reads"]],
            [(0, 15), (15, 16), (31, 2)],
        )


class S2CAppendixPairingTests(unittest.TestCase):
    def test_6009_uses_explicit_6010_channel_path_not_pid_minus_one(self) -> None:
        # Both numeric neighbors exist, but only 6010 is the verified Channel
        # request that flows into this S2C response. PID arithmetic is not pairing evidence.
        self.assertEqual(
            s2c_c2s_pid_label(6009, {6008, 6010}),
            '`6010`（已確認 Channel enter flow）',
        )


class RosterSupplementReaderTests(unittest.TestCase):
    def test_6895_is_a_four_site_zero_byte_query(self) -> None:
        # 6895 is sent from four client paths with no payload fields. This alone
        # does not prove a complete 6896 reply layout or response policy.
        expected_callers = {
            "007252D0": "0070FC30",
            "00843190": "00816B00",
            "00AB4530": "00A8BEE0",
            "00B0E2D0": "00B0D6D0",
        }
        layout = json.loads((Path(__file__).resolve().parent / "tcp_layouts.json").read_text(encoding="utf-8"))
        records = layout["c2s"]["6895"]
        self.assertEqual(len(records), len(expected_callers))
        self.assertEqual(
            {record["fn"]: record["callers_1"] for record in records},
            {address: [caller] for address, caller in expected_callers.items()},
        )
        for address in expected_callers:
            with self.subTest(sender=address):
                sends = analyze_tcp_senders(ADDR2IDX[address])["sends"]
                matches = [send for send in sends if send.get("pid") == 6895]
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["len"], 0)
                self.assertEqual(next(record["len"] for record in records if record["fn"] == address), 0)

    def test_6896_has_distinct_dynamic_roster_and_vslobby_status_readers(self) -> None:
        # Three readers iterate the receiver's local roster and read per-member
        # fields plus a nested 13-byte record array. A fourth VSLobby reader
        # instead consumes two unconditional i16 fields; these are not one
        # fixed-length reply and the readers do not check a3 as a byte length.
        layout = json.loads((Path(__file__).resolve().parent / "tcp_layouts.json").read_text(encoding="utf-8"))
        entries = layout["s2c"]["6896"]
        expected_handlers = {"00B0E380", "00843240", "00AB45E0", "00AB4D50"}
        entries_by_handler = {entry["handler"]: entry for entry in entries}
        self.assertEqual(set(entries_by_handler), expected_handlers)

        def resolve_preloop_alias(expr: str, assignments: dict[str, str]) -> str:
            seen: set[str] = set()
            while re.fullmatch(r"\w+", expr) and expr in assignments and expr not in seen:
                seen.add(expr)
                expr = assignments[expr]
            return expr

        for address in ("00B0E380", "00843240", "00AB45E0"):
            with self.subTest(reader=address):
                reader = analyze_tcp_reader(ADDR2IDX[address])
                entry = entries_by_handler[address]
                body = BODIES[ADDR2IDX[address]]
                self.assertEqual(reader["min_len_needed"], 0)
                self.assertEqual(entry["min_len"], reader["min_len_needed"])
                self.assertEqual(entry["reads"], reader["reads"])
                self.assertEqual(entry["len_checks"], [])
                outer_loop = re.search(
                    r"for\s*\(\s*i\s*=\s*(\w+)\s*;\s*i\s*!=\s*(\w+)\s*;\s*i\s*\+=\s*7\s*\)",
                    body,
                )
                self.assertIsNotNone(outer_loop, address)
                assert outer_loop is not None
                assignments = {
                    name: rhs.strip()
                    for name, rhs in re.findall(
                        r"(?m)^\s*(\w+)\s*=\s*([^;\n]+);", body[:outer_loop.start()]
                    )
                }

                member_offsets = []
                for bound in outer_loop.groups():
                    member_read = re.fullmatch(
                        r"\*\(\(size_t\s*\*\*\)\s*(\w+)\s*\+\s*(\d+)\s*\)",
                        resolve_preloop_alias(bound, assignments),
                    )
                    self.assertIsNotNone(member_read, (address, bound, assignments))
                    assert member_read is not None
                    self.assertEqual(resolve_preloop_alias(member_read.group(1), assignments), "this")
                    member_offsets.append(int(member_read.group(2)))
                self.assertEqual(len(set(member_offsets)), 2)
                self.assertRegex(body, r"for \( j = 0; j < 3; \+\+j \)")
                self.assertRegex(
                    body,
                    r"(\w+) = \*\(_WORD \*\)Src;\s*Src = \(char \*\)Src \+ 2;\s*for \( k = 0; k < \1; \+\+k \)",
                )

                reads = reader["reads"]
                outer = [read for read in reads if read.get("loop") and read["loop"][0].startswith("loop<while(i =")]
                self.assertEqual(len(outer), 8)
                self.assertEqual(
                    {(read["off"], read["width"]) for read in outer},
                    {(0, 4), (4, 4), (8, 4), (36, 2), (38, 1), (39, 4), (43, 4), (47, 4)},
                )
                nested = [read for read in outer if len(read["loop"]) > 1 and read["loop"][1].startswith("loop<v")]
                self.assertEqual(len(nested), 4)

        vslobby_status = analyze_tcp_reader(ADDR2IDX["00AB4D50"])
        self.assertEqual(entries_by_handler["00AB4D50"]["min_len"], 4)
        self.assertEqual(entries_by_handler["00AB4D50"]["len_checks"], [])
        self.assertEqual(vslobby_status["min_len_needed"], 4)
        self.assertEqual([(read["off"], read["width"]) for read in vslobby_status["reads"]], [(0, 2), (2, 2)])


class SenderLoopTests(unittest.TestCase):
    @staticmethod
    def send_for(addr: str, pid: int):
        result = analyze_tcp_senders(ADDR2IDX[addr])
        matches = [send for send in result["sends"] if send["pid"] == pid]
        if len(matches) != 1:
            raise AssertionError(f"expected one PID {pid} send at {addr}, got {len(matches)}")
        return matches[0]

    def test_7072_loop_and_following_cursor_writes_total_80_bytes(self) -> None:
        # sub_A2A940 writes 14 four-byte stats, one four-byte field, then five
        # four-byte counters before computing (v13 - v21).
        send = self.send_for("00A2A940", 7072)
        self.assertEqual(send["len"], 80)
        repeated = [w for w in send["writes"] if w.get("repeat")]
        self.assertEqual(len(repeated), 1)
        self.assertEqual(repeated[0]["off"], 0)
        self.assertEqual(repeated[0]["width"], 4)
        self.assertEqual(repeated[0]["repeat"], [{"count": 14, "stride": 4}])
        self.assertEqual(
            [w["off"] for w in send["writes"] if not w.get("repeat")],
            [56, 60, 64, 68, 72, 76],
        )

    def test_dynamic_record_loops_transfer_cursor_to_send_length(self) -> None:
        # These record writers append 41- and 19-byte rows after fixed headers.
        send_32107 = self.send_for("00AEF630", 32107)
        self.assertEqual(send_32107["len"], "12 + 41*v17")
        self.assertTrue(any(w.get("repeat") == [{"count": "v17", "stride": 41}]
                            for w in send_32107["writes"]))

        send_32109 = self.send_for("00AEFA40", 32109)
        self.assertEqual(send_32109["len"], "8 + 19*v13")
        self.assertTrue(any(w.get("repeat") == [{"count": "v13", "stride": 19}]
                            for w in send_32109["writes"]))

    def test_nested_7900_writer_propagates_dynamic_inner_loop(self) -> None:
        send = self.send_for("00A2B7F0", 7900)
        self.assertEqual(send["len"], "4 + 4*Src[j]")
        self.assertTrue(any(w.get("repeat") == [{"count": "Src[j]", "stride": 4}]
                            for w in send["writes"]))
        self.assertEqual(send["loop"], ["loop<v19>"])

    def test_6069_counted_dword_array_length_scales_index(self) -> None:
        # ItemShop sub_6CC280 copies 4*i bytes from a 12-entry _DWORD array,
        # then computes the C2S length from &v9[i]. The index is in dwords,
        # so both the memcpy and cursor difference advance by 4*i bytes.
        send = self.send_for("006CC280", 6069)
        self.assertEqual(send["len"], "17 + 4*i")
        dynamic_copy = [w for w in send["writes"] if w.get("kind") == "memcpy"]
        self.assertEqual(len(dynamic_copy), 1)
        self.assertEqual(dynamic_copy[0]["off"], 17)
        self.assertEqual(dynamic_copy[0]["width"], "dyn(4 * i)")
        source = BODIES[ADDR2IDX["006CC280"]]
        self.assertIn("for ( i = 0; i < 12 && (int)v12[i] >= 0; ++i )", source)
        self.assertIn("memcpy(v9, v12, 4 * i)", source)
        self.assertIn("(char *)&v9[i] - (char *)v6", source)

    def test_6069_popup_present_senders_include_counted_dwords_and_text_bytes(self) -> None:
        # These PopupPresent senders are not the 17B+4*N ItemShop self-buy
        # layout. Both append a 4-byte-stride array at @17, then 15B, 21B,
        # a 2B length field, and that many bytes. Keep each UI layer/callsite
        # distinct and leave the opaque fields unnamed.
        for address, base in (("007BAC50", "v25"), ("00B07BA0", "v23")):
            with self.subTest(sender=address):
                send = self.send_for(address, 6069)
                count = f"{base}[341]"
                text_len = f"*((__int16 *){base} + 478)"
                self.assertEqual(send["len"], f"55 + {text_len} + 4*{count}")
                writes = send["writes"]
                self.assertIn((17, f"dyn(4 * (_DWORD){count})"),
                              [(w.get("off"), w.get("width")) for w in writes])
                self.assertIn((f"17 + 4*{count}", 15),
                              [(w.get("off"), w.get("width")) for w in writes])
                self.assertIn((f"32 + 4*{count}", 21),
                              [(w.get("off"), w.get("width")) for w in writes])
                self.assertIn((f"53 + 4*{count}", 2),
                              [(w.get("off"), w.get("width")) for w in writes])
                self.assertIn((f"55 + 4*{count}", f"dyn({text_len})"),
                              [(w.get("off"), w.get("width")) for w in writes])

    def test_counted_loop_trip_count_accounts_for_nonzero_initializer(self) -> None:
        self.assertEqual(_loop_trip_count("for", "Value = 88; Value < 97; ++Value"), 9)

    def test_counted_loop_reports_nonterminating_steps_as_unknown(self) -> None:
        # Wrong-direction comparisons and unreachable != targets do not execute zero times;
        # they remain unbounded (ignoring machine-integer overflow), so the analyzer must not
        # transfer a one-iteration cursor delta as though the loop were skipped.
        self.assertIsNone(_loop_trip_count("for", "i = 0; i < 5; --i"))
        self.assertIsNone(_loop_trip_count("for", "i = 10; i >= 1; ++i"))
        self.assertIsNone(_loop_trip_count("for", "i = 0; i != 5; i += 2"))
        self.assertIsNone(_loop_trip_count("for", "i = 10; i != 0; i += 2"))
        self.assertEqual(_loop_trip_count("for", "i = 10; i < 5; ++i"), 0)
        self.assertEqual(_loop_trip_count("for", "i = 0; i != 6; i += 2"), 3)

    def test_counted_loop_ceiling_for_nonunit_stride(self) -> None:
        self.assertEqual(_loop_trip_count("for", "i = 0; i < 10; i += 3"), 4)
        self.assertEqual(_loop_trip_count("for", "i = 10; i >= 1; i -= 3"), 4)
        self.assertEqual(_loop_trip_count("for", "i = 0; i < count; i += 2"),
                         "ceil((count - 0) / 2)")

    def test_break_detection_uses_tokenizer_statement_shape(self) -> None:
        current_loop_break = tokenize_stmts("if (stop) { break; }")
        switch_break = tokenize_stmts("switch (kind) { case 1: break; default: break; }")
        nested_loop_break = tokenize_stmts("for (j = 0; j < 2; ++j) { break; }")

        self.assertTrue(_contains_current_loop_break(current_loop_break))
        self.assertFalse(_contains_current_loop_break(switch_break))
        self.assertFalse(_contains_current_loop_break(nested_loop_break))


class S2CGiftResultReaderTests(unittest.TestCase):
    @staticmethod
    def case_block(source: str, label: str) -> str:
        match = re.search(rf"(?m)^[ \t]*case {re.escape(label)}:", source)
        if match is None:
            raise AssertionError(f"missing case {label}")
        tail = source[match.end():]
        next_case = re.search(r"(?m)^[ \t]*(?:case\s+[^:]+|default)\s*:", tail)
        end = match.end() + next_case.start() if next_case else len(source)
        return source[match.start():end]

    def test_6070_itemshop_op3_reads_gift_result_and_maps_outcome_messages(self) -> None:
        # The ItemShop 6070 parser is a chained, conditional reader. Its op=3
        # branch consumes a result byte and 15-byte text field; this must not
        # be collapsed into the analyzer's shorter 4+while(...)*8 lower bound.
        itemshop = BODIES[ADDR2IDX["006D7CB0"]]
        gift_start = itemshop.index("else if ( v322 == 3 )")
        gift_end = itemshop.index("if ( v322 == 7 )", gift_start)
        gift = itemshop[gift_start:gift_end]

        self.assertIn("v314 = *(_DWORD *)Src;", itemshop)
        self.assertIn("if ( v314 == 11 || v314 == 12 )", itemshop)
        self.assertIn("memcpy(&v318, Src, sizeof(v318))", itemshop)
        self.assertRegex(
            gift,
            r"v252 = \*\(_BYTE \*\)Src;\s*Src = \(char \*\)Src \+ 1;\s*"
            r"memcpy\(v249, Src, 0xFu\);\s*Src = \(char \*\)Src \+ 15;",
        )
        expected_keys = {
            "0u": "T_MSG_ITEM_025",
            "1u": "T_MSG_ITEM_026",
            "2u": "T_MSG_ITEM_027",
            "3u": "T_MSG_ITEM_032",
            "4u": "T_MSG_ITEM_031",
            "5u": "T_MSG_ITEM_029",
        }
        for label, key in expected_keys.items():
            with self.subTest(result_code=label):
                self.assertIn(f'"{key}"', self.case_block(gift, label))
        result_0 = self.case_block(gift, "0u")
        self.assertIn("if ( v314 == 11 )", result_0)
        self.assertIn('"T_EVENT_DUMNDUM_001"', result_0)
        self.assertIn('"T_EVENT_DUMNDUM_002"', result_0)
        result_6 = self.case_block(gift, "6u")
        self.assertIn("if ( v314 == -30 )", result_6)
        self.assertIn('"T_MSG_ITEM_122"', result_6)
        self.assertIn('"T_MSG_ITEM_030"', result_6)

        # One more dword is consumed only for result byte 0x17 and one
        # client-state branch; the op=3 suffix is therefore not always 16B.
        result_23 = self.case_block(gift, "0x17u")
        self.assertIn("v244 = *(char **)Src;", result_23)
        self.assertIn("Src = (char *)Src + 4;", result_23)

        # The separate CInterfaceLayer_Item consumer corroborates the same
        # op=3 byte-plus-15-byte response shape and gift message family.
        item = BODIES[ADDR2IDX["00AF7170"]]
        item_switch = item.index("switch ( v196 )")
        item_gift_start = item.index("case 3u:", item_switch)
        item_tail = item[item_gift_start:]
        next_outer_case = re.search(r"(?m)^ {8}case 4u:", item_tail)
        self.assertIsNotNone(next_outer_case)
        item_gift = item_tail[:next_outer_case.start()]
        self.assertRegex(
            item_gift,
            r"v158 = \*\(_BYTE \*\)Src;\s*Src = \(char \*\)Src \+ 1;\s*"
            r"memcpy\(v155, Src, 0xFu\);\s*Src = \(char \*\)Src \+ 15;",
        )
        self.assertIn('"T_MSG_ITEM_025"', item_gift)
        self.assertIn('"T_MSG_ITEM_026"', item_gift)
        item_result_6 = self.case_block(item_gift, "6u")
        self.assertIn('"T_MSG_ITEM_030"', item_result_6)


class ReviewedSymbolicSenderTests(unittest.TestCase):
    REVIEWED_PIDS = (
        3001, 3005, 5001, 5509, 6035, 6038, 6053, 6069, 6143, 6147,
        6211, 6310, 6316, 6382, 6440, 6444, 6450, 6462, 6472, 6701,
        6882, 6892, 7900, 8001, 8003, 8005, 8019, 9004, 9156, 9302,
        10021, 32107, 32109,
    )
    REVIEWED_VAR_KEYS = ("var:009898B0", "var:00A28000")

    @classmethod
    def setUpClass(cls) -> None:
        layout_path = Path(__file__).with_name("tcp_layouts.json")
        cls.c2s = json.loads(layout_path.read_text(encoding="utf-8"))["c2s"]
        cls.reviewed_keys = tuple(str(pid) for pid in cls.REVIEWED_PIDS) + cls.REVIEWED_VAR_KEYS
        cls.records = [
            record
            for key in cls.reviewed_keys
            for record in cls.c2s[key]
        ]
        name_to_addr: dict[str, str] = {}
        for record in cls.records:
            signature = FUNCS[ADDR2IDX[record["fn"]]]["sig"].splitlines()[0]
            match = re.search(r"\b(sub_[0-9A-Fa-f]+)\s*\(", signature)
            if match is None:
                raise AssertionError(f"missing function name for {record['fn']}: {signature}")
            name = match.group(1)
            if name in name_to_addr and name_to_addr[name] != record["fn"]:
                raise AssertionError(f"duplicate sender function name maps to different addresses: {name}")
            name_to_addr[name] = record["fn"]

        cls.direct_calls: dict[str, list[tuple[str, list[str], int]]] = {
            record["fn"]: [] for record in cls.records
        }
        for index, body in enumerate(BODIES):
            caller = FUNCS[index]["addr"]
            for position, name, args, _statement_start in find_calls(body, list(name_to_addr)):
                target = name_to_addr[name]
                if caller != target:
                    cls.direct_calls[target].append((caller, args, position))

    @staticmethod
    def compact(address: str) -> str:
        return re.sub(r"\s+", " ", BODIES[ADDR2IDX[address]])

    def record(self, pid: int, address: str) -> dict:
        matches = [record for record in self.c2s[str(pid)] if record["fn"] == address]
        self.assertEqual(len(matches), 1, (pid, address))
        return matches[0]

    def variable_record(self, key: str, address: str) -> dict:
        matches = [record for record in self.c2s[key] if record["fn"] == address]
        self.assertEqual(len(matches), 1, (key, address))
        return matches[0]

    def test_reviewed_inventory_covers_all_75_nonconditional_symbolic_records(self) -> None:
        conditional_pids = {"6330", "6343", "6345"}
        expected = {
            (record.get("pid"), record["fn"], record["len_raw"])
            for key, records in self.c2s.items()
            if key not in conditional_pids
            for record in records
            if not isinstance(record["len"], int)
        }
        reviewed = {
            (record.get("pid"), record["fn"], record["len_raw"])
            for record in self.records
            if not isinstance(record["len"], int)
        }
        self.assertEqual(len(expected), 75)
        self.assertEqual(len(reviewed), 75)
        self.assertEqual(reviewed, expected)
        self.assertEqual(len(self.REVIEWED_PIDS), 33)
        self.assertEqual(len(self.REVIEWED_VAR_KEYS), 2)

    def test_3001_room_list_senders_keep_symbolic_cursor_and_filter_branches(self) -> None:
        expected = {
            "00713560": ("dyn((char *)(v9 + 1) - (char *)v11)", "v11", "v12", "v13"),
            "00713B10": ("dyn((char *)(v9 + 1) - (char *)v12)", "v12", "v13", "v14"),
        }
        for address, (formula, header, short_field, long_field) in expected.items():
            with self.subTest(sender=address):
                record = self.record(3001, address)
                self.assertEqual(record["len"], formula)
                self.assertFalse(isinstance(record["len"], int))
                body = self.compact(address)
                self.assertIn("if ( dword_11B6904 != 0 )", body)
                self.assertIn("*v9 = a4;", body)
                self.assertIn(f"sub_C6E600(3001, {record['len_raw']},", body)
                if address == "00713560":
                    self.assertIn("v11[0] = 1; v11[1] = v15; v9 = &v12;", body)
                    self.assertIn("case 9: v12 = a3; v9 = (int *)v13; break;", body)
                    self.assertIn("case 11: case 12:", body)
                    self.assertIn("if ( a2 == 9 ) { a2 = 11; v15 = 2; }", body)
                    self.assertIn("else if ( a2 == 10 ) { a2 = 12; v15 = 3; }", body)
                else:
                    self.assertIn("v12[0] = Src; v12[1] = v16; v9 = &v13;", body)
                    self.assertIn("case 1: case 9:", body)
                    self.assertIn("case 3: case 4: case 11: case 12:", body)
                    self.assertIn("case 1: a2 = 3; v16 = 2; break;", body)
                    self.assertIn("case 9: a2 = 11; v16 = 2; break;", body)
                    self.assertIn("case 2: a2 = 4; v16 = 3; break;", body)
                    self.assertIn("case 10: a2 = 12; v16 = 3; break;", body)
                locals_ = parse_locals(BODIES[ADDR2IDX[address]])
                base = locals_[header]["ebp"]
                possible_lengths = tuple(
                    locals_[field]["ebp"] - base + 4 for field in (short_field, long_field)
                )
                self.assertEqual(possible_lengths, (12, 16))
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))

    def test_3005_optional_byte_keeps_the_cursor_symbolic(self) -> None:
        records = {record["fn"]: record for record in self.c2s["3005"]}
        self.assertEqual(set(records), {"00655180", "007121C0", "007125E0"})
        for address in records:
            source_callers = {
                caller for caller, _args, _position in self.direct_calls[address]
            }
            self.assertEqual(source_callers, set(records[address]["callers_1"]))

        button = records["00655180"]
        self.assertEqual(button["len"], 74)
        body = self.compact("00655180")
        self.assertIn("_BYTE v5[74]", body)
        self.assertIn("memcpy(&v5[8], a1, 0x21u);", body)
        self.assertIn("memcpy(&v5[41], a2, 0x11u);", body)
        self.assertIn("*(_DWORD *)&v5[58] = a3;", body)
        self.assertIn("*(_DWORD *)&v5[62] = a4;", body)
        self.assertIn("*(_DWORD *)&v5[66] = -1; *(_DWORD *)&v5[70] = -1;", body)
        caller = self.compact("00644C40")
        self.assertRegex(caller, r"case 1:.*?sub_655180\(v74, v75, \*\(int \*\)v73, \*\(int \*\)v76\);")

        conditional = records["007121C0"]
        self.assertEqual(conditional["len"], "dyn((char *)(v7 + 1) - v8)")
        body = self.compact("007121C0")
        self.assertIn("_BYTE v8[66]", body)
        self.assertIn("char v9;", body)
        self.assertIn("char v10;", body)
        self.assertIn("memcpy(&v8[8], a1, 0x21u);", body)
        self.assertIn("memcpy(&v8[41], a2, 0x11u);", body)
        self.assertIn("*(_DWORD *)&v8[58] = a3;", body)
        self.assertIn("*(_DWORD *)&v8[62] = a4;", body)
        self.assertIn("v6 = &v9;", body)
        self.assertIn("if ( byte_11B6A99 != 0 ) { v9 = a5; v6 = &v10; }", body)
        self.assertIn("*(_DWORD *)v6 = -1; v7 = v6 + 4; *v7 = -1;", body)
        self.assertIn("sub_C6E600(3005, (char *)(v7 + 1) - v8, v8)", body)
        locals_ = parse_locals(BODIES[ADDR2IDX["007121C0"]])
        base = locals_["v8"]["ebp"]
        no_flag = locals_["v9"]["ebp"] - base + 8
        with_flag = locals_["v10"]["ebp"] - base + 8
        self.assertEqual((no_flag, with_flag), (74, 75))
        caller = self.compact("006F1310")
        self.assertRegex(caller, r"case 1:.*?v24\[612\] = a3\[62\];.*?sub_7121C0\(v125, v126, \*\(int \*\)v123, \*\(int \*\)v127, v24\[612\]\);")

        fixed = records["007125E0"]
        self.assertEqual(fixed["len"], 74)
        body = self.compact("007125E0")
        self.assertIn("_BYTE v8[74]", body)
        self.assertIn("*(_DWORD *)v8 = 1; *(_DWORD *)&v8[4] = a7;", body)
        self.assertIn("memcpy(&v8[8], a1, 0x21u);", body)
        self.assertIn("memcpy(&v8[41], a2, 0x11u);", body)
        self.assertIn("*(_DWORD *)&v8[58] = a3; *(_DWORD *)&v8[62] = a4;", body)
        self.assertIn("*(_DWORD *)&v8[66] = a5; *(_DWORD *)&v8[70] = a6;", body)
        caller = self.compact("006F1310")
        self.assertRegex(caller, r"case 20:.*?sub_7125E0\(v99, v101, \*\(int \*\)v96, \*\(int \*\)v102, \*\(int \*\)v100, \*\(int \*\)v98, \*\(int \*\)v103\);")

    def test_5001_symbolic_chat_templates_keep_optional_recipient_and_text_shapes(self) -> None:
        # The only statically fixed 5001 sender is a control report, not chat text.
        fixed = self.record(5001, "0069C790")
        self.assertEqual(fixed["len"], 8)
        fixed_body = self.compact("0069C790")
        self.assertIn("v5 = 6; if ( v10 != 0 ) v5 = 13;", fixed_body)
        self.assertIn("v6[0] = v5; v6[1] = v12;", fixed_body)
        self.assertIn("sub_C6E600(5001, (char *)&v7 - (char *)v6, v6)", fixed_body)
        control_callers = {
            caller for caller, _args, _position in self.direct_calls["0069C790"]
        }
        self.assertEqual(control_callers, {"00941AC0"})
        self.assertIn("CInterfaceLayer_Game::sub_69C790(v39, a2, a3);",
                      self.compact("00941AC0"))

        expected = {
            "005E8D70": "dyn((_BYTE *)v5 + v7 + 1 - (_BYTE *)&v8)",
            "006A2F30": "dyn((_BYTE *)v8 + v11 + 1 - (_BYTE *)&v12)",
            "006A3150": "dyn((_BYTE *)v6 + v8 + 1 - (_BYTE *)&v9)",
            "007C1FB0": "dyn((_BYTE *)v5 + v7 + 1 - (_BYTE *)&v8)",
            "007F7CE0": "dyn((_BYTE *)v5 + v7 + 1 - (_BYTE *)&v8)",
            "008A8EC0": "8 + Size",
            "00A68A20": "9 + v4",
        }
        symbolic_addresses = {
            record["fn"] for record in self.c2s["5001"]
            if not isinstance(record["len"], int)
        }
        self.assertEqual(symbolic_addresses, set(expected))
        common_chat_body = self.compact("005E8D70")
        self.assertIn("_BYTE v9[15]", common_chat_body)
        self.assertIn("if ( a3 != nullptr ) { memcpy(v9, a3, sizeof(v9));", common_chat_body)
        self.assertIn("*v4 = v7; v5 = v4 + 1;", common_chat_body)
        self.assertIn("memcpy(v5, Destination, v7 + 1);", common_chat_body)
        for _caller, args, _position in self.direct_calls["005E8D70"]:
            self.assertEqual(len(args), 3)
            if args[2] != "nullptr":
                self.assertEqual(args[0], "3")
        for _caller, args, _position in self.direct_calls["006A3150"]:
            self.assertEqual(len(args), 4)
            if args[3] != "nullptr":
                self.assertEqual(args[1], "3")
        for address, formula in expected.items():
            with self.subTest(sender=address):
                record = self.record(5001, address)
                self.assertEqual(record["len"], formula)
                body = self.compact(address)
                self.assertIn("sub_C6E600(5001,", body)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                if address in {"005E8D70", "007C1FB0", "007F7CE0"}:
                    self.assertIn("_BYTE v9[15]", body)
                    self.assertIn("if ( a3 != nullptr ) { memcpy(v9, a3, sizeof(v9));", body)
                    self.assertIn("*v4 = v7; v5 = v4 + 1;", body)
                    self.assertIn("memcpy(v5, Destination, v7 + 1);", body)
                    self.assertIn("v7 = strlen(Destination);", body)
                    if address == "007F7CE0":
                        # No lexical direct caller in the decompiled source index is
                        # not proof that this member is unreachable at runtime.
                        self.assertEqual(record["callers_1"], [])
                        self.assertEqual(source_callers, set())
                elif address == "006A2F30":
                    self.assertIn("if ( *(_BYTE *)(a1 + 257) == 0 )", body)
                    self.assertIn("if ( result > 0xBB8 )", body)
                    self.assertIn("*(_DWORD *)(a1 + 536) = Time;", body)
                    self.assertIn("if ( *Source == 42 ) { strcpy(Destination, Source + 1); Src = 9; }", body)
                    self.assertIn("Src = 4;", body)
                    self.assertIn("_BYTE v13[15]", body)
                    self.assertIn("if ( a5 != nullptr ) { memcpy(v13, a5, sizeof(v13));", body)
                    self.assertIn("v11 = strlen(Destination);", body)
                    self.assertIn("memcpy(v8, Destination, v11 + 1);", body)
                elif address == "006A3150":
                    self.assertIn("if ( *(this + 257) == 0 || Src != 0 )", body)
                    self.assertIn("_BYTE v10[15]", body)
                    self.assertIn("if ( a4 != nullptr ) { memcpy(v10, a4, sizeof(v10));", body)
                    self.assertIn("v8 = strlen(Destination);", body)
                    self.assertIn("memcpy(v6, Destination, v8 + 1);", body)
                elif address == "008A8EC0":
                    self.assertIn("Size = strlen(Destination) + 1;", body)
                    self.assertIn("v5[0] = Src; v5[1] = Size;", body)
                    self.assertIn("memcpy(v6, Destination, Size);", body)
                    caller = self.compact("008A8E60")
                    self.assertIn("case 0: return sub_8A8EC0(4, Source);", caller)
                    self.assertIn("case 1: case 2: return sub_8A8EC0(7, Source);", caller)
                    self.assertIn("case 3: return sub_8A8EC0(12, Source);", caller)
                    call_types = {args[0] for _caller, args, _position in self.direct_calls[address]}
                    self.assertEqual(call_types, {"4", "7", "12"})
                else:
                    self.assertIn("v4 = strlen(Destination);", body)
                    self.assertIn("v5[0] = Src; v5[1] = v4;", body)
                    self.assertIn("memcpy(v6, Destination, v4 + 1);", body)
                    caller_calls = [
                        args for _caller, args, _position in self.direct_calls[address]
                    ]
                    self.assertEqual({args[0] for args in caller_calls}, {"0", "2", "9", "10"})
                    self.assertTrue(all(len(args) == 2 for args in caller_calls))

        root = Path(__file__).resolve().parents[2]
        protocol_source = (root / "server" / "protocol.py").read_text(encoding="utf-8")
        server_source = (root / "server" / "fs_server.py").read_text(encoding="utf-8")
        smoke_source = (root / "server" / "test_smoke.py").read_text(encoding="utf-8")
        launch_doc = (root / "docs" / "06-launch-channel-lobby.md").read_text(encoding="utf-8")
        semantic_source = (root / "tools" / "re" / "gen_docs_tables.py").read_text(encoding="utf-8")
        handler_start = server_source.index("    async def on_5001(")
        handler_end = server_source.index("    async def _handle_admin_command(", handler_start)
        handler = server_source[handler_start:handler_end]
        self.assertIn("def parse_5001_with_layout(", protocol_source)
        self.assertIn('wire_layout = "tournament"', protocol_source)
        self.assertIn('wire_layout = "text"', protocol_source)
        self.assertIn("return chat_type, \"\", \"\", \"control\"", protocol_source)
        self.assertIn('if wire_layout == "tournament":', handler)
        self.assertLess(handler.index('if wire_layout == "tournament":'),
                        handler.index("if chat_type == 3:"))
        self.assertIn("Tournament server semantics 仍未實作", re.sub(r"\s+", " ", launch_doc))
        self.assertIn("tournament_team = b\"tournament\"", smoke_source)
        self.assertIn("tournament_recruit = b\"TOURNAMENT_RECRUIT_SENTINEL\"", smoke_source)
        self.assertIn("5E8D70`/`6A3150` direct callers supply", semantic_source)

    def test_5509_all_user_paper_button_requires_bounded_title_and_message(self) -> None:
        record = self.record(5509, "006111E0")
        self.assertEqual(record["len"], "24 + Src")
        self.assertEqual(record["len_raw"], "&v34[Src + 1] - v33")
        body = self.compact("006111E0")
        source_callers = {
            caller for caller, _args, _position in self.direct_calls["006111E0"]
        }
        self.assertEqual(source_callers, set(record["callers_1"]))
        self.assertEqual(source_callers, set())
        self.assertIn('strcmp(Str1, "button_ok") == 0', body)
        self.assertIn('sub_C3B7F0(v21, "textinput_title")', body)
        self.assertIn('sub_C3B7F0(v21, "textinput_message")', body)
        self.assertIn("if ( strlen(Destination) <= 0x14 ) v19 = strlen(Destination); else v19 = 20;", body)
        self.assertIn("if ( strlen(Str) <= 0x100 ) v18 = strlen(Str); else v18 = 256;", body)
        self.assertIn("if ( v30 != 0 ) { if ( v32 != 0 )", body)
        self.assertIn("memcpy(v33, Destination, 0x15u); *(_WORD *)&v33[21] = Src;", body)
        self.assertIn("memcpy(v34, Str, Src + 1);", body)
        self.assertIn("sub_C6E600(5509, &v34[Src + 1] - v33, v33)", body)

    def test_6143_room_and_tournament_writers_match_their_two_counted_shapes(self) -> None:
        expected = {
            "0082DBC0": "2 + (4)*(v81) + 10*v78",
            "008B66C0": "2 + (4)*(v34) + 10*v31",
            "008C7800": "2 + (4)*(v34) + 10*v31",
            "00AAC7D0": "2 + (4)*(v13) + 10*v10",
        }
        records = {record["fn"]: record for record in self.c2s["6143"]}
        self.assertEqual(set(records), set(expected))
        for address, formula in expected.items():
            with self.subTest(sender=address):
                record = records[address]
                self.assertEqual(record["len"], formula)
                body = self.compact(address)
                self.assertIn("sub_C6E600(6143,", body)
                if address == "0082DBC0":
                    self.assertIn("case 24:", body)
                    self.assertIn("v78 = *a3;", body)
                    self.assertIn("for ( j = 0; j < v78; ++j )", body)
                    self.assertIn("v81 = *(_BYTE *)v87;", body)
                    self.assertIn("for ( k = 0; k < v81; ++k )", body)
                    self.assertIn("v77 = v84;", body)
                    self.assertIn("(_BYTE *)v77 - &v83", body)
                elif address in {"008B66C0", "008C7800"}:
                    self.assertIn("case 24:", body)
                    self.assertIn("v31 = *a3;", body)
                    self.assertIn("for ( i = 0; i < v31; ++i )", body)
                    self.assertIn("v34 = *(_BYTE *)v41;", body)
                    self.assertIn("for ( k = 0; k < v34; ++k )", body)
                    self.assertIn("*(_WORD *)v30 = v39[i];", body)
                    self.assertIn("*(_DWORD *)v30 = v35[i];", body)
                    self.assertIn("(_BYTE *)v30 - &v36", body)
                else:
                    self.assertIn("v10 = *a1;", body)
                    self.assertIn("for ( i = 0; i < v10; ++i )", body)
                    self.assertIn("*v7 = v18[k]; v8 = v7 + 1; *v8++ = v14[k]; *v8 = v11[k];", body)
                    self.assertIn("v13 = *(_BYTE *)Src;", body)
                    self.assertIn("for ( m = 0; m < v13; ++m )", body)
                    self.assertIn("v9 - (char *)&v15", body)
                    caller = self.compact("00A91D30")
                    self.assertRegex(caller, r"case 24:\s*sub_AAC7D0\(a3, a4\);\s*break;")
                    self.assertEqual(record["callers_1"], ["00A91D30"])
                    writes = record["writes"]
                    loop_writes = [write for write in writes
                                   if write.get("repeat") == [{"count": "v10", "stride": 10}]]
                    self.assertEqual(
                        [(write["off"], write["width"], write["src"]) for write in loop_writes],
                        [(1, 2, "v18[k]"), (3, 4, "v14[k]"), (7, 4, "v11[k]")],
                    )
                    analyzed = analyze_tcp_senders(ADDR2IDX[address])["sends"]
                    self.assertEqual(len(analyzed), 1)
                    self.assertEqual(analyzed[0]["len"], formula)
                    self.assertEqual(analyzed[0]["writes"], writes)

    def test_6147_two_entries_keep_signed_count_and_conditional_byte_tail(self) -> None:
        expected = {
            "0082DBC0": "dyn((_BYTE *)v62 - v69)",
            "008B66C0": "dyn((_BYTE *)v15 - v22)",
            "008C7800": "dyn((_BYTE *)v15 - v22)",
        }
        records = {record["fn"]: record for record in self.c2s["6147"]}
        self.assertEqual(set(records), set(expected))
        for address, formula in expected.items():
            with self.subTest(sender=address):
                record = records[address]
                self.assertEqual(record["len"], formula)
                self.assertFalse(isinstance(record["len"], int))
                body = self.compact(address)
                self.assertIn("case 25:", body)
                if address == "0082DBC0":
                    self.assertIn("if ( a2 > 900 ) {", body)
                    self.assertIn("for ( n = 0; n < 2; ++n )", body)
                    self.assertIn("v64[n] = *(_WORD *)v73;", body)
                    self.assertIn("if ( v64[n] != 0 && (__int16)v64[n] != -1 )", body)
                    self.assertIn("for ( ii = 0; ii < (__int16)v64[n]; ++ii )", body)
                else:
                    self.assertIn("for ( m = 0; m < 2; ++m )", body)
                    self.assertIn("v17[m] = *(_WORD *)v26;", body)
                    self.assertIn("if ( v17[m] != 0 && (__int16)v17[m] != -1 )", body)
                    self.assertIn("for ( n = 0; n < (__int16)v17[m]; ++n )", body)
                self.assertIn("sub_C6E600(6147,", body)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))

    def test_6053_room_password_sender_keeps_the_mode_gate_and_change_check(self) -> None:
        record = self.record(6053, "0081BD40")
        self.assertEqual(record["len"], "dyn((_BYTE *)v175 - v177)")
        body = self.compact("0081BD40")
        self.assertIn("button_change_pass", body)
        self.assertIn('v181 = sub_C3B7F0((_DWORD **)v75, "textinput_roompass");', body)
        self.assertIn("if ( strcmp(Destination, (const char *)v75 + 1269) != 0 )", body)
        self.assertIn("memcpy(v177, Destination, sizeof(v177)); v175 = v178;", body)
        self.assertIn("if ( v75[307] == 0 || v75[307] == 5 ) { *(_DWORD *)v175 = v184; v175 = (char *)v175 + 4; }", body)
        self.assertIn("sub_C6E600(6053, (_BYTE *)v175 - v177, v177)", body)
        locals_ = parse_locals(BODIES[ADDR2IDX["0081BD40"]])
        self.assertEqual(locals_["v177"]["arr"], 17)
        self.assertEqual(locals_["v178"]["ebp"] - locals_["v177"]["ebp"], 17)
        source_callers = {
            caller for caller, _args, _position in self.direct_calls["0081BD40"]
        }
        self.assertEqual(source_callers, set(record["callers_1"]))
        self.assertEqual(record["callers_1"], [])
        self.assertIn("virtual method of CInterfaceLayer_Room", body)

    def test_6069_three_symbolic_itemshop_and_popup_templates_stay_distinct(self) -> None:
        expected = {
            "006CC280": "17 + 4*i",
            "007BAC50": "55 + *((__int16 *)v25 + 478) + 4*v25[341]",
            "00B07BA0": "55 + *((__int16 *)v23 + 478) + 4*v23[341]",
        }
        records = {
            record["fn"]: record for record in self.c2s["6069"]
            if not isinstance(record["len"], int)
        }
        self.assertEqual(set(records), set(expected))
        for address, formula in expected.items():
            with self.subTest(sender=address):
                record = records[address]
                self.assertEqual(record["len"], formula)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                self.assertIn("sub_C6E600(6069,", self.compact(address))

        itemshop = self.compact("006CC280")
        self.assertIn("memset(v12, 255, sizeof(v12));", itemshop)
        self.assertIn("for ( i = 0; i < 12 && (int)v12[i] >= 0; ++i )", itemshop)
        self.assertIn("v6[0] = v14; v6[1] = v13; v6[2] = v18;", itemshop)
        self.assertIn("v7 = v17; v8 = i;", itemshop)
        self.assertIn("memcpy(v9, v12, 4 * i);", itemshop)
        self.assertIn("sub_C6E600(6069, (char *)&v9[i] - (char *)v6, v6)", itemshop)
        dispatcher = self.compact("006C9C10")
        self.assertIn("case 5: sub_6CC280((_BYTE *)this, a3, a4); break;", dispatcher)

        popup = self.compact("007BAC50")
        self.assertIn('strcmp(Str1, "button_ok") == 0', popup)
        self.assertIn("if ( v25[49] != nullptr )", popup)
        self.assertIn("if ( v25[49] == (_DWORD *)1 )", popup)
        self.assertIn("memcpy(v58, v25 + 343, 4 * (_DWORD)v25[341]);", popup)
        self.assertIn("memcpy(v53, (char *)v25 + 999, 0xFu);", popup)
        self.assertIn("memcpy(v53, (char *)v25 + 1014, 0x15u);", popup)
        self.assertIn("*(_WORD *)v53 = *((_WORD *)v25 + 478);", popup)
        self.assertIn("memcpy(v53, (char *)v25 + 1055, *((__int16 *)v25 + 478));", popup)
        multi = self.compact("00B07BA0")
        self.assertIn('strcmp(Str1, "button_ok")', multi)
        self.assertIn("v23[395] == (Concurrency::details::SchedulerProxy *)3", multi)
        self.assertIn("memcpy(v51, v23 + 343, 4 * (_DWORD)v23[341]);", multi)
        self.assertIn("memcpy(v46, (char *)v23 + 999, 0xFu);", multi)
        self.assertIn("memcpy(v46, (char *)v23 + 1014, 0x15u);", multi)
        for address in ("007BAC50", "00B07BA0"):
            body = self.compact(address)
            self.assertIn("virtual method of CInterfaceLayer_PopupPresent", body)
            self.assertEqual(records[address]["callers_1"], [])

    def test_6211_channel_case_28_sender_keeps_its_string_cursor_formula(self) -> None:
        record = self.record(6211, "00618C30")
        self.assertEqual(record["len"], "-23 + v4")
        self.assertEqual(record["len_raw"], "&v91[v4 + 1] - v94")
        body = self.compact("00618C30")
        self.assertIn("virtual method of CInterfaceLayer_Channel", body)
        self.assertIn("case 28: if ( dword_11B68BC != 0 )", body)
        self.assertIn("v99 = a3; v98 = *(_BYTE *)a3; v99 = (char *)a3 + 1;", body)
        self.assertIn("if ( v98 != 0 )", body)
        self.assertIn("v54 = v41[1531]; v59 = v54; v97 = (const char *)v54;", body)
        self.assertIn("v97 += 396;", body)
        self.assertIn("strcpy(Destination, v97 + 1); strcpy(v91, Destination);", body)
        self.assertIn("v4 = strlen(Destination);", body)
        self.assertIn("sub_C6E600(6211, &v91[v4 + 1] - v94, v94)", body)
        source_callers = {
            caller for caller, _args, _position in self.direct_calls["00618C30"]
        }
        self.assertEqual(source_callers, set(record["callers_1"]))
        self.assertEqual(record["callers_1"], [])

    def test_6316_mailbox_outputs_keep_four_independent_conditional_cursors(self) -> None:
        expected = {
            ("007AB0D0", "(_BYTE *)v154 - v156"),
            ("007AE380", "(_BYTE *)v146 - &v148"),
            ("007AE380", "(_BYTE *)v124 - v126"),
            ("007AE380", "(_BYTE *)v157 - v159"),
        }
        records = {
            (record["fn"], record["len_raw"]): record
            for record in self.c2s["6316"]
            if not isinstance(record["len"], int)
        }
        self.assertEqual(set(records), expected)
        body = self.compact("007AB0D0")
        self.assertIn("case 4:", body)
        self.assertIn("if ( v162 != 0 )", body)
        self.assertIn("for ( n = 0; n < 6; ++n )", body)
        self.assertIn("v156[0] = v161; v156[1] = v164;", body)
        self.assertIn("if ( (unsigned __int8)v163[n] != 255 )", body)
        self.assertIn("*(_BYTE *)v154 = v163[n];", body)
        self.assertIn("sub_C6E600(6316, (_BYTE *)v154 - v156, v156)", body)

        choice = self.compact("007AE380")
        self.assertIn('strcmp(Str1, "button_del_choice") == 0', choice)
        self.assertIn("if ( *((_DWORD *)v40 + 255) == 2 )", choice)
        self.assertIn("if ( *((_DWORD *)v40 + 255) == 1 )", choice)
        self.assertIn("} else { v165 = 0; v161 = 0; v162 = 0; v158 = 0;", choice)
        self.assertIn("for ( j = 0; j < 6; ++j )", choice)
        self.assertIn("for ( k = 0; k < 6; ++k )", choice)
        self.assertIn("for ( ii = 0; ii < 6; ++ii )", choice)
        self.assertIn("v40[j + 192] == 1", choice)
        self.assertIn("v40[k + 192] == 1", choice)
        self.assertIn("v40[ii + 192] == 1", choice)
        self.assertIn("sub_7B3CE0(v56, v142)", choice)
        self.assertIn("sub_7B3A00(v49, v120)", choice)
        self.assertIn("sub_7B3720(v58, v154)", choice)
        self.assertEqual(choice.count("sub_C6E600(6316,"), 3)
        for (address, raw), record in records.items():
            with self.subTest(sender=address, expression=raw):
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                self.assertEqual(record["callers_1"], [])

    def test_7900_batched_rows_use_each_chunk_count_and_source_callers(self) -> None:
        record = self.record(7900, "00A2B7F0")
        self.assertEqual(record["len"], "4 + 4*Src[j]")
        self.assertEqual(record["len_raw"], "(char *)v5 - (char *)&v7")
        repeats = [write.get("repeat") for write in record["writes"] if write.get("repeat")]
        self.assertTrue(any(repeat == [{"count": "Src[j]", "stride": 4}] for repeat in repeats))
        body = self.compact("00A2B7F0")
        self.assertIn("v15 = *(_DWORD *)(sub_549960() + 3612);", body)
        self.assertIn("v17 = sub_549960() + 8;", body)
        self.assertIn("v19 = v15 / 200; v14 = v15 % 200;", body)
        self.assertIn("for ( i = 0; i < v19; ++i ) Src[i] = 200;", body)
        self.assertIn("for ( j = 0; j < v19; ++j )", body)
        self.assertIn("v7 = Src[j]; v5 = &v8;", body)
        self.assertIn("for ( k = v13; k < v13 + Src[j]; ++k )", body)
        self.assertIn("*(_BYTE *)v5 = *(_BYTE *)(v17 + 4 * k);", body)
        self.assertIn("*v6++ = *(_BYTE *)(v17 + 4 * k + 1);", body)
        self.assertIn("*v6++ = *(_BYTE *)(v17 + 4 * k + 2);", body)
        self.assertIn("*v6 = *(_BYTE *)(v17 + 4 * k + 3);", body)
        self.assertIn("v10 = sub_C6E600(7900, (char *)v5 - (char *)&v7, &v7);", body)
        callers = {
            caller for caller, _args, _position in self.direct_calls["00A2B7F0"]
        }
        self.assertEqual(callers, set(record["callers_1"]))
        self.assertEqual(callers, {"00A2D2A0", "00A37120"})
        room_handler = self.compact("00A2D2A0")
        self.assertIn("if ( (int)v12[194] < 240 ) sub_A2B7F0(v12);", room_handler)
        self.assertIn("if ( *(_DWORD *)(v13 + 4740) != 16 )", room_handler)
        game_update = self.compact("00A37120")
        self.assertIn("sub_A2B7F0((_DWORD **)this);", game_update)

    def test_8005_dynamic_open_room_senders_keep_separate_legacy_shapes(self) -> None:
        expected = {
            "00712AE0": "dyn(v7 - (char *)&v8)",
            "00AAD920": "dyn(v7 - (_BYTE *)&v10)",
        }
        symbolic = {
            record["fn"]: record for record in self.c2s["8005"]
            if not isinstance(record["len"], int)
        }
        self.assertEqual({address: record["len"] for address, record in symbolic.items()}, expected)
        for address, formula in expected.items():
            with self.subTest(sender=address):
                record = symbolic[address]
                self.assertEqual(record["len"], formula)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                self.assertTrue(record["callers_1"])

        lobby_sender = self.compact("00712AE0")
        self.assertIn("if ( a2 == -1 )", lobby_sender)
        self.assertIn("v8 = 1; v7 = v9;", lobby_sender)
        self.assertIn("if ( dword_11B6A84 != 0 )", lobby_sender)
        self.assertIn("qmemcpy(v9, v18, 1);", lobby_sender)
        self.assertIn("*(_DWORD *)&v9[1] = v18[v6 + 3];", lobby_sender)
        self.assertIn("*(_DWORD *)&v9[5] = v18[v6 + 5];", lobby_sender)
        self.assertIn("v9[9] = a3; v7 = (char *)&v10;", lobby_sender)
        self.assertIn("sub_C6E600(8005, v7 - (char *)&v8, &v8)", lobby_sender)
        self.assertIn("v14[0] = 0; v14[1] = a2;", lobby_sender)
        self.assertIn("sub_C6E600(8005, (char *)&v15 - (char *)v14, v14)", lobby_sender)
        lobby_locals = parse_locals(BODIES[ADDR2IDX["00712AE0"]])
        self.assertEqual(lobby_locals["v10"]["ebp"] - lobby_locals["v8"]["ebp"], 14)

        room_sender = self.compact("00AAD920")
        self.assertIn("if ( a3 != -1 || a2 == -1 )", room_sender)
        self.assertIn("if ( *(_DWORD *)(this + 2240) == 1 )", room_sender)
        self.assertIn("v10 = 1; v7 = v11;", room_sender)
        self.assertIn("if ( dword_11B6A84 != 0 )", room_sender)
        self.assertIn("*(_DWORD *)v11 = 7; *(_DWORD *)&v11[4] = 7; v11[8] = a4; v7 = &v11[9];", room_sender)
        self.assertIn("if ( dword_11B6B20 == 1 )", room_sender)
        self.assertIn("v9 = v8 + 1; *v9 = a4; v7 = v9 + 1;", room_sender)
        self.assertIn("sub_C6E600(8005, v7 - (_BYTE *)&v10, &v10)", room_sender)
        self.assertIn("*(_DWORD *)(this + 2240) = 0;", room_sender)

    def test_variable_pid_game_forwarders_retain_gate_and_remaining_payload_expression(self) -> None:
        expected_keys = {
            "var:009898B0": "009898B0",
            "var:00A28000": "00A28000",
        }
        self.assertEqual(set(self.REVIEWED_VAR_KEYS), set(expected_keys))
        for key, address in expected_keys.items():
            with self.subTest(variable_pid=key):
                record = self.variable_record(key, address)
                self.assertIsNone(record["pid"])
                self.assertEqual(record["pid_raw"], "v8")
                self.assertEqual(record["len"], "-2 + v15")
                self.assertEqual(record["len_raw"], "&v5[v15 - 2] - v5")
                self.assertEqual(record["callers_1"], [])
                body = self.compact(address)
                self.assertIn("v12 == 7 && v15 >= 2", body)
                self.assertIn("v8 = v13;", body)
                self.assertIn("memcpy(v5, Src, v15 - 2);", body)
                self.assertIn("sub_C6E600(v8, &v5[v15 - 2] - v5, v5)", body)
                self.assertEqual(
                    {caller for caller, _args, _position in self.direct_calls[address]},
                    set(record["callers_1"]),
                )
                if address == "009898B0":
                    self.assertIn("*(_DWORD *)(*(_DWORD *)(this + 104) + 12) == 128", body)
                    self.assertIn("virtual method of CLogicLayer_GamePractice", body)
                else:
                    self.assertNotIn("*(_DWORD *)(*(_DWORD *)(this + 104) + 12) == 128", body)
                    self.assertIn("virtual method of CLogicLayer_GamePlayGround", body)

    def test_6440_6444_and_6701_string_writers_keep_their_distinct_count_rules(self) -> None:
        string_senders = {
            6440: ("00639970", "dyn(v5 - (_BYTE *)&v7)"),
            6444: ("00634CD0", "2 + v5"),
            6701: ("00865950", "dyn(v3 - v4)"),
        }
        for pid, (address, formula) in string_senders.items():
            with self.subTest(pid=pid, sender=address):
                record = self.record(pid, address)
                self.assertEqual(record["len"], formula)
                body = self.compact(address)
                self.assertIn(f"sub_C6E600({pid},", body)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                if pid == 6440:
                    self.assertIn("v12 = strlen(Str) + 1;", body)
                    self.assertIn("v8 = a2; v9 = v12;", body)
                    self.assertIn("if ( v12 != 0 ) { memcpy(v10, Str, v12 + 1);", body)
                    self.assertIn("v5 = &v10[v12 + 1];", body)
                    self.assertEqual(len(record["callers_1"]), 5)
                elif pid == 6444:
                    self.assertRegex(body, r"case 3:.*?v36 = strlen\(Destination\);.*?strcpy\(v33, Destination\);.*?sub_C6E600\(6444, &v33\[v5 \+ 1\] - &v32, &v32\)")
                    self.assertEqual(record["callers_1"], [])
                else:
                    self.assertIn("v8 = strlen(Str);", body)
                    self.assertIn("v4[0] = Src; v4[1] = v8 != 0;", body)
                    self.assertIn("if ( v8 != 0 ) { v5 = v8; memcpy(v6, Str, v8 + 1);", body)
                    self.assertIn("v3 = &v6[v8 + 1];", body)
                    self.assertEqual(set(record["callers_1"]), source_callers)

    def test_6450_and_6462_6472_string_tails_match_their_length_fields(self) -> None:
        club = self.record(6450, "00790960")
        self.assertEqual(club["len"], "20 + v109 + v97")
        body = self.compact("00790960")
        self.assertIn('strcmp(Str1, "button_ok") == 0', body)
        self.assertIn('sub_C3B7F0((_DWORD **)v49, "textinput_clubname")', body)
        self.assertIn("if ( strlen(Destination) != 0 )", body)
        self.assertIn('sub_C3B7F0((_DWORD **)v49, "combo_jointype")', body)
        self.assertIn('sub_C3B7F0((_DWORD **)v49, "textinput_url")', body)
        self.assertIn('sub_C3B7F0((_DWORD **)v49, "textinput_intro")', body)
        self.assertIn("v97 = strlen(Str) + 1;", body)
        self.assertIn("v109 = strlen(v98) + 1;", body)
        self.assertIn("memcpy(v106, Destination, 0x11u); v106[17] = Src; v106[18] = v97;", body)
        self.assertIn("memcpy(v107, Str, v97);", body)
        self.assertIn("*(_BYTE *)v99 = v109;", body)
        self.assertIn("memcpy(v99, v98, v109);", body)
        self.assertEqual(club["callers_1"], [])
        for pid, formula in ((6462, "3 + v4"), (6472, "3 + v5")):
            with self.subTest(pid=pid):
                record = self.record(pid, "007387B0")
                self.assertEqual(record["len"], formula)
                self.assertEqual(record["callers_1"], [])
                self.assertIn("switch ( v26 )", self.compact("007387B0"))
                sender = self.compact("007387B0")
                self.assertIn("v69 = 1; Source = a3; strcpy(Destination, a3);", sender)
                self.assertIn("v70 = strlen(Destination) + 1;", sender)
                self.assertIn("v66[0] = v69; v66[1] = v70;", sender)
                self.assertIn("strcpy(v67, Destination);", sender)
                self.assertIn("sub_C6E600(6462, &v67[v4 + 1] - v66, v66)", sender)
                self.assertIn("v60 = 1; v63 = a3; strcpy(Str, a3);", sender)
                self.assertIn("v61 = strlen(Str) + 1;", sender)
                self.assertIn("v57[0] = v60; v57[1] = v61;", sender)
                self.assertIn("strcpy(v58, Str);", sender)
                self.assertIn("sub_C6E600(6472, &v58[v5 + 1] - v57, v57)", sender)

    def test_6882_two_source_tables_copy_44_bytes_only_for_selectors_one_and_two(self) -> None:
        record = self.record(6882, "008628E0")
        self.assertEqual(record["len"], "dyn(v4 - v5)")
        body = self.compact("008628E0")
        self.assertIn("v4 = v5;", body)
        self.assertIn("if ( a2 == 1 ) { memcpy(v5, (const void *)(*(this + 49) + 44 * a3), sizeof(v5)); v4 = v6; }", body)
        self.assertIn("else if ( a2 == 2 ) { memcpy(v5, (const void *)(*(this + 53) + 44 * a3), sizeof(v5)); v4 = v6; }", body)
        self.assertIn("_BYTE v5[44]", body)
        self.assertIn("sub_C6E600(6882, v4 - v5, v5)", body)
        source_callers = {
            caller for caller, _args, _position in self.direct_calls["008628E0"]
        }
        self.assertEqual(source_callers, set(record["callers_1"]))
        self.assertEqual(record["callers_1"], ["0085A9A0"])

    def test_8001_and_8003_room_cursor_senders_do_not_collapse_to_one_size(self) -> None:
        expected = {
            8001: {
                "00714170": ("dyn((_BYTE *)v10 - (_BYTE *)&v13)", 8, 12),
                "00A99430": ("dyn((char *)(v6 + 1) - (char *)&v7)", 8, 12),
            },
            8003: {
                "00830360": ("dyn((char *)(v6 + 1) - (char *)&v7)", 8, 12),
            },
        }
        for pid, senders in expected.items():
            for address, (formula, short_size, long_size) in senders.items():
                with self.subTest(pid=pid, sender=address):
                    record = self.record(pid, address)
                    self.assertEqual(record["len"], formula)
                    body = self.compact(address)
                    self.assertIn(f"sub_C6E600({pid},", body)
                    source_callers = {
                        caller for caller, _args, _position in self.direct_calls[address]
                    }
                    self.assertEqual(source_callers, set(record["callers_1"]))
                    locals_ = parse_locals(BODIES[ADDR2IDX[address]])
                    if address == "00714170":
                        self.assertIn('"button_Filter_new"', body)
                        self.assertIn("if ( dword_11B6904 != 0 )", body)
                        self.assertIn("case 7: Src = 2; break;", body)
                        self.assertIn("case 8: Src = 3; break;", body)
                        self.assertIn("if ( a2 == 5 ) { a2 = 7; Src = 2; }", body)
                        self.assertIn("else if ( a2 == 6 ) { a2 = 8; Src = 3; }", body)
                        self.assertIn("v13 = Src; v10 = &v14;", body)
                        self.assertIn("v10 = (char *)v10 + 4;", body)
                        self.assertIn("(_BYTE *)v10 - (_BYTE *)&v13", body)
                        self.assertEqual((short_size, long_size), (8, 12))
                    elif address == "00A99430":
                        self.assertIn("Src = a2 != 1 && a2 == 2;", body)
                        self.assertIn("if ( a2 == 1 ) { v8 = a3; v6 = (int *)v9; }", body)
                        self.assertIn("else if ( a2 == 2 )", body)
                        self.assertIn("if ( a4 == 1 )", body)
                        self.assertIn("*v6 = a4;", body)
                        base = locals_["v7"]["ebp"]
                        actual = (locals_["v8"]["ebp"] - base + 4,
                                  locals_["v9"]["ebp"] - base + 4)
                        self.assertEqual(actual, (short_size, long_size))
                    else:
                        self.assertIn("if ( a2 != 0 ) { if ( a2 == 1 ) Src = 1; } else { Src = 0; }", body)
                        self.assertIn("if ( a2 == 1 ) {", body)
                        self.assertIn("v8 = a3; v6 = (int *)v9;", body)
                        self.assertIn("*v6 = a4;", body)
                        base = locals_["v7"]["ebp"]
                        actual = (locals_["v8"]["ebp"] - base + 4,
                                  locals_["v9"]["ebp"] - base + 4)
                        self.assertEqual(actual, (short_size, long_size))

    def test_8019_three_templates_keep_the_counted_word_tail_and_conditional_dword(self) -> None:
        addresses = {"00645A70", "00712400", "00AACE60"}
        records = {record["fn"]: record for record in self.c2s["8019"]}
        self.assertEqual(set(records), addresses)
        for address in addresses:
            with self.subTest(sender=address):
                record = records[address]
                self.assertEqual(record["len"], "58 + 2*a4")
                body = self.compact(address)
                self.assertIn("memcpy(v12, Src, 0x21u);", body)
                self.assertIn("memcpy(&v12[33], a3, 0x11u);", body)
                self.assertIn("v12[50] = a7; *(_WORD *)&v12[51] = a4; v12[53] = a8;", body)
                self.assertIn("memcpy(v13, a5, 2 * a4);", body)
                self.assertIn("v11 = &v13[a4];", body)
                self.assertIn("if ( sub_5B8830(v8) == 2 ) *v11 = a6;", body)
                self.assertIn("sub_C6E600(8019, (char *)(v11 + 1) - v12, v12)", body)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))

    def test_9004_observer_send_retains_its_object_gate_and_secondary_coder(self) -> None:
        record = self.record(9004, "00B0BD80")
        self.assertEqual(record["len"], "dyn(v5 + 5)")
        self.assertEqual(record["channel"], "observer")
        body = self.compact("00B0BD80")
        self.assertIn("*(_DWORD *)(this + 16) != 0 && *(_DWORD *)(this + 4) != 0 && *(_DWORD *)(this + 8) != 0 && a3 != nullptr", body)
        self.assertIn("result = sub_B0E060((char *)this, a3);", body)
        self.assertIn("if ( result != 0 )", body)
        self.assertIn("v8 = a2; TickCount = GetTickCount();", body)
        self.assertIn("v6 = sub_C6F920(a3);", body)
        self.assertIn("memcpy(v10, v4, v6);", body)
        self.assertIn("v5 = sub_C6F920(a3);", body)
        self.assertIn("sub_C6E8E0(9004, v5 + 5, &v8)", body)
        source_callers = {
            caller for caller, _args, _position in self.direct_calls["00B0BD80"]
        }
        self.assertEqual(source_callers, set(record["callers_1"]))

    def test_9156_9302_and_10021_text_lengths_keep_prefix_and_nul_conventions(self) -> None:
        cases = {
            9156: ("00A690C0", "20 + v8"),
            9302: ("005FD010", "20 + Src"),
            10021: ("005F6290", "5 + Src"),
        }
        for pid, (address, formula) in cases.items():
            with self.subTest(pid=pid):
                record = self.record(pid, address)
                self.assertEqual(record["len"], formula)
                body = self.compact(address)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                self.assertIn(f"sub_C6E600({pid},", body)
                if pid == 9156:
                    self.assertIn("result = strlen(Destination); v8 = result;", body)
                    self.assertIn("if ( result > 0 )", body)
                    self.assertIn("memcpy(v3, Src, 0xFu);", body)
                    self.assertIn("*(_DWORD *)&v3[15] = v8;", body)
                    self.assertIn("memcpy(v4, Destination, v8 + 1);", body)
                    self.assertIn("&v4[v8 + 1] - v3", body)
                elif pid == 9302:
                    self.assertIn("memcpy(v22, Buffer, 0xFu);", body)
                    self.assertIn("*(_DWORD *)&v22[15] = Src;", body)
                    self.assertIn("memcpy(v23, v21, Src + 1);", body)
                    self.assertIn("(_BYTE *)v16 - v22", body)
                else:
                    self.assertIn("if ( Source != nullptr )", body)
                    self.assertIn("v17 = Src;", body)
                    self.assertIn("memcpy(v18, Destination, Src + 1);", body)
                    self.assertIn("&v18[Src + 1] - (_BYTE *)&v17", body)
                    self.assertIn("if ( v21 == 0 || Src == 1 && strncmp(Destination, \" \", 1u) == 0 || Src > 70 )", body)

    def test_32107_and_32109_roster_rows_keep_distinct_dynamic_strides(self) -> None:
        cases = {
            32107: ("00AEF630", "12 + 41*v17", "v17", 41),
            32109: ("00AEFA40", "8 + 19*v13", "v13", 19),
        }
        for pid, (address, formula, count, stride) in cases.items():
            with self.subTest(pid=pid):
                record = self.record(pid, address)
                self.assertEqual(record["len"], formula)
                body = self.compact(address)
                self.assertIn(f"sub_C6E600({pid},", body)
                self.assertIn(f"for ( i = 0; i < {count}; ++i )", body)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
                if pid == 32107:
                    self.assertIn("v17 = ((char *)v11[1] - (char *)v11[0]) / 148;", body)
                    self.assertIn("memcpy(v10, Destination, 0xFu);", body)
                    self.assertIn("*(_OWORD *)v10 = v4;", body)
                    self.assertIn("*(_WORD *)v10 = v8;", body)
                    self.assertIn("*(_DWORD *)v10 = v5;", body)
                    self.assertIn("*(_DWORD *)v10 = v7;", body)
                else:
                    self.assertIn("v13 = ((char *)v7[1] - (char *)v7[0]) / 148;", body)
                    self.assertIn("memcpy(v6, Destination, 0xFu);", body)
                    self.assertIn("*(_DWORD *)v6 = v4;", body)
                repeated = [write for write in record["writes"]
                            if write.get("repeat") == [{"count": count, "stride": stride}]]
                self.assertTrue(repeated)

    def test_4003_room_invite_sender_is_i32_mode_then_15_byte_name(self) -> None:
        records = self.c2s["4003"]
        self.assertEqual(
            collections.Counter(record["len"] for record in records),
            collections.Counter({15: 1, 19: 3}),
        )
        room_invite = self.record(4003, "00825E40")
        self.assertEqual(room_invite["len"], 19)
        self.assertEqual(room_invite["len_raw"], "v407 - (_BYTE *)v406")
        self.assertEqual(len(room_invite["writes"]), 1)
        self.assertEqual(
            (room_invite["writes"][0]["off"], room_invite["writes"][0]["width"]),
            (4, 15),
        )
        body = self.compact("00825E40")
        self.assertIn('strcmp(v422, "invite") == 0', body)
        self.assertIn("_DWORD v406[4];", body)
        self.assertIn("v406[0] = v411; memcpy(&v406[1], v410, 0xFu);", body)
        self.assertIn("if ( v259[307] == (_DWORD *)1 ) { v411 = 1; }", body)
        self.assertIn("if ( v259[307] == (_DWORD *)5 ) v411 = 2;", body)
        self.assertIn("else { v411 = 0; }", body)
        self.assertIn("sub_C6E600(4003, v407 - (_BYTE *)v406, v406)", body)

        # Other source records are not this slash-command path: the Invite-layer sender is
        # 15B, and sub_A869B0 explicitly writes mode=4 in a different 19B record.
        self.assertEqual(self.record(4003, "006B2D10")["len"], 15)
        mode4 = self.compact("00A869B0")
        self.assertIn("v2[0] = 4; memcpy(&v2[1], a1, 0xFu);", mode4)
        self.assertIn("sub_C6E600(4003, &v3 - (char *)v2, v2)", mode4)

    def test_6038_source_templates_prove_the_subtype_size_matrix(self) -> None:
        records = self.c2s["6038"]
        self.assertEqual(len(records), 27)
        static_addresses = {
            "00652190", "00702D30", "00734180", "007A0430", "007A0790",
            "00825E40", "008A7020", "00A85FB0", "00A9C920", "00AB6500",
        }
        static = {record["fn"]: record for record in records if isinstance(record["len"], int)}
        self.assertEqual(set(static), static_addresses)
        self.assertTrue(all(record["len"] == 17 for record in static.values()))
        for address, record in static.items():
            with self.subTest(static_sender=address):
                self.assertEqual(len(record["writes"]), 1)
                write = record["writes"][0]
                self.assertEqual((write["off"], write["width"], write["kind"]), (2, 15, "memcpy"))
                header_match = re.search(r"\(_BYTE \*\)(\w+)$", record["len_raw"])
                self.assertIsNotNone(header_match, record["len_raw"])
                assert header_match is not None
                header = header_match.group(1)
                body = self.compact(address)
                self.assertIn(f"{header}[0] = 0;", body)
                self.assertIn(f"memcpy(&{header}[1], {write['src']}, 0xFu);", body)
                self.assertIn(f"sub_C6E600(6038, {record['len_raw']}, {header})", body)

        symbolic = {record["fn"]: record for record in records if not isinstance(record["len"], int)}
        self.assertEqual(len(symbolic), 17)
        narrow = {"0045A560", "00469980", "0065E0B0"}
        special = "00AFBBF0"
        general = set(symbolic) - narrow - {special}
        self.assertEqual(len(general), 13)
        self.assertEqual(
            general,
            {
                "00639D30", "00645E70", "006DEA20", "00711E40", "00733950",
                "00751A30", "00767160", "007D96B0", "00836ED0", "00860990",
                "008DE820", "008EEFA0", "00A94F90",
            },
        )

        # Standard wrappers put the optional first dword at @2 and move the
        # 15-byte name from @2 to @6 when selected. A second conditional dword
        # follows the name. Derive lengths from those source branches per sub.
        for addresses, prefix_types, tail_types, prefix_condition, tail_condition in (
            (
                general, {1, 5, 10}, {1, 10},
                "Src == 1 || Src == 10 || Src == 5",
                "Src == 1 || Src == 10",
            ),
            (
                narrow, {1, 5}, {1},
                "Src == 1 || Src == 5", "Src == 1",
            ),
        ):
            expected_sizes = {
                subtype: 2 + 15 + (4 if subtype in prefix_types else 0)
                + (4 if subtype in tail_types else 0)
                for subtype in (0, 1, 5, 10)
            }
            for address in addresses:
                with self.subTest(standard_sender=address):
                    body = self.compact(address)
                    self.assertIn("v7 = Src; v5 = &v8;", body)
                    self.assertIn(
                        f"if ( {prefix_condition} ) {{ v8 = a3; v5 = (int *)&v9; }}",
                        body,
                    )
                    self.assertIn("memcpy(v5, Destination, 0xFu);", body)
                    self.assertIn("v6 = (char *)v5 + 15;", body)
                    self.assertIn(
                        f"if ( {tail_condition} ) {{ *(_DWORD *)v6 = a4; v6 += 4; }}",
                        body,
                    )
                    self.assertIn("sub_C6E600(6038, v6 - (char *)&v7, &v7)", body)
                    record = symbolic[address]
                    self.assertEqual(record["len"], "dyn(v6 - (char *)&v7)")
                    self.assertEqual(record["len_raw"], "v6 - (char *)&v7")
                    self.assertEqual(expected_sizes, {
                        0: 17,
                        1: 25,
                        5: 21,
                        10: 25 if address in general else 17,
                    })

        special_body = self.compact(special)
        self.assertIn("v5 = Src; v4 = &v6;", special_body)
        self.assertIn(
            "if ( Src == 1 || Src == 10 || Src == 5 || Src == 10 ) "
            "{ v6 = a3; v4 = (int *)&v7; }",
            special_body,
        )
        self.assertIn("memcpy(v4, Destination, 0xFu);", special_body)
        self.assertIn(
            "sub_C6E600(6038, (char *)v4 + 15 - (char *)&v5, &v5)",
            special_body,
        )
        self.assertNotIn("a4", FUNCS[ADDR2IDX[special]]["sig"])
        special_prefix_types = {1, 5, 10}
        self.assertEqual(
            {
                subtype: 2 + 15 + (4 if subtype in special_prefix_types else 0)
                for subtype in (0, 1, 5, 10)
            },
            {0: 17, 1: 21, 5: 21, 10: 21},
        )
    def test_6038_direct_caller_sets_and_case_8_type_10_rewrites_match_source(self) -> None:
        records = self.c2s["6038"]
        for record in records:
            with self.subTest(sender=record["fn"]):
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[record["fn"]]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))

        general = {
            "00639D30", "00645E70", "006DEA20", "00711E40", "00733950",
            "00751A30", "00767160", "007D96B0", "00836ED0", "00860990",
            "008DE820", "008EEFA0", "00A94F90",
        }
        for address in general:
            calls = sorted(self.direct_calls[address], key=lambda item: item[2])
            with self.subTest(type_10_rewrite=address):
                type_10 = [item for item in calls
                           if len(item[1]) == 4 and item[1][1] == "10"]
                self.assertEqual(len(type_10), 1)
                caller, rewritten_args, position = type_10[0]
                following = [item for item in calls if item[0] == caller and item[2] > position]
                self.assertTrue(following, f"{address}: missing original-subtype fallback")
                fallback = min(following, key=lambda item: item[2])
                self.assertEqual(len(fallback[1]), 4)
                self.assertEqual(fallback[1][0], rewritten_args[0])
                self.assertNotEqual(fallback[1][1], "10")
                self.assertEqual(fallback[1][2:], ["0", "0"])
                self.assertNotEqual(rewritten_args[2:], ["0", "0"])

                selector = fallback[1][1]
                prefix = re.sub(
                    r"\s+", " ",
                    BODIES[ADDR2IDX[caller]][max(0, position - 520):position],
                )
                has_switch_case_8 = (
                    re.search(rf"switch\s*\(\s*{re.escape(selector)}\s*\)", prefix)
                    and re.search(r"\bcase\s+8\s*:", prefix)
                )
                has_if_case_8 = re.search(
                    rf"\b{re.escape(selector)}\s*==\s*8\b", prefix
                )
                self.assertTrue(
                    has_switch_case_8 or has_if_case_8,
                    f"{address}: subtype 10 call is not source-bounded to subtype 8",
                )

        narrow = {"0045A560", "00469980", "0065E0B0"}
        for address in narrow:
            self.assertFalse(
                any(len(args) > 1 and args[1] == "10"
                    for _caller, args, _position in self.direct_calls[address]),
                f"{address}: narrow wrappers have no literal subtype-10 callsite",
            )

        # AFBBF0 is the separate three-argument template. Its subtype-8 caller
        # rewrites to 10 and immediately falls back to the original subtype
        # with one zero field; the sender itself has no second dword parameter.
        af_calls = sorted(self.direct_calls["00AFBBF0"], key=lambda item: item[2])
        af_type_10 = [item for item in af_calls
                      if len(item[1]) == 3 and item[1][1] == "10"]
        self.assertEqual(len(af_type_10), 1)
        af_caller, rewritten_args, af_position = af_type_10[0]
        af_following = [item for item in af_calls
                        if item[0] == af_caller and item[2] > af_position]
        self.assertTrue(af_following)
        af_fallback = min(af_following, key=lambda item: item[2])
        self.assertEqual(len(af_fallback[1]), 3)
        self.assertEqual(af_fallback[1][0], rewritten_args[0])
        self.assertNotEqual(af_fallback[1][1], "10")
        self.assertEqual(af_fallback[1][2], "0")
        af_prefix = re.sub(
            r"\s+", " ",
            BODIES[ADDR2IDX[af_caller]][max(0, af_position - 260):af_position],
        )
        self.assertRegex(af_prefix, rf"\b{re.escape(af_fallback[1][1])}\s*==\s*8\b")

        # The remaining static helper is not orphaned in the direct xrefs:
        # PopupSelect choice 1 reaches it through A6C750, which has its own
        # 1..13 selector caller set in A893A60.
        self.assertEqual(self.record(6038, "00A85FB0")["callers_1"], ["00A6C750"])
        self.assertEqual(self.record(6038, "00A85FB0")["callers_2"], ["00893A60"])
        self.assertRegex(self.compact("00A6C750"), r"case 1: sub_A85FB0\(Destination\); break;")
        popup_calls = [
            args for _pos, _name, args, _start
            in find_calls(BODIES[ADDR2IDX["00893A60"]], ["sub_A6C750"])
        ]
        self.assertEqual({args[2] for args in popup_calls}, {str(value) for value in range(1, 14)})
    def test_6035_sender_loop_and_teamchange_caller_bound_the_counted_pairs(self) -> None:
        record = self.record(6035, "00935240")
        self.assertEqual(record["len"], "4 + 8*Src")
        self.assertEqual(record["callers_1"], ["00934870"])
        body = self.compact("00935240")
        self.assertIn("v7 = Src; v5 = &v8;", body)
        self.assertIn("for ( i = 0; i < Src; ++i )", body)
        self.assertIn("*v5 = *(_DWORD *)(a2 + 4 * i);", body)
        self.assertIn("v6 = v5 + 1;", body)
        self.assertIn("*v6 = *(_DWORD *)(a3 + 4 * i);", body)
        self.assertIn("v5 = v6 + 1;", body)
        self.assertIn("sub_C6E600(6035, (char *)v5 - (char *)&v7, &v7)", body)
        self.assertEqual(
            [(write["off"], write["width"], write["src"]) for write in record["writes"]],
            [
                (0, 4, "Src"),
                (4, 4, "*(_DWORD *)(a2 + 4 * i)"),
                (8, 4, "*(_DWORD *)(a3 + 4 * i)"),
            ],
        )

        caller_body = self.compact("00934870")
        self.assertIn('strcmp(Str1, "button_teamchange_ok") == 0', caller_body)
        self.assertIn("for ( Value = 0; Value < 6; ++Value )", caller_body)
        self.assertIn("if ( strlen(Str) != 0 )", caller_body)
        self.assertIn("v32[Value] = sub_5A8980(v28, Str)[5];", caller_body)
        self.assertIn("v35[Value] = sub_C5C150(v29);", caller_body)
        self.assertIn("++v34;", caller_body)
        self.assertIn("sub_935240(v34, (int)v32, (int)v35)", caller_body)
        source_callers = {
            caller for caller, _args, _position in self.direct_calls["00935240"]
        }
        self.assertEqual(source_callers, set(record["callers_1"]))
    def test_6310_three_dynamic_writers_keep_distinct_prefixes_and_text_bounds(self) -> None:
        expected = {
            "0065C2F0": {
                "formula": "40 + v45", "len_raw": "(_BYTE *)v37 - v42",
                "header": "v42", "first": "v50", "second": "Destination",
                "text_len": "v45", "data": "v43", "message": "Str",
                "cursor": "v37", "flag": "1",
            },
            "00732EC0": {
                "formula": "40 + v45", "len_raw": "(_BYTE *)v37 - v42",
                "header": "v42", "first": "v50", "second": "Destination",
                "text_len": "v45", "data": "v43", "message": "Str",
                "cursor": "v37", "flag": "1",
            },
            "007B6E10": {
                "formula": "40 + v55", "len_raw": "&v53[v55 + 1] - v52",
                "header": "v52", "first": "Destination", "second": "Str",
                "text_len": "v55", "data": "v53", "message": "v57",
                "cursor": None, "flag": "0",
            },
        }
        records = {record["fn"]: record for record in self.c2s["6310"]}
        self.assertEqual(set(records), set(expected))
        for address, facts in expected.items():
            with self.subTest(sender=address):
                record = records[address]
                self.assertEqual(record["len"], facts["formula"])
                self.assertEqual(record["len_raw"], facts["len_raw"])
                self.assertEqual(
                    [(write["off"], write["width"], write["src"])
                     for write in record["writes"]],
                    [
                        (1, 15, facts["first"]),
                        (16, 21, facts["second"]),
                        (39, f"dyn({facts['text_len']} + 1)", facts["message"]),
                    ],
                )
                body = self.compact(address)
                header = facts["header"]
                self.assertIn(f"{header}[0] = {facts['flag']};", body)
                self.assertIn(f"memcpy(&{header}[1], {facts['first']}, 0xFu);", body)
                self.assertIn(f"memcpy(&{header}[16], {facts['second']}, 0x15u);", body)
                self.assertIn(f"*(_WORD *)&{header}[37] = {facts['text_len']};", body)
                self.assertIn(
                    f"memcpy({facts['data']}, {facts['message']}, {facts['text_len']} + 1);",
                    body,
                )
                self.assertIn("sub_C6E600(6310,", body)
                if address == "007B6E10":
                    self.assertIn('strcmp(Str1, "button_ok") == 0', body)
                    self.assertIn("if ( strlen(Destination) != 0 )", body)
                    self.assertIn("if ( strlen(Str) != 0 )", body)
                    self.assertIn("if ( strlen(v57) != 0 )", body)
                    self.assertIn("if ( strlen(v57) <= 0x12C ) v27 = strlen(v57); else v27 = 300;", body)
                    self.assertIn("v57[v51] = 0;", body)
                    self.assertIn("sub_C6E600(6310, &v53[v55 + 1] - v52, v52)", body)
                    self.assertIn("if ( strcmp(Destination, (const char *)(v34 + 4057)) == 0 )", body)
                else:
                    self.assertIn("case 2: case 7:", body)
                    self.assertIn("if ( v49 == 0 )", body)
                    self.assertIn("if ( strlen(Str) <= 0x12C ) v15 = strlen(Str); else v15 = 300;", body)
                    self.assertIn("Str[v41] = 0;", body)
                    self.assertIn("v45 = strlen(Str);", body)
                    self.assertIn(f"{facts['cursor']} = {facts['data']};", body)
                    self.assertIn(
                        f"{facts['cursor']} = (char *){facts['cursor']} + {facts['text_len']} + 1;",
                        body,
                    )
                    self.assertRegex(
                        body,
                        rf"sub_C6E600\(6310, \(_BYTE \*\){facts['cursor']} - {header}, {header}\)",
                    )
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))
    def test_6382_two_length_prefixed_writers_match_their_u16_counted_source(self) -> None:
        expected = {
            "008D04B0": {
                "formula": "2 + v6", "raw": "&v9[v6] - (_BYTE *)&v8",
                "header": "v8", "count": "v6", "output": "v9", "source": "v5",
                "callback_call": "v14 = sub_C6C387((int)v11, v12, (int)v5)",
                "error": "v14", "send": "v13",
            },
            "00A67EC0": {
                "formula": "2 + v23", "raw": "&v26[v23] - (_BYTE *)&v25",
                "header": "v25", "count": "v23", "output": "v26", "source": "v22",
                "callback_call": "v31 = sub_C6C387((int)v28, v29, (int)v22)",
                "error": "v31", "send": "v30",
            },
        }
        records = {record["fn"]: record for record in self.c2s["6382"]}
        self.assertEqual(set(records), set(expected))
        for address, facts in expected.items():
            with self.subTest(sender=address):
                record = records[address]
                self.assertEqual(record["len"], facts["formula"])
                self.assertEqual(record["len_raw"], facts["raw"])
                locals_ = parse_locals(BODIES[ADDR2IDX[address]])
                self.assertEqual(locals_[facts["header"]]["type"], "unsigned __int16")
                self.assertEqual(locals_[facts["count"]]["type"], "unsigned __int16")
                # The apparent count is the u16 local immediately after the
                # 400-byte helper-output array; neither sender body visibly
                # assigns it, so this locks position/type without inventing a
                # count source or runtime bound.
                self.assertEqual(locals_[facts["source"]]["arr"], 400)
                self.assertEqual(
                    locals_[facts["count"]]["ebp"] - locals_[facts["source"]]["ebp"],
                    400,
                )
                self.assertEqual(
                    [(write["off"], write["width"], write["src"])
                     for write in record["writes"]],
                    [
                        (0, 2, facts["count"]),
                        (2, f"dyn({facts['count']})", facts["source"]),
                    ],
                )
                body = self.compact(address)
                self.assertIn("if ( dword_11B6844 != 0 )", body)
                self.assertIn(facts["callback_call"], body)
                self.assertNotRegex(body, rf"\b{facts['count']}\s*=")
                self.assertIn(f"{facts['header']} = {facts['count']};", body)
                self.assertIn(
                    f"memcpy({facts['output']}, {facts['source']}, {facts['count']});",
                    body,
                )
                self.assertIn(
                    f"{facts['send']} = sub_C6E600(6382, {facts['raw']}, &{facts['header']});",
                    body,
                )
                self.assertIn(f"if ( {facts['error']} != 0 )", body)
                self.assertIn("sub_C6E600(6387,", body)
                self.assertIn("sub_C6E650(32118, 6382,", body)
                branch_pattern = re.compile(
                    rf"{facts['error']} = sub_C6C387\([^;]+;\s*"
                    rf"if \( {facts['error']} != 0 \) \{{.*?"
                    rf"sub_C6E600\(6387,.*?\}}\s*else\s*\{{.*?"
                    rf"sub_C6E600\(6382,",
                    re.DOTALL,
                )
                self.assertRegex(body, branch_pattern)
                source_callers = {
                    caller for caller, _args, _position in self.direct_calls[address]
                }
                self.assertEqual(source_callers, set(record["callers_1"]))

        interlock = self.compact("00C6C387")
        self.assertIn("v7[0] = a1;", interlock)
        self.assertIn("v7[1] = a2;", interlock)
        self.assertIn("v7[2] = a3;", interlock)
        self.assertIn("dword_11FA83C(13, v7, &v6)", interlock)
        self.assertIn("dword_11FA83C(18, v4, &v5)", interlock)

        # The second template is selected by the C2S reader/dispatcher case
        # 6381, then emits 6382 only on the sub_C6C387 zero-result branch.
        # This source edge is not proof of runtime reachability or a server reply contract.
        dispatcher = self.compact("00A60CD0")
        self.assertIn(
            "case 6381: sub_A67EC0((_DWORD **)this, 6381, Src, (unsigned __int16)v5); break;",
            dispatcher,
        )
        self.assertEqual(records["00A67EC0"]["callers_1"], ["00A60CD0"])
        higher = self.compact("00A5E4E0")
        self.assertIn("sub_A60CD0(this, SLODWORD(a2));", higher)
        self.assertEqual(records["00A67EC0"]["callers_2"], ["00A5E4E0"])

        thread_caller = self.compact("008D0700")
        self.assertIn("sub_8D04B0((_DWORD **)*(this + 4));", thread_caller)


class MD5ReportDocumentationTests(unittest.TestCase):
    def test_3407_is_described_as_client_report_not_server_verification(self) -> None:
        semantic = TCP_SEM[3407][0]
        self.assertIn("client value", semantic)
        self.assertIn("sub_727FB0", semantic)
        self.assertIn("Login+452", semantic)
        self.assertIn("sub_72BBB0", semantic)
        self.assertIn("locally matched count", semantic)
        self.assertIn("server 僅記錄", semantic)
        self.assertIn("不獨立驗證", semantic)
        self.assertNotIn("MD5 檢查通過筆數", semantic)
        self.assertIn("client-side", TCP_SEM[3408][0])
        self.assertIn("server response builder 未實作", TCP_SEM[3408][0])

        layout = json.loads(Path(__file__).with_name("tcp_layouts.json").read_text(encoding="utf-8"))["c2s"]["3407"]
        self.assertEqual({record["fn"] for record in layout}, {"00727FB0", "0072BBB0"})
        startup = next(record for record in layout if record["fn"] == "00727FB0")
        report = next(record for record in layout if record["fn"] == "0072BBB0")
        self.assertEqual(startup["len"], 4)
        self.assertIn("dword_11B6918 != 0", startup["cond"])
        self.assertEqual(report["len"], 4)
        self.assertIn("v42 != 0", report["cond"])


class ConditionalSenderLengthsTests(unittest.TestCase):
    def test_6330_family_has_mode_dependent_15_to_17_byte_lengths(self) -> None:
        # These 54 sends (18 structurally equivalent functions × 3 PIDs) all
        # use the same conditional cursor template. The analyzer correctly
        # keeps each call symbolic; the appendix separately records the exact
        # branch-dependent lengths rather than claiming one fixed size.
        layout_path = Path(__file__).with_name("tcp_layouts.json")
        layout = json.loads(layout_path.read_text(encoding="utf-8"))["c2s"]
        pids = (6330, 6343, 6345)
        address_sets = {
            pid: {
                record["fn"]
                for record in layout[str(pid)]
                if record.get("len_raw") == "v7 - (bool *)&v9"
            }
            for pid in pids
        }
        self.assertEqual({pid: len(addresses) for pid, addresses in address_sets.items()},
                         {6330: 18, 6343: 18, 6345: 18})
        self.assertEqual(address_sets[6330], address_sets[6343])
        self.assertEqual(address_sets[6330], address_sets[6345])
        addresses = sorted(address_sets[6330])
        expected_modes = {6330: 1, 6343: 2, 6345: 4}
        for address in addresses:
            with self.subTest(sender=address):
                body = BODIES[ADDR2IDX[address]]
                compact = re.sub(r"\s+", " ", body)
                locals_ = parse_locals(body)
                self.assertEqual(locals_["v10"]["ebp"], locals_["v9"]["ebp"] + 1)
                self.assertRegex(compact, r"v6 = \(bool \*\)&v9;")
                self.assertRegex(compact, r"if \( v13 == 1 \) \{ v9 = v12; v6 = v10; \}")
                self.assertRegex(compact, r"memcpy\(v6, this \+ \d+, 0xFu\);")
                self.assertIn("v7 = v6 + 15;", compact)
                self.assertIn("if ( v5 == 1 ) *v7++ = v8 != 0;", compact)
                self.assertIn("if ( v5 != 0 || v8 != 0 )", compact)

                sends = analyze_tcp_senders(ADDR2IDX[address])["sends"]
                family_sends = [send for send in sends if send["pid"] in expected_modes]
                self.assertEqual(len(family_sends), 3)
                by_pid = {send["pid"]: send for send in family_sends}
                self.assertEqual(set(by_pid), set(expected_modes))
                expected_bases = {6330: 16, 6343: 15, 6345: 15}
                expected_extended = {6330: 17, 6343: 16, 6345: 16}
                for pid, mode in expected_modes.items():
                    send = by_pid[pid]
                    self.assertEqual(send["len_raw"], "v7 - (bool *)&v9")
                    self.assertEqual(send["len"], "dyn(v7 - (bool *)&v9)")
                    self.assertIn(f"switch(v13):v13=={mode}", send["cond"])
                    self.assertRegex(compact, rf"sub_C6E600\({pid}, v7 - \(bool \*\)&v9, &v9\)")
                    prefix = locals_["v10"]["ebp"] - locals_["v9"]["ebp"] if pid == 6330 else 0
                    self.assertEqual(prefix, 1 if pid == 6330 else 0)
                    base_length = prefix + 15
                    self.assertEqual(base_length, expected_bases[pid])
                    self.assertEqual(base_length + 1, expected_extended[pid])

        self.assertIn("16B", TCP_SEM[6330][0])
        self.assertIn("17B", TCP_SEM[6330][0])
        for pid in (6343, 6345):
            with self.subTest(documented_pid=pid):
                self.assertIn("15B", TCP_SEM[pid][0])
                self.assertIn("16B", TCP_SEM[pid][0])

class C2SLengthCrossCheckTests(unittest.TestCase):
    @staticmethod
    def _record(fn: str, pid: int, buf_ebp: int, buf: str, length: int | None) -> dict:
        return {
            "fn_addr": fn,
            "fn": fn,
            "channel": "main",
            "pid": pid,
            "pid_raw": str(pid),
            "len": length,
            "len_raw": "0",
            "buf_ebp": buf_ebp,
            "buf": buf,
            "buf_raw": buf,
        }

    @staticmethod
    def _layout_record(record: dict, *, buf_raw: str | None = None) -> dict:
        layout = {key: value for key, value in record.items() if key not in {"fn_addr", "buf"}}
        layout["fn"] = record["fn_addr"]
        layout["buf_raw"] = record["buf"] if buf_raw is None else buf_raw
        return layout

    def test_repeated_coarse_keys_are_compared_one_send_site_at_a_time(self) -> None:
        # The old (function, PID, len_raw) join formed 3×3 + 2×2 comparisons
        # for these five distinct source call sites, reporting 13 instead of 5.
        inventory = [
            self._record("006D43B0", 6764, -8208, "v11", 0),
            self._record("006D43B0", 6764, -16416, "v6", 0),
            self._record("00942570", 8802, -8252, "v119", 0),
            self._record("00942570", 8802, -16460, "v114", 0),
            self._record("00942570", 8802, -32892, "v101", 0),
        ]
        layout = [self._layout_record(record) for record in inventory]
        result = compare_c2s_length_records(inventory, layout)
        self.assertEqual(result["site_count"], 5)
        self.assertEqual(result["inventory_static_count"], 5)
        self.assertEqual(result["layout_static_count"], 5)
        self.assertEqual(len(result["agreements"]), 5)
        self.assertEqual(result["disagreements"], [])

    def test_newly_resolved_static_and_unresolved_lengths_stay_separate(self) -> None:
        inventory = [
            self._record("00A2A940", 7072, -8208, "v21", None),
            self._record("009898B0", 9999, -45196, "v5", None),
        ]
        layout = [
            {**self._layout_record(inventory[0]), "len": 80},
            {**self._layout_record(inventory[1]), "len": "dyn(v15)"},
        ]
        result = compare_c2s_length_records(inventory, layout)
        self.assertEqual(result["layout_static_count"], 1)
        self.assertEqual(len(result["newly_static"]), 1)
        self.assertEqual(len(result["unresolved"]), 1)
        self.assertEqual(result["disagreements"], [])
        self.assertEqual(result["lost_static"], [])

    def test_identity_mismatch_and_duplicate_sites_fail_closed(self) -> None:
        base = self._record("006D43B0", 6764, -8208, "v11", 0)
        with self.assertRaisesRegex(ValueError, "identity sets differ"):
            compare_c2s_length_records([base], [self._layout_record(base, buf_raw="different")])
        with self.assertRaisesRegex(ValueError, "duplicate C2S send-site identity"):
            compare_c2s_length_records([base, dict(base)], [base])


if __name__ == "__main__":
    unittest.main()
