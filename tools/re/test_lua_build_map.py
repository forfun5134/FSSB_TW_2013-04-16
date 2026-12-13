import hashlib
import tempfile
import unittest
from pathlib import Path

from tools.re.gen_lua_build_map import (
    BYTECODE_ROOT,
    OUTPUT_PATH,
    ROOT,
    SOURCE_ROOT,
    _source_relative_path,
    extract_lua_debug_paths,
    render_document,
    scan_lua_assets,
    scan_lua_todos,
)


class LuaBuildMapTests(unittest.TestCase):
    def test_extract_debug_source_names_and_reject_parent_traversal(self) -> None:
        data = b"prefix\x00@..\\Script\\MiniGame\\Scenario.lua\x00suffix"
        self.assertEqual(
            extract_lua_debug_paths(data),
            ("@..\\Script\\MiniGame\\Scenario.lua",),
        )
        self.assertEqual(
            _source_relative_path("@..\\Script\\MiniGame\\Scenario.lua"),
            "MiniGame/Scenario.lua",
        )
        self.assertIsNone(_source_relative_path("@..\\Script\\..\\outside.lua"))
        self.assertIsNone(_source_relative_path("@..\\Other\\Scenario.lua"))

    def test_asset_inventory_matches_source_names_case_insensitively(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_path = root / SOURCE_ROOT / "MiniGame" / "Scenario.lua"
            bytecode_path = root / BYTECODE_ROOT / "minigame" / "Scenario.lub"
            source_path.parent.mkdir(parents=True)
            bytecode_path.parent.mkdir(parents=True)
            source_data = "function Scenario()\n  return true\nend\n".encode("cp949")
            source_path.write_bytes(source_data)
            bytecode = (
                b"\x1bLua\x50\x01\x04\x04\x04\x06\x08\x09"
                + b"\x00@..\\Script\\minigame\\scenario.lua\x00"
            )
            bytecode_path.write_bytes(bytecode)

            inventory = scan_lua_assets(root)

        self.assertEqual(inventory.source_paths, ("MiniGame/Scenario.lua",))
        self.assertEqual(inventory.bytecode_paths, ("minigame/Scenario.lub",))
        self.assertEqual(
            inventory.source_to_bytecode["MiniGame/Scenario.lua"],
            ("minigame/Scenario.lub",),
        )
        self.assertEqual(
            inventory.bytecode_to_source["minigame/Scenario.lub"],
            ("MiniGame/Scenario.lua",),
        )
        self.assertEqual(
            inventory.exact_relative_pairs,
            (("MiniGame/Scenario.lua", "minigame/Scenario.lub"),),
        )
        self.assertEqual(inventory.source_line_counts["MiniGame/Scenario.lua"], 3)
        self.assertEqual(inventory.source_sha256["MiniGame/Scenario.lua"], hashlib.sha256(source_data).hexdigest())
        self.assertEqual(inventory.bytecode_sha256["minigame/Scenario.lub"], hashlib.sha256(bytecode).hexdigest())
        self.assertEqual(inventory.unreferenced_sources, ())

    def test_lua_todo_inventory_groups_workflow_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relative = "minigame/Scenario.lua"
            path = root / SOURCE_ROOT / relative
            path.parent.mkdir(parents=True)
            path.write_bytes(
                "-- TODO:시나리오 추가\n"
                "-- TODO:스텝이 변경되었을때 해야하는 것이 있다면 여기에 추가해 주세요\n"
                "function AI_2:UpdateTry(pAgent)\n"
                "  -- TODO:AI_2 캐릭터가 TryStep에서 호출되는 부분\n"
                "end\n".encode("cp949")
            )
            by_file, categories, unclassified = scan_lua_todos(root, (relative,))

        self.assertEqual(by_file, {relative: (1, 2, 4)})
        self.assertEqual(categories["scenario_list"], 1)
        self.assertEqual(categories["step_change"], 1)
        self.assertEqual(categories["try_callback"], 1)
        self.assertFalse(unclassified)

    def test_current_generated_document_is_fresh(self) -> None:
        expected = render_document(ROOT)
        self.assertEqual((ROOT / OUTPUT_PATH).read_text(encoding="utf-8"), expected)


if __name__ == "__main__":
    unittest.main()
