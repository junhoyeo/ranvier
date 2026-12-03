import copy
import json
import unittest
from pathlib import Path
from verify import digest

class AlphaVectors(unittest.TestCase):
    def test_vectors_and_mutations(self):
        for name in ("full", "success", "abort"):
            data = json.loads((Path(__file__).parent / (name + ".json")).read_text())
            self.assertEqual(digest(data), data["alpha_effects"])
            for key in ("pre_root", "post_root", "batch_sha3", "outputs_sha3"):
                changed = copy.deepcopy(data)
                changed[key] = ("00" if data[key][:2] != "00" else "01") + data[key][2:]
                self.assertNotEqual(digest(changed), data["alpha_effects"])
            changed = copy.deepcopy(data)
            changed["effects"][0]["asset_bcs_sha3"] = "00" * 32
            self.assertNotEqual(digest(changed), data["alpha_effects"])
        data = json.loads((Path(__file__).parent / "full.json").read_text())
        data["effects"].reverse()
        self.assertNotEqual(digest(data), data["alpha_effects"])

if __name__ == "__main__": unittest.main()
