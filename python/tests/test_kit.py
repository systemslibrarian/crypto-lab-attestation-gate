"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import hashlib
import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

MACHINES = json.loads((ROOT / "fixtures" / "machines.json").read_text(encoding="utf-8"))["cases"]


class AttestationGateTests(FrameChecks, unittest.TestCase):
    EXERCISE = "what-gets-through"
    SOLUTION = STARTER = "what_gets_through.py"
    # This program thinks that a secret is always sealed to the reference state.
    CONTROL = ('case["sealed_state"] == changed or', "changed == [] or")
    WRONG_ITEMS = (True, 1, "Both", "", None, ["both"])

    def wrong(self, answer):
        return "both" if answer != "both" else "neither"

    def test_machines_worked_out_by_hand_are_reproduced(self):
        cases, right = [one["case"] for one in MACHINES], [one["answer"] for one in MACHINES]
        for one in MACHINES:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(one["case"]).answer, one["answer"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["answer"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_has_every_answer_twice(self):
        lists = set()
        for _ in range(600):
            cases = oracle.draw_cases()
            for case in cases:
                for parts in (case["changed"], case["sealed_state"], case["approved_state"] or []):
                    self.assertEqual(parts, [part for part in oracle.PARTS if part in parts])
                self.assertNotEqual(case["approved_state"], [])
                self.assertEqual(case["quoted_pcrs"], sorted(set(case["quoted_pcrs"])))
                self.assertTrue(2 <= len(case["quoted_pcrs"]) <= 4 and set(case["quoted_pcrs"]) <= set(oracle.ALL_PCRS))
                self.assertIn((case["quote"], case["log"]), {("fresh", "own"), ("fresh", "reference"), ("old", "reference")})
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            self.assertEqual(Counter(right), dict.fromkeys(oracle.ANSWERS, 2))
            lists.add(right)
        # 8! / (2! 2! 2! 2!) = 2520 lists are possible, so 600 games have about 534 different ones.
        self.assertGreater(len(lists), 500)

    def test_the_paper_answer_and_the_real_checks_agree(self):
        for _ in range(15):
            world = oracle.World()
            for case in oracle.draw_cases():
                self.assertEqual(oracle.run_case(case, world).answer, oracle.read_case(case)[0], case)

    def test_registers_follow_the_rule_of_extend(self):
        # The digest of the separator is published in the TCG firmware profile, and the page checks it too.
        self.assertEqual(hashlib.sha256(bytes(4)).hexdigest(), "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119")
        world = oracle.World()
        clean = oracle.registers(oracle.boot_log(world.reference))
        for part, pcr in oracle.PCR_OF.items():
            after = oracle.registers(oracle.boot_log(world.contents([part])))
            self.assertEqual([number for number in oracle.ALL_PCRS if after[number] != clean[number]], [pcr])
        by_hand = hashlib.sha256(bytes(32) + hashlib.sha256(world.reference["kernel"].encode()).digest()).digest()
        by_hand = hashlib.sha256(by_hand + hashlib.sha256(world.reference["initrd"].encode()).digest()).digest()
        self.assertEqual(clean[9], by_hand)

    def test_a_signature_and_a_blob_belong_to_their_owners(self):
        first, second = oracle.Key(), oracle.Key()
        signature = first.sign("a", b"message")
        self.assertTrue(oracle.verify(first.public, signature, "a", b"message"))
        self.assertFalse(oracle.verify(second.public, signature, "a", b"message"))
        self.assertFalse(oracle.verify(first.public, signature, "a", b"another"))
        world, text = oracle.World(), bytes(range(32))
        blob = world.asked.seal(text, world.reference, world.vendor.public)
        self.assertEqual(world.asked.unseal(blob, world.reference, world.vendor.public, None), (text, ""))
        self.assertEqual(world.another.unseal(blob, world.reference, world.vendor.public, None), (None, "chip"))
        state = world.contents(["kernel"])
        now = oracle.composite(oracle.registers(oracle.boot_log(state)), oracle.ALL_PCRS)
        self.assertEqual(world.asked.unseal(blob, state, world.vendor.public, world.vendor.sign("approved state", now)), (text, ""))
        # The approval of a stranger does not count, also when the stranger brings its own key.
        stranger = second.sign("approved state", now)
        self.assertEqual(world.asked.unseal(blob, state, world.vendor.public, stranger), (None, "state"))
        self.assertEqual(world.asked.unseal(blob, state, second.public, stranger), (None, "state"))


if __name__ == "__main__":
    unittest.main()
