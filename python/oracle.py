"""The Attestation Gate game: eight machines, and two questions about each of them.

Does the verifier accept the quote that the machine sends? Does the TPM release the sealed secret? Your
job is to answer both questions for every machine.

This file is a separate Python version of the game on the page. The registers (PCRs), the event log and
the checks work in the same way, with SHA-256. Two parts are simpler here. The page signs with ECDSA. The
Python standard library has no signatures, so this kit uses small Schnorr signatures. The page seals with
the byte formats of TPM 2.0 and AES. This kit seals with HMAC-SHA-256 under a secret of the chip.
"""

import hashlib
import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, Rules, shuffled

EXERCISES = ("what-gets-through",)
CASES = 8
ANSWERS = ["both", "quote only", "secret only", "neither"]  # each is right for two machines of a game
PCR_OF = {"firmware": 0, "bootloader": 4, "cmdline": 8, "kernel": 9, "initrd": 9}
PARTS = list(PCR_OF)
ALL_PCRS = [0, 4, 8, 9]


def _read(item, place):
    if not isinstance(item, str) or item not in ANSWERS:
        raise ValueError(f"Item {place} of your list is not one of the four texts. {RULES.shape}")
    return item


RULES = Rules("machine", '"both", "quote only", "secret only" or "neither".', _read,
              lambda prediction, answer: prediction == answer,
              {"both": "that the quote is accepted and the secret is released",
               "quote only": "that the quote is accepted and the secret is not released",
               "secret only": "that the quote is rejected and the secret is released",
               "neither": "that the quote is rejected and the secret is not released"}.get)


def answer_for(quote, secret):
    return ANSWERS[(0 if secret else 1) if quote else (2 if secret else 3)]


# ---------- A small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1. 4 generates the group of squares, which has (P - 1) / 2 members.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
ORDER, G = (P - 1) // 2, 4


def sha256(*parts):
    """Hash some parts with their lengths in front, so that two different lists never give the same bytes."""
    parts = [part if isinstance(part, bytes) else str(part).encode() for part in parts]
    return hashlib.sha256(b"".join(len(part).to_bytes(4, "big") + part for part in parts)).digest()


class Key:
    def __init__(self):
        self.secret = secrets.randbelow(ORDER - 1) + 1
        self.public = pow(G, self.secret, P)

    def sign(self, *message):
        nonce = secrets.randbelow(ORDER - 1) + 1
        commitment = pow(G, nonce, P)
        return commitment, (nonce + int.from_bytes(sha256(commitment, self.public, *message), "big") * self.secret) % ORDER


def verify(public, signature, *message):
    commitment, answer = signature
    challenge = int.from_bytes(sha256(commitment, public, *message), "big")
    return pow(G, answer, P) == commitment * pow(public, challenge, P) % P


# ---------- Measured boot ----------

def boot_log(contents):
    """Every part is measured before it runs: its register and the hash of its bytes, in the order of the boot."""
    log = [(PCR_OF[part], hashlib.sha256(contents[part].encode()).digest()) for part in PARTS]
    log.insert(1, (0, hashlib.sha256(bytes(4)).digest()))  # the separator, where the firmware hands over
    return log


def registers(log):
    """Extend: the new value of a register is the hash of its old value and the new measurement."""
    values = dict.fromkeys(ALL_PCRS, bytes(32))
    for pcr, digest in log:
        values[pcr] = hashlib.sha256(values[pcr] + digest).digest()
    return values


def composite(values, pcrs):
    """One hash over the chosen registers, in ascending order."""
    return hashlib.sha256(b"".join(values[pcr] for pcr in sorted(pcrs))).digest()


class Machine:
    """A computer with its TPM chip. The key of the quotes and the seed for sealing never leave the chip."""

    def __init__(self, ca):
        self._seed, self._key = secrets.token_bytes(32), Key()
        self.certificate = (ca.public, self._key.public, ca.sign("certificate", self._key.public))

    def quote(self, contents, pcrs, nonce):
        digest = composite(registers(boot_log(contents)), pcrs)
        return {"pcrs": pcrs, "digest": digest, "nonce": nonce, "certificate": self.certificate,
                "signature": self._key.sign("quote", sorted(pcrs), digest, nonce)}

    def _parts(self, policy, text):
        key = hmac.digest(self._seed, b"seal" + policy, "sha256")
        return bytes(a ^ b for a, b in zip(text, hmac.digest(key, b"stream", "sha256"))), key

    def seal(self, text, contents, vendor_key):
        """Bind up to 32 bytes to one state of all four registers, or to a state that the vendor signs later."""
        policy = composite(registers(boot_log(contents)), ALL_PCRS) + sha256("vendor", vendor_key)
        body, key = self._parts(policy, text)
        return {"policy": policy, "body": body, "tag": hmac.digest(key, b"tag" + body, "sha256")}

    def unseal(self, blob, contents, vendor_key, approval):
        """Return the text, or None and the reason."""
        text, key = self._parts(blob["policy"], blob["body"])
        if not hmac.compare_digest(blob["tag"], hmac.digest(key, b"tag" + blob["body"], "sha256")):
            return None, "chip"
        now = composite(registers(boot_log(contents)), ALL_PCRS)
        approved = (approval is not None and sha256("vendor", vendor_key) == blob["policy"][32:]
                    and verify(vendor_key, approval, "approved state", now))
        return (text, "") if now == blob["policy"][:32] or approved else (None, "state")


# ---------- The verifier ----------

def appraise(quote, log, trusted_ca, nonce, pcrs, reference):
    """All checks of the relying party. Return the names of the checks that failed."""
    ca, key, by_ca = quote["certificate"]
    replayed = registers(log)
    checks = {
        "anchor": ca == trusted_ca and verify(ca, by_ca, "certificate", key),
        "signature": verify(key, quote["signature"], "quote", sorted(quote["pcrs"]), quote["digest"], quote["nonce"]),
        "nonce": quote["nonce"] == nonce,
        "coverage": set(pcrs) <= set(quote["pcrs"]),
        "log": composite(replayed, quote["pcrs"]) == quote["digest"],
        "reference": all(replayed[pcr] == reference[pcr] for pcr in quote["pcrs"]),
    }
    return [name for name, passed in checks.items() if not passed]


# ---------- Drawing the machines ----------

def read_case(case):
    """Think a case through on paper: the right answer, and six careless ones.

    The careless ones: "every change is noticed, whichever registers are quoted", "the secret is always
    sealed to the reference state", "a program loaded after the boot is noticed", "an old quote also stops
    the release of the secret", "with the reference log a change stays hidden", "another machine
    with the same software is as good".
    """
    own, changed = case["machine"] == "asked", case["changed"]
    seen = any(PCR_OF[part] in case["quoted_pcrs"] for part in changed)
    fresh = own and case["quote"] == "fresh"
    quote = fresh and not seen
    approved = case["approved_state"] == changed
    state = case["sealed_state"] == changed or approved
    secret = own and state
    quiet = not case["loaded_after_boot"]
    return (answer_for(quote, secret),
            answer_for(fresh and not changed, secret),
            answer_for(quote, own and (not changed or approved)),
            answer_for(quote and quiet, secret and quiet),
            answer_for(quote, secret and case["quote"] == "fresh"),
            answer_for(fresh and (not seen or case["log"] == "reference"), secret),
            answer_for(case["quote"] == "fresh" and not seen, state))


def _some_parts(sizes):
    chosen, size = set(), secrets.choice(sizes)
    while len(chosen) < size:
        chosen.add(secrets.choice(PARTS))
    return [part for part in PARTS if part in chosen]


def _random_case():
    some = secrets.randbelow
    changed = _some_parts([0, 1, 1, 2])

    def near(parts):
        """The same parts, or in half of the cases with one part more or less."""
        if some(2):
            return parts
        other = secrets.choice(PARTS)
        return [part for part in PARTS if (part in parts) != (part == other)]

    old = some(5) == 0
    quoted = shuffled(ALL_PCRS)[some(3):]  # all four registers, or without one or two of them
    return {
        "machine": "another" if some(7) == 0 else "asked",
        "changed": changed,
        "loaded_after_boot": some(3) == 0,
        "quoted_pcrs": sorted(quoted),
        "quote": "old" if old else "fresh",
        "log": "reference" if old or some(3) == 0 else "own",
        "sealed_state": near(changed) if some(3) else [],
        "approved_state": None if some(2) else near(changed) or _some_parts([1, 2]),
    }


def draw_cases():
    """Draw the answers first, then machines that have them and that catch all six careless rules."""
    answers = shuffled(ANSWERS * 2)

    def case_with(answer):
        case = _random_case()
        while read_case(case)[0] != answer:
            case = _random_case()
        return case

    cases = [case_with(answer) for answer in answers]
    while True:
        right, *careless = zip(*map(read_case, cases))
        if right not in careless:
            return cases
        place = secrets.randbelow(CASES)  # replace one machine and look again
        cases[place] = case_with(answers[place])


# ---------- Running it ----------

class World:
    """Two certificate authorities, a vendor, two machines, and the reference and the changed parts."""

    def __init__(self):
        self.ca, self.other_ca, self.vendor = Key(), Key(), Key()
        self.asked, self.another = Machine(self.ca), Machine(self.other_ca)
        self.reference = {part: f"{part}, reference version" for part in PARTS}
        self.new = {part: f"{part}, changed {secrets.token_hex(4)}" for part in PARTS}

    def contents(self, changed):
        return {part: self.new[part] if part in changed else self.reference[part] for part in PARTS}


def run_case(case, world=None):
    """Boot the machine, let the verifier check its quote, and ask the chip for the secret."""
    world = world or World()
    machine, state = world.asked if case["machine"] == "asked" else world.another, world.contents(case["changed"])
    # A program that is loaded after the boot is not measured, so it changes no register. There is nothing to do for it.
    today, yesterday = secrets.token_bytes(32), secrets.token_bytes(32)
    if case["quote"] == "old":  # recorded yesterday, when everything was still in the reference state
        quote = machine.quote(world.reference, case["quoted_pcrs"], yesterday)
    else:
        quote = machine.quote(state, case["quoted_pcrs"], today)
    log = boot_log(state if case["log"] == "own" else world.reference)
    failed = appraise(quote, log, world.ca.public, today, case["quoted_pcrs"], registers(boot_log(world.reference)))

    text = secrets.token_bytes(32)
    blob = world.asked.seal(text, world.contents(case["sealed_state"]), world.vendor.public)
    approval = None
    if case["approved_state"] is not None:
        approval = world.vendor.sign("approved state", composite(registers(boot_log(world.contents(case["approved_state"]))), ALL_PCRS))
    released, reason = machine.unseal(blob, state, world.vendor.public, approval)
    if released not in (None, text):
        raise RuntimeError("the chip released a wrong text")
    answer = answer_for(not failed, released is not None)
    return Outcome(answer, explain(case, failed, reason))


def explain(case, failed, reason):
    if not failed:
        quote = "The verifier accepted the quote."
        if case["changed"]:
            quote += " The changed parts were in registers that the quote did not cover."
    elif "anchor" in failed:
        quote = "The verifier rejected the quote: it came from a machine whose certificate it does not trust."
    elif "nonce" in failed:
        quote = "The verifier rejected the quote: it carried the nonce of yesterday."
    elif "log" in failed:
        quote = "The verifier rejected the quote: the reference log did not lead to the signed register values."
    else:
        quote = "The verifier rejected the quote: a register differed from its reference value."
    if reason == "chip":
        return quote + " The TPM did not release the secret: another chip had sealed it."
    if reason == "state":
        return quote + " The TPM did not release the secret: this state was neither the sealed one nor an approved one."
    return quote + (" The TPM released the secret: this was the state to which it had been sealed." if case["sealed_state"] == case["changed"]
                    else " The TPM released the secret: the vendor had approved this state.")


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()

    def run():
        world = World()
        return [run_case(case, world) for case in cases]

    return Game(RULES, Round({"pcr_of": PCR_OF, "cases": cases}, [f"machine {number}" for number in range(1, len(cases) + 1)], run))
