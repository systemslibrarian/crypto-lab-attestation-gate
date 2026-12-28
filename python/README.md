# Attestation Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-attestation-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/what_gets_through.py` and read it. It prints the facts about eight machines.
2. Run it. It says that nothing gets through, so it wins no games yet.

   ```sh
   python3 run_game.py starters/what_gets_through.py
   ```

3. Write the two rules, one for the quote and one for the secret.

On Windows, type `py` instead of `python3`.

## The exercise

While a machine starts, every part of the boot is measured before it runs: its hash goes into a register of
the TPM, called a PCR. Later two things depend on these registers. A verifier asks for a quote, a signed
statement about some of the registers. And the TPM releases a sealed secret only in the right state.

`scenario.info()` returns a dictionary with two entries. `pcr_of` says into which register each part is
measured:

| Part | Register |
| --- | --- |
| `firmware` | 0 |
| `bootloader` | 4 |
| `cmdline` (the command line of the kernel) | 8 |
| `kernel` and `initrd` | 9 |

`cases` is a list of eight machines. Each is a dictionary:

| Name | Value |
| --- | --- |
| `machine` | `"asked"`, the machine that the verifier knows, or `"another"`, a machine of another fleet with its own TPM and its own certificate |
| `changed` | the parts that differ from the reference version today |
| `loaded_after_boot` | `True` if an unknown program was loaded after the boot was finished |
| `quoted_pcrs` | the registers that the verifier asks for and that the quote covers |
| `quote` | `"fresh"`, made today for today's nonce, or `"old"`, recorded yesterday when no part was changed |
| `log` | the list of measurements sent with the quote: the machine's `"own"` log, or the `"reference"` log of an unchanged machine. The log is not signed |
| `sealed_state` | the parts that differed from the reference version when the secret was sealed |
| `approved_state` | `None`, or a state that the vendor has signed: the parts that may differ in it |

A changed part always has the same new version within one game. So two states are equal when their lists
are equal.

The verifier accepts a quote when all these things are true: the certificate is one that it trusts, the
signature is valid, the nonce is today's, the log leads to the signed register values, and every quoted
register has its reference value.

The secret was sealed by the machine that is asked, to all four registers, 0, 4, 8 and 9. The sealed blob was
then copied to the machine of the case. The TPM releases the secret when the blob is its own and when the
state today is the sealed state or the state that the vendor has approved.

Define `predict(scenario)`. It must return a list of eight texts in the order of `cases`:

- `"both"`: the verifier accepts the quote, and the TPM releases the secret.
- `"quote only"`: only the quote gets through.
- `"secret only"`: only the secret is released.
- `"neither"`: nothing gets through.

You win a game when all eight answers are right. In every game each of the four texts is right for two
machines. Guessing wins about 1 game in 2,520. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The machines start only after your answer is in. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## Two differences from the page

- The page signs quotes with ECDSA. The Python standard library has no signatures, so this kit has a small
  Schnorr signature. It also verifies only for the signed message and the right key.
- The page builds the sealed blob and the policy in the byte formats of TPM 2.0, with AES. This kit seals with
  HMAC-SHA-256 under a secret of the chip.

There is no real TPM in either of them. The registers, the extend rule, the checks of the verifier and the
right answers are the same.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the machines, the verifier and the sealing.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real machines or secrets.
Real systems should use a maintained and reviewed library.
