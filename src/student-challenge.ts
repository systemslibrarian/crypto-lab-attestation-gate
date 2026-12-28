import starter from '../python/starters/what_gets_through.py?raw';
import solution from '../python/solutions/what_gets_through.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhatGetsThroughGame } from './challenge/what-gets-through';

export function mountAttestationGateChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel(panel, {
    lab: 'attestation-gate',
    level: 'Advanced',
    goal: 'Predict for eight machines whether the verifier accepts the quote and whether the TPM releases the sealed secret.',
    intro:
      'In the exhibits above, the verifier rejected changed machines, and the TPM kept its secret from them. The two do not always agree. One compares registers with reference values, and the other compares them with the state at sealing time. You write both rules. Then the lab boots every machine, checks its quote and asks its TPM for the secret.',
    rules:
      'Every game has 8 new machines. Each of the four answers is right for exactly two of them. There are 2,520 possible lists of answers and all are equally likely, so guessing wins about 1 game in 2,520. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'what-gets-through',
      label: 'Judge eight machines',
      description:
        'Some machines have changed boot parts, some send an old quote or a false event log, and some are not the machine that was asked. Each of them also tries to unseal the same kind of secret. Your program must say for every machine what gets through: the quote, the secret, both or neither.',
      inputHint:
        'Return a list of 8 texts, in the order of "cases": "both", "quote only", "secret only" or "neither".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "pcr_of", the register of each boot part, and "cases", a list of 8 machines. "machine" is "asked", or "another" for a machine of another fleet. "changed" lists the parts that differ from the reference version today. "loaded_after_boot" is True if an unknown program was loaded after the boot. "quoted_pcrs" lists the registers that the verifier asks for and that the quote covers. "quote" is "fresh", or "old" if it was recorded yesterday, when no part was changed. "log" is "own", or "reference" if the machine sends the log of an unchanged machine. "sealed_state" lists the parts that differed when the secret was sealed. "approved_state" is None or the list of the parts that may differ in a state that the vendor has signed. A changed part has the same new version everywhere in one game, so two states are equal when their lists are equal.',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about what a quote and a sealed secret depend on. It does not show that a machine is free of harmful programs, and it does not test the protection of a real TPM chip.',
      card: {
        construction:
          'Each boot part is measured into its register before it runs. The quote is a signature of the TPM over the nonce and one digest of the quoted registers. The event log is not signed, but it must lead to that digest. The secret is sealed to registers 0, 4, 8 and 9 together, whatever the quote covers.',
        game: 'The verifier trusts only the certificates of its own fleet. It accepts a quote with a valid signature, today’s nonce, a log that fits, and the reference value in every quoted register. The secret was sealed by the TPM of the machine that is asked, and a copy of the blob lies on the machine of the case. The TPM releases it in the sealed state or in the state that the vendor has approved.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'A machine gets a firmware update. After the update, a secret is sealed to its registers. The verifier still has the old reference values. Before you run anything, decide what happens to the quote and to the secret.',
        notes: [
          '"Gets through" does not mean "safe". A program that was loaded after the boot is not in any register.',
          'There is no real TPM in this page. The lab models one in software.',
          'In every game, each of the four texts is right for exactly two machines.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC9334', label: 'RFC 9334, the architecture of remote attestation' },
          { href: 'https://doi.org/10.1145/3460120.3484532', label: 'On the TOCTOU problem in remote attestation, 2021' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Two judges with two different rules',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The verifier needs three things: the right machine, today’s nonce, and no changed part in a quoted register. The log does not help a changed machine, because it must lead to the digest that the TPM signed. A change in a register that is not quoted goes unnoticed. The TPM uses none of this. It has no nonce, no reference values and no list of quoted registers. It compares all four registers with the state at sealing time, or with a state that the vendor has signed. So an updated machine can fail the quote and still get its secret, and an unchanged machine can pass the quote and lose its secret. A program loaded after the boot changes neither answer. A program that thinks "sealed" means "sealed to the reference state" is wrong in every game here.',
      createGame: () => createWhatGetsThroughGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 texts, for example <code>return ["both", "neither", "quote only", "secret only", "neither", "both", "secret only", "quote only"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to each machine which registers differ from the reference values.',
        'Decide about the quotes first, then about the secrets, and write down your eight answers.',
        'Finish the program, predict its success rate and then measure it.',
        'Find a machine whose quote is accepted although one of its parts was changed. Say what the verifier must do to notice it.',
        'A company updates the firmware of all its machines next week. Say what it must prepare so that the quotes are accepted and the secrets stay available.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
