/**
 * Challenge game: say whether the quote is accepted, and whether the secret is released.
 *
 * Every game has eight machines with edited boot parts, old quotes, forged event logs or a foreign
 * TPM. The student answers two questions for each. Then the lab boots every machine, lets its own
 * verifier appraise the quote, and runs its own sealed-storage model.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { FLEET_CA, OTHER_FLEET_CA, REFERENCE_LOG } from '../acts/scenarios';
import { labelledNonce, Machine } from '../acts/machine';
import { runSealing, SEAL_PARENT, SEALED_SECRET, withStage } from '../acts/sealing';
import { cloneStages, DEFAULT_STAGES, QUOTED_PCRS, referenceValues, type BootStage } from '../boot/stages';
import { buildEvidence } from '../rats/evidence';
import { verifyEvidence } from '../rats/verify';
import { TPM_ALG } from '../tpm/constants';
import { tpm2Load } from '../tpm/seal';
import { createScenarioGame, pick, randomBelow, shuffled, type Outcome, type ScenarioRules } from './scenario-game';

export const CASES = 8;
/** Each of the four answers is right for exactly two machines of a game. */
export const ANSWERS = ['both', 'quote only', 'secret only', 'neither'] as const;
export type Answer = (typeof ANSWERS)[number];

/** The parts of the boot that can change, in the order of the boot, and their registers. */
export const PARTS = ['firmware', 'bootloader', 'cmdline', 'kernel', 'initrd'] as const;
export type Part = (typeof PARTS)[number];
export const PCR_OF = Object.fromEntries(
  PARTS.map((part) => [part, DEFAULT_STAGES.find((stage) => stage.id === part)!.pcr])
) as Record<Part, number>;

export interface Case {
  readonly machine: 'asked' | 'another';
  /** The parts that differ from the reference image today. */
  readonly changed: readonly Part[];
  readonly loaded_after_boot: boolean;
  readonly quoted_pcrs: readonly number[];
  readonly quote: 'fresh' | 'old';
  readonly log: 'own' | 'reference';
  /** The parts that differed when the secret was sealed. */
  readonly sealed_state: readonly Part[];
  /** The state that the vendor has signed, if any. */
  readonly approved_state: readonly Part[] | null;
}

const SHAPE = '"both", "quote only", "secret only" or "neither".';
const SAY: Record<Answer, string> = {
  both: 'that the quote is accepted and the secret is released',
  'quote only': 'that the quote is accepted and the secret is not released',
  'secret only': 'that the quote is rejected and the secret is released',
  neither: 'that the quote is rejected and the secret is not released',
};

export const rules: ScenarioRules<Answer> = {
  exercise: 'what-gets-through',
  noun: 'machine',
  shape: SHAPE,
  read(item, place) {
    const answer = ANSWERS.find((one) => one === item);
    if (!answer) throw new Error(`Item ${place} of your list is not one of the four texts. ${SHAPE}`);
    return answer;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => SAY[prediction],
  toWire: (value) => value,
};

const answerFor = (quote: boolean, secret: boolean): Answer =>
  quote ? (secret ? 'both' : 'quote only') : secret ? 'secret only' : 'neither';
const same = (left: readonly Part[] | null, right: readonly Part[]): boolean => left !== null && left.join() === right.join();

export interface Reading {
  readonly right: Answer;
  readonly careless: {
    readonly everyChangeIsNoticed: Answer;
    readonly alwaysSealedToTheReference: Answer;
    readonly laterProgramsAreNoticed: Answer;
    readonly oldQuoteStopsTheSecret: Answer;
    readonly referenceLogHidesTheChange: Answer;
    readonly anyMachineWillDo: Answer;
  };
}

/** Think a case through on paper: the right answer, and six careless ones. */
export function readCase(one: Case): Reading {
  const { changed } = one;
  const asked = one.machine === 'asked';
  const fresh = one.quote === 'fresh';
  const seen = changed.some((part) => one.quoted_pcrs.includes(PCR_OF[part]));
  const quote = asked && fresh && !seen;
  const approved = same(one.approved_state, changed);
  const state = same(one.sealed_state, changed) || approved;
  const secret = asked && state;
  const quiet = !one.loaded_after_boot;
  return {
    right: answerFor(quote, secret),
    careless: {
      everyChangeIsNoticed: answerFor(asked && fresh && changed.length === 0, secret),
      alwaysSealedToTheReference: answerFor(quote, asked && (changed.length === 0 || approved)),
      laterProgramsAreNoticed: answerFor(quote && quiet, secret && quiet),
      oldQuoteStopsTheSecret: answerFor(quote, secret && fresh),
      referenceLogHidesTheChange: answerFor(asked && fresh && (!seen || one.log === 'reference'), secret),
      anyMachineWillDo: answerFor(fresh && !seen, state),
    },
  };
}

function randomCase(): Case {
  const someParts = (sizes: readonly number[]): Part[] => {
    const chosen = shuffled(PARTS).slice(0, pick(sizes));
    return PARTS.filter((part) => chosen.includes(part));
  };
  const changed = someParts([0, 1, 1, 2]);
  /** The same parts, or in half of the cases with one part more or less. */
  const near = (parts: readonly Part[]): Part[] => {
    if (randomBelow(2) === 1) return [...parts];
    const other = pick(PARTS);
    return PARTS.filter((part) => parts.includes(part) !== (part === other));
  };
  const old = randomBelow(5) === 0;
  const approved = near(changed);
  return {
    machine: randomBelow(7) === 0 ? 'another' : 'asked',
    changed,
    loaded_after_boot: randomBelow(3) === 0,
    quoted_pcrs: shuffled(QUOTED_PCRS).slice(randomBelow(3)).sort((a, b) => a - b),
    quote: old ? 'old' : 'fresh',
    log: old || randomBelow(3) === 0 ? 'reference' : 'own',
    sealed_state: randomBelow(3) > 0 ? near(changed) : [],
    approved_state: randomBelow(2) === 1 ? null : approved.length > 0 ? approved : someParts([1, 2]),
  };
}

/** Draw the answers first, then machines that have them and in which every careless rule is wrong. */
export function drawCases(): Case[] {
  const answers = shuffled([...ANSWERS, ...ANSWERS]);
  const caseWith = (answer: Answer): Case => {
    for (;;) {
      const one = randomCase();
      if (readCase(one).right === answer) return one;
    }
  };
  const cases = answers.map(caseWith);
  for (;;) {
    const reading = cases.map(readCase);
    const careless = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
    if (careless.every((rule) => reading.some((one) => one.careless[rule] !== one.right))) return cases;
    const place = randomBelow(CASES); // replace one machine and look again
    cases[place] = caseWith(answers[place]!);
  }
}

/* ---------- Running it ---------- */

const hex = (size: number): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(size)), (byte) => byte.toString(16).padStart(2, '0')).join('');

/** The same new versions, nonces and foreign chip for all eight machines of one game. */
export interface World {
  readonly versions: Readonly<Record<Part, string>>;
  readonly today: Uint8Array;
  readonly yesterday: Uint8Array;
  readonly foreignSeed: Uint8Array;
}

export function newWorld(): World {
  return {
    versions: Object.fromEntries(PARTS.map((part) => [part, `${part} / changed / ${hex(4)}`])) as Record<Part, string>,
    today: labelledNonce(hex(16)),
    yesterday: labelledNonce(hex(16)),
    foreignSeed: crypto.getRandomValues(new Uint8Array(32)),
  };
}

const stagesWith = (parts: readonly Part[], { versions }: World): BootStage[] =>
  parts.reduce((stages, part) => withStage(stages, part, versions[part]), cloneStages(DEFAULT_STAGES));

/** Boot the machine, take its quote, and let the lab's verifier appraise it. Returns the failed checks. */
function appraise(one: Case, world: World): string[] {
  const asked = one.machine === 'asked';
  // An old quote was recorded yesterday, when every part was still the reference version.
  const stages = stagesWith(one.quote === 'old' ? [] : one.changed, world);
  const machine = new Machine({
    serial: asked ? 'A7-3391' : 'K2-8804',
    stages,
    certificate: { issuer: asked ? FLEET_CA : OTHER_FLEET_CA, verifiedTpmRestricted: true, residency: 'credential-activation' },
  });
  const evidence = machine.attest(one.quote === 'old' ? world.yesterday : world.today, one.quoted_pcrs);
  // The event log is not signed, so a changed machine can send the reference log instead of its own.
  const sent = one.log === 'own'
    ? evidence
    : buildEvidence(evidence.quote, DEFAULT_STAGES, machine.identity, evidence.akPublicArea, evidence.akCertificate);
  const result = verifyEvidence(sent, {
    expectedNonce: world.today,
    referenceValues: referenceValues(DEFAULT_STAGES),
    referenceBankAlg: TPM_ALG.SHA256,
    trustedIssuers: [FLEET_CA],
    requiredPcrs: [...one.quoted_pcrs],
    checkAkCertification: true,
    checkMagic: true,
  }, REFERENCE_LOG);
  const failed = result.checks.filter((check) => check.state === 'fail').map((check) => check.id);
  if ((result.verdict === 'ATTESTED') !== (failed.length === 0)) throw new Error('The verdict and the checks do not agree. Run again.');
  return failed;
}

type Release = 'sealed state' | 'approved state' | 'other chip' | 'other state';

/** Ask the TPM for the secret: first with the sealed state, then with the approval of the vendor. */
function unseal(one: Case, world: World): Release {
  const config = {
    sealStages: stagesWith(one.sealed_state, world),
    runStages: stagesWith(one.changed, world),
    // A program that is loaded after the boot does not stop the TPM. It can read the released secret.
    postUnsealCompromise: one.loaded_after_boot,
  };
  const plain = runSealing(config);
  if (one.machine === 'another') {
    // The blob was sealed by the machine that was asked. Another TPM has another storage seed.
    const loaded = tpm2Load({ ...SEAL_PARENT, seedValue: world.foreignSeed }, plain.object.publicArea, plain.object.priv);
    if (!loaded.ok) return 'other chip';
  }
  if (plain.released === SEALED_SECRET) return 'sealed state';
  if (one.approved_state === null) return 'other state';
  const recovery = runSealing({
    ...config,
    route: 'recovery',
    approvedStages: stagesWith(one.approved_state, world),
    assertExpectedDigest: false,
  });
  return recovery.released === SEALED_SECRET ? 'approved state' : 'other state';
}

export function runCase(one: Case, world: World = newWorld()): Outcome<Answer> {
  const failed = appraise(one, world);
  const release = unseal(one, world);
  const accepted = failed.length === 0;
  const released = release === 'sealed state' || release === 'approved state';
  return {
    answer: answerFor(accepted, released),
    why: `${explainQuote(one, failed)} ${SECRET[release]}`,
    evidence: { quote_accepted: accepted, failed_checks: failed, secret_released: released },
  };
}

function explainQuote({ changed }: Case, failed: readonly string[]): string {
  if (failed.length === 0) {
    return changed.length > 0
      ? 'The verifier accepted the quote. The changed parts were in registers that the quote did not cover.'
      : 'The verifier accepted the quote.';
  }
  if (failed.includes('anchor')) return 'The verifier rejected the quote: it came from a machine whose certificate it does not trust.';
  if (failed.includes('nonce')) return 'The verifier rejected the quote: it carried the nonce of yesterday.';
  if (failed.includes('replay')) return 'The verifier rejected the quote: the reference log did not lead to the signed register values.';
  return 'The verifier rejected the quote: a register differed from its reference value.';
}

const SECRET: Record<Release, string> = {
  'sealed state': 'The TPM released the secret: this was the state to which it had been sealed.',
  'approved state': 'The TPM released the secret: the vendor had approved this state.',
  'other chip': 'The TPM did not release the secret: another chip had sealed it.',
  'other state': 'The TPM did not release the secret: this state was neither the sealed one nor an approved one.',
};

/** One fresh game for the browser Challenge. */
export function createWhatGetsThroughGame(cases: readonly Case[] = drawCases()): StudentGame<Answer[]> {
  return createScenarioGame(rules, {
    info: {
      pcr_of: { ...PCR_OF },
      cases: cases.map((one) => ({
        ...one,
        changed: [...one.changed],
        quoted_pcrs: [...one.quoted_pcrs],
        sealed_state: [...one.sealed_state],
        approved_state: one.approved_state && [...one.approved_state],
      })),
    },
    names: cases.map((_, place) => `machine ${place + 1}`),
    run: () => {
      const world = newWorld();
      return cases.map((one) => runCase(one, world));
    },
  });
}
