import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/machines.json';
import { ANSWERS, createWhatGetsThroughGame, drawCases, PCR_OF, readCase, runCase, type Answer, type Case } from './what-gets-through';

/** Machines with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases.map((one) => ({ why: one.why, case: one.case as Case, answer: one.answer as Answer }));

/** A student's program, written again here from the rules of the game. */
const judge = (one: Case, sealsToTheReference = false): Answer => {
  const today = one.changed.join('+');
  const covered = one.changed.filter((part) => one.quoted_pcrs.includes(PCR_OF[part]));
  const quote = one.machine === 'asked' && one.quote === 'fresh' && covered.length === 0;
  const sealed = sealsToTheReference ? '' : one.sealed_state.join('+');
  const secret = one.machine === 'asked' && (sealed === today || one.approved_state?.join('+') === today);
  if (quote) return secret ? 'both' : 'quote only';
  return secret ? 'secret only' : 'neither';
};

describe('What gets through Challenge', () => {
  it('reproduces every machine that was worked out by hand, with the real verifier and the sealing model', () => {
    expect(byHand).toHaveLength(10);
    for (const { why, case: one, answer } of byHand) {
      expect(runCase(one).answer, why).toBe(answer);
      expect(readCase(one).right, why).toBe(answer);
      expect(judge(one), why).toBe(answer);
    }
  });

  it('gives the program the machines and their registers, and nothing about the outcome', async () => {
    const cases = byHand.slice(0, 8).map((one) => one.case);
    expect(await createWhatGetsThroughGame(cases).oracles.info!(null)).toEqual({
      pcr_of: { firmware: 0, bootloader: 4, cmdline: 8, kernel: 9, initrd: 9 },
      cases,
    });
  });

  it('is won in fresh games by keeping the two judges apart, and never by sealing to the reference', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const cases = drawCases();
      const game = createWhatGetsThroughGame(cases);
      expect(await game.finish(game.parseResult(cases.map((one) => judge(one))))).toMatchObject({
        won: true,
        title: 'All 8 predictions are right',
      });
      const careless = createWhatGetsThroughGame(cases);
      const lost = await careless.finish(careless.parseResult(cases.map((one) => judge(one, true))));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the quote is (accepted|rejected) and the secret is (not )?released\. The verifier \1 the quote.*The TPM (did not release|released) the secret/);
    }
  });

  it('draws each answer for exactly two machines, and all six careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 4000; draw += 1) {
      const cases = drawCases();
      const readings = cases.map(readCase);
      const right = readings.map((one) => one.right);
      expect(cases.map((one) => judge(one))).toEqual(right);
      expect([...right].sort()).toEqual([...ANSWERS, ...ANSWERS].sort());
      const careless = Object.keys(readings[0]!.careless) as (keyof (typeof readings)[0]['careless'])[];
      expect(careless).toHaveLength(6);
      for (const rule of careless) expect(readings.map((one) => one.careless[rule]), rule).not.toEqual(right);
      lists.add(right.join());
    }
    // 4,000 fair draws from 2,520 lists show about 2,000 different ones.
    expect(lists.size).toBeGreaterThan(1880);
  });

  it('says what the verifier and the TPM did, and why', () => {
    const base: Case = {
      machine: 'asked', changed: [], loaded_after_boot: false, quoted_pcrs: [0, 4, 8, 9], quote: 'fresh', log: 'own', sealed_state: [], approved_state: null,
    };
    const why = (change: Partial<Case>): string => runCase({ ...base, ...change }).why;
    expect(why({})).toBe('The verifier accepted the quote. The TPM released the secret: this was the state to which it had been sealed.');
    expect(why({ changed: ['firmware'], quoted_pcrs: [4, 8, 9], approved_state: ['firmware'] })).toBe(
      'The verifier accepted the quote. The changed parts were in registers that the quote did not cover. The TPM released the secret: the vendor had approved this state.',
    );
    expect(why({ changed: ['kernel'] })).toBe(
      'The verifier rejected the quote: a register differed from its reference value. The TPM did not release the secret: this state was neither the sealed one nor an approved one.',
    );
    expect(why({ changed: ['kernel'], log: 'reference' })).toContain('the reference log did not lead to the signed register values.');
    expect(why({ quote: 'old', log: 'reference' })).toContain('it carried the nonce of yesterday. The TPM released the secret');
    expect(why({ machine: 'another' })).toBe(
      'The verifier rejected the quote: it came from a machine whose certificate it does not trust. The TPM did not release the secret: another chip had sealed it.',
    );
  });
});
