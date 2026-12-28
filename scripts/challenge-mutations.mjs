/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/what-gets-through.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every machine that was worked out by hand, with the real verifier and the sealing model";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by keeping the two judges apart, and never by sealing to the reference",
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "an old quote gets today's nonce", owner: byHand,
    before: "one.quote === 'old' ? world.yesterday : world.today",
    after: "world.today" },
  { name: "the secret is always sealed to the reference state", owner: byHand,
    before: "sealStages: stagesWith(one.sealed_state, world)",
    after: "sealStages: stagesWith([], world)" },
  { name: "the vendor approves whatever is running", owner: byHand,
    before: "approvedStages: stagesWith(one.approved_state, world)",
    after: "approvedStages: stagesWith(one.changed, world)" },
];
