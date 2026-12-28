/**
 * The page: hero, the plain-language on-ramp, then <main>: the exhibit strip
 * (the tab list), eight tabbed acts and the Challenge, the honest-scoping card and the
 * failure-code reference. Further reading, Related demos and the scripture
 * footer are static in `index.html`, inside `#app`; this shell is placed in
 * front of them.
 *
 * The acts' panels render lazily on first activation and are `hidden` until then, which
 * is what a reader actually gets. The tablist uses roving `tabindex` with
 * Home/End/Arrow support, and every panel is labelled by its own tab.
 */

import { FAILURE_CODES, FAILURE_TABLE } from '../rats/failures';
import { QUOTED_PCRS, RUNTIME_MEASUREMENT_PCR } from '../boot/stages';
import { card, disclosure, el } from './dom';
import { callout } from './parts';
import { renderBootPanel } from './panels/boot';
import { renderQuotePanel } from './panels/quote';
import { renderMagicPanel } from './panels/magic';
import { renderBreakPanel } from './panels/breakit';
import { renderTimeOfUsePanel } from './panels/timeofuse';
import { renderSignaturePanel } from './panels/signature';
import { renderDaaPanel } from './panels/daa';
import { renderSealedPanel } from './panels/sealed';
import { mountAttestationGateChallenge } from '../student-challenge';

interface Tab {
  id: string;
  label: string;
  render: (root: HTMLElement) => void;
}

const TABS: Tab[] = [
  { id: 'boot', label: 'Measured Boot', render: renderBootPanel },
  { id: 'quote', label: 'Quote & Verify', render: renderQuotePanel },
  { id: 'magic', label: 'The Magic Value', render: renderMagicPanel },
  { id: 'break', label: 'Break It', render: renderBreakPanel },
  { id: 'time', label: 'Time of Use', render: renderTimeOfUsePanel },
  { id: 'signature', label: 'Whose Signature', render: renderSignaturePanel },
  { id: 'daa', label: 'Anonymous Membership', render: renderDaaPanel },
  { id: 'sealed', label: 'Sealed Storage', render: renderSealedPanel },
  // Not lazy: `mount` fills this panel, because its callout stands under the hero on arrival.
  { id: 'challenge', label: 'Challenge', render: () => {} },
];

export function mount(root: HTMLElement): void {
  // In front of Further reading, Related demos and the footer, which index.html already holds.
  root.prepend(hero(), intro(), tabs());

  // The callout, #challenge and shared programs open the Challenge's own tab.
  const challenge = el('section', { id: 'challenge' });
  root.querySelector('#panel-challenge')!.append(challenge);
  mountAttestationGateChallenge(challenge, () => root.querySelector<HTMLElement>('#tab-challenge')!.click());
}

function hero(): HTMLElement {
  return el('header', { class: 'cl-hero' }, [
    el('div', { class: 'cl-hero-main' }, [
      el('h1', { class: 'cl-hero-title' }, ['Attestation Gate']),
      el('p', { class: 'cl-hero-sub' }, [
        'Remote attestation · RFC 9334 · TPM 2.0 Quote · Direct Anonymous Attestation',
      ]),
      el('p', { class: 'cl-hero-desc' }, [
        'Extends a real measured boot into PCRs, signs a byte-exact TPMS_ATTEST over them, and ' +
          'appraises that quote against reference values — including the run where every check ' +
          'passes honestly and the machine is owned anyway. Then it replaces the stable AK name ' +
          'with a computed issuer-membership proof and shows exactly where linkability returns.',
      ]),
    ]),
    el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
      el('span', { class: 'cl-hero-why-label' }, ['WHY IT MATTERS']),
      el('p', { class: 'cl-hero-why-text' }, [
        'Cloud providers, enterprise networks and confidential-computing platforms all gate access ' +
          'on remote attestation: prove your machine booted what it was supposed to, or stay off. ' +
          'A boot quote is strong evidence about the past and weak evidence about the present, and ' +
          'the distance between those two sentences is where real compromises live.',
      ]),
    ]),
  ]);
}

function intro(): HTMLElement {
  return card('What is remote attestation?', [
    el('p', { class: 'card-lede' }, [
      'Suppose you want to let a machine onto your network only if it booted software you trust. ' +
        'You cannot just ask it — a compromised machine will say whatever you want to hear. So ' +
        'instead you ask a small, separate chip on its motherboard, which recorded what got ' +
        'loaded while the machine was starting up and will sign a statement about that record ' +
        'with a key it never releases.',
    ]),
    el('p', { class: 'card-lede' }, [
      'That signed statement is a quote, the chip is a TPM, and the whole arrangement — who ' +
        'produces evidence, who appraises it, who acts on the result — is standardised by the ' +
        'IETF as RATS, RFC 9334. This exhibit builds all of it: real hashes, real signatures, ' +
        'real byte layouts, and a verifier you can watch reject things.',
    ]),
    el('p', { class: 'card-lede' }, [
      'Start at Measured Boot to see how the record accumulates. Time of Use is the act the rest ' +
        'of the exhibit is built to set up, and Sealed Storage reaches the same limit from the ' +
        'other direction — the TPM enforcing a measured state locally rather than reporting it.',
    ]),
  ]);
}

function scoping(): HTMLElement {
  return card(
    'What is real here, and what this does not prove',
    [
      el('p', { class: 'card-lede' }, [
        'Not production cryptography. This is a teaching demo that runs entirely in your browser ' +
          'with no backend, no network calls and no persistence. There is no TPM anywhere near ' +
          'it — a TPM is a piece of hardware, and this page models one in software.',
      ]),
      disclosure('What is real', [
        el(
          'ul',
          { role: 'list' },
          [
            'SHA-256 and HMAC-SHA-256, hand-rolled here and checked against the FIPS 180-4 and ' +
              'RFC 4231 vectors.',
            'The TPMS_ATTEST byte layout, hand-rolled from TPM 2.0 Part 2. It round-trips a real ' +
              'captured tpm2_quote blob byte for byte, and recomputes that quote’s composite ' +
              'digest from its published PCR values.',
            'ECDSA on NIST P-256, via @noble/curves, pinned to the RFC 6979 test vectors.',
            'The restricted-signing rule, transcribed from the TPM reference implementation, ' +
              'including the NULL validation ticket and the TPM_RC_TICKET response code.',
            'Credential activation: real ECDH, real KDFa and KDFe, real AES-128-CFB (checked ' +
              'against NIST SP 800-38A), real HMAC.',
            'Deterministic CBOR per RFC 8949, EAT claims per RFC 9711, measured components per ' +
              'RFC 10013 — checked against the base64url strings the RFC itself prints.',
            'The no-application-attribute CDL Pi_DAA+ equations over a Type-3 BLS12-381 pairing: ' +
              'Setup, Join proof, BBS+ credential, randomized Sign/Verify, basename Link, and the ' +
              'construction’s private-key rogue-list check.',
            'The enhanced-authorization arithmetic: TPM2_PolicyPCR, TPM2_PolicyOR, ' +
              'TPM2_PolicyCommandCode and TPM2_PolicyAuthorize, transcribed from the reference ' +
              'implementation’s own hashing order, with the two-hash PolicyUpdate pinned to the ' +
              'published TCG EK Credential Profile authPolicy constant.',
            'The sealed-object format: a TPM_ALG_KEYEDHASH TPMT_PUBLIC, unique = H(obfuscate || ' +
              'secret), and a private blob built by KDFa over the parent seed, AES-128-CFB and an ' +
              'outer HMAC over symIv ‖ encSensitive ‖ Name.',
          ].map((t) => el('li', { role: 'listitem' }, [t]))
        ),
      ]),
      disclosure('What is modelled rather than real', [
        el(
          'ul',
          { role: 'list' },
          [
            'The TPM itself. There is no hardware boundary here, so the protections that come ' +
              'from a key physically never leaving a chip are described, not enforced.',
            'Signatures are RFC 6979 deterministic so that every hex string on this page is ' +
              'reproducible. A real TPM draws its per-signature nonce from its own RNG. ' +
              'Verification is identical either way.',
            'Keys are derived from labels by rejection sampling rather than from a TPM seed.',
            'The validation ticket is modelled as the fact of its issuance. A real ticket is an ' +
              'HMAC under a hierarchy proof value that never leaves the TPM, which is what makes ' +
              'it unforgeable off-chip.',
            'The EAT is not wrapped in a COSE_Sign1. It is bound to the TPM’s signature by two ' +
              'equalities the verifier recomputes, and the page says so where it shows the token.',
            'X.509 certificates are modelled as their assertions — issuer, subject key, subject ' +
              'Name, and the two TCG policy assertions — rather than encoded and chain-verified.',
            'The failure code names are this lab’s own vocabulary. There is no standard registry, ' +
              'and every code below carries what real implementations actually call it.',
            'The DAA platform secret and issuer are software fixtures. BLS12-381 is an algebraic ' +
              'instantiation, not a TPM/ISO ECDAA profile; no TPM command or hardware boundary is ' +
              'present, and the JavaScript arithmetic is not side-channel hardened.',
            'The sealed-storage act’s storage parent. Its seedValue is a value in this page’s ' +
              'memory; in hardware it never leaves the chip, and that is what makes an integrity ' +
              'failure mean anything. One case hands it to an attacker deliberately and shows ' +
              'the fixedTPM parent shortcut accepting an authenticated replacement blob.',
            'No command buffer, session HMAC, parameter encryption or transport is built, so the ' +
              'policy act is not wire interoperable even where its structures are byte-exact. It ' +
              'models no secure boot, no rollback prevention, no anti-hammering and no authValue.',
          ].map((t) => el('li', { role: 'listitem' }, [t]))
        ),
      ]),
      callout('What this exhibit does NOT prove', [
        el('p', {}, [
          el('strong', {}, ['NEG-1. ']),
          'A static measured-boot quote proves the measurements those PCRs represent at the time ' +
            'they were taken. It does not continuously prove current runtime state. That is a ' +
            `statement about a static quote over PCRs ${QUOTED_PCRS.join(', ')} — not about ` +
            'attestation in general. Runtime measurement architectures exist; Linux IMA extends ' +
            `PCR ${RUNTIME_MEASUREMENT_PCR} for the lifetime of the system, and this exhibit does ` +
            'not quote it. The Time of Use tab is the evidence fixture.',
        ]),
        el('p', {}, [
          el('strong', {}, ['THREAT-1. ']),
          'The verifier’s trust anchors are an assumption, not a result. Evidence itself never ' +
            'establishes them, and no amount of appraisal can check them. The last fixture ' +
            'in the Whose Signature tab verifies completely clean under a hostile anchor.',
        ]),
      ]),
    ],
    'card-scope'
  );
}

function tabs(): HTMLElement {
  // The exhibit strip: the tab list, one numbered cell per exhibit.
  const tablist = el('div', { class: 'exhibit-strip', role: 'tablist', 'aria-label': 'Exhibits' });
  const panels: HTMLElement[] = [];
  const buttons: HTMLButtonElement[] = [];
  const rendered = new Set<string>();

  TABS.forEach((tab, i) => {
    const btn = el(
      'button',
      {
        type: 'button',
        class: 'tab-btn exhibit-strip-item',
        role: 'tab',
        id: `tab-${tab.id}`,
        'aria-controls': `panel-${tab.id}`,
        'aria-selected': String(i === 0),
        tabindex: i === 0 ? '0' : '-1',
      },
      [
        el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true' }, [String(i + 1).padStart(2, '0')]),
        ` ${tab.label}`,
      ]
    ) as HTMLButtonElement;
    const panel = el('div', {
      class: 'panel',
      role: 'tabpanel',
      id: `panel-${tab.id}`,
      'aria-labelledby': `tab-${tab.id}`,
      tabindex: '0',
    });
    if (i !== 0) panel.hidden = true;
    btn.addEventListener('click', () => {
      select(i);
      // A click also brings the panel's top to just under the sticky top bar (its scroll-margin-top).
      panels[i].scrollIntoView({ block: 'start' });
    });
    buttons.push(btn);
    panels.push(panel);
    tablist.appendChild(btn);
  });

  function select(index: number): void {
    TABS.forEach((tab, i) => {
      const active = i === index;
      buttons[i].setAttribute('aria-selected', String(active));
      buttons[i].setAttribute('tabindex', active ? '0' : '-1');
      buttons[i].classList.toggle('active', active);
      panels[i].hidden = !active;
      if (active && !rendered.has(tab.id)) {
        rendered.add(tab.id);
        tab.render(panels[i]);
      }
    });
    buttons[index].focus();
  }

  tablist.addEventListener('keydown', (event) => {
    const key = (event as KeyboardEvent).key;
    const current = buttons.findIndex((b) => b.getAttribute('aria-selected') === 'true');
    let next = current;
    if (key === 'ArrowRight') next = (current + 1) % buttons.length;
    else if (key === 'ArrowLeft') next = (current - 1 + buttons.length) % buttons.length;
    else if (key === 'Home') next = 0;
    else if (key === 'End') next = buttons.length - 1;
    else return;
    event.preventDefault();
    select(next);
  });

  buttons[0].classList.add('active');
  TABS[0].render(panels[0]);
  rendered.add(TABS[0].id);

  // The scope note and the failure-code reference belong to the exhibits, so they end <main>.
  return el('main', {}, [tablist, ...panels, scoping(), failureReference()]);
}

function failureReference(): HTMLElement {
  return card('Every failure code this verifier can report', [
    el('p', { class: 'card-lede' }, [
      'These names are this lab’s own. There is no standard registry of attestation failure ' +
        'codes; real implementations return raw TPM response codes or free-text validation ' +
        'errors. The right-hand column is what the field actually says.',
    ]),
    el(
      'div',
      { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Failure codes' },
      [
        el('table', {}, [
          el('thead', {}, [
            el('tr', {}, [
              el('th', { scope: 'col' }, ['Code']),
              el('th', { scope: 'col' }, ['What the verifier found']),
              el('th', { scope: 'col' }, ['In the field']),
            ]),
          ]),
          el(
            'tbody',
            {},
            FAILURE_CODES.map((code) =>
              el('tr', {}, [
                el('td', {}, [el('code', {}, [code])]),
                el('td', {}, [FAILURE_TABLE[code].meaning]),
                el('td', {}, [FAILURE_TABLE[code].realWorld]),
              ])
            )
          ),
        ]),
      ]
    ),
  ]);
}
