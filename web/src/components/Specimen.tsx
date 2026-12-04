import { ChevronLeft, ChevronRight, ScanSearch } from 'lucide-react';
import { useEffect, useState } from 'react';
import DecryptedText from './reactbits/DecryptedText';
import Radar from './reactbits/Radar';

/**
 * Hero "specimen": cycles through real look-alike URLs and points at the exact
 * characters that give each one away. Annotations are hand-written for these
 * examples; the live verdict comes from the API when a specimen is scanned.
 */
export interface SpecimenItem {
  technique: string;
  url: string;
  /** [start, end) of the forged span inside `display` */
  forged: [number, number];
  display: string;
  note: string;
  genuine: string;
}

export const SPECIMENS: SpecimenItem[] = [
  {
    technique: 'Typosquat',
    url: 'https://www.paypa1.com/signin',
    display: 'paypa1.com/signin',
    forged: [5, 6],
    note: 'The digit 1 is standing in for a lowercase l.',
    genuine: 'paypal.com',
  },
  {
    technique: 'Homoglyph',
    url: 'https://www.аpple.com/account',
    display: 'аpple.com/account',
    forged: [0, 1],
    note: 'That first letter is Cyrillic а (U+0430). It renders identically to the Latin a.',
    genuine: 'apple.com',
  },
  {
    technique: 'Brand in subdomain',
    url: 'http://wellsfargo.com.secure-verify.xyz/login',
    display: 'wellsfargo.com.secure-verify.xyz',
    forged: [15, 32],
    note: 'The site you would actually reach is secure-verify.xyz. Wells Fargo is only a subdomain.',
    genuine: 'wellsfargo.com',
  },
  {
    technique: 'Combosquat',
    url: 'https://amazon-account-verify.com/update',
    display: 'amazon-account-verify.com',
    forged: [6, 21],
    note: 'Amazon never adds words to its domain. The extra hyphenated bait makes it a different site.',
    genuine: 'amazon.com',
  },
];

const SCRAMBLE = 'abcdefghijklmnopqrstuvwxyz0123456789-./';

export default function Specimen({ reducedMotion, onScan }: { reducedMotion: boolean; onScan: (url: string) => void }) {
  const [i, setI] = useState(0);
  const [paused, setPaused] = useState(false);
  const s = SPECIMENS[i];

  useEffect(() => {
    if (reducedMotion || paused) return;
    const t = window.setTimeout(() => setI(n => (n + 1) % SPECIMENS.length), 6500);
    return () => window.clearTimeout(t);
  }, [i, paused, reducedMotion]);

  const go = (d: number) => setI(n => (n + d + SPECIMENS.length) % SPECIMENS.length);
  const before = s.display.slice(0, s.forged[0]);
  const forged = s.display.slice(s.forged[0], s.forged[1]);
  const after = s.display.slice(s.forged[1]);
  const anim = { animateOn: 'view' as const, sequential: true, speed: 28, characters: SCRAMBLE, revealDirection: 'start' as const };

  return (
    <figure
      className="specimen"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      aria-roledescription="carousel"
      aria-label="Examples of look-alike URLs"
    >
      <div className="specimen-radar" aria-hidden>
        <Radar color="#FF5A64" backgroundColor="#0D121A" paused={reducedMotion} mouseInteraction={false} ringCount={5} targets={3} />
      </div>

      <div className="specimen-top">
        <span className="specimen-tech">{s.technique}</span>
        <span className="specimen-count">
          {i + 1} of {SPECIMENS.length}
        </span>
      </div>

      <div className="specimen-url" key={s.url} aria-live="polite">
        <span className="sr-only">{s.display}</span>
        <span aria-hidden>
          {before && <DecryptedText text={before} {...anim} />}
          <mark className="forged">
            <DecryptedText text={forged} {...anim} />
          </mark>
          {after && <DecryptedText text={after} {...anim} />}
        </span>
      </div>

      <figcaption className="specimen-note">
        <p>{s.note}</p>
        <p className="genuine">
          The real one: <span className="mono">{s.genuine}</span>
        </p>
      </figcaption>

      <div className="specimen-actions">
        <button type="button" className="btn-ghost" onClick={() => onScan(s.url)}>
          <ScanSearch size={16} aria-hidden /> Scan this URL
        </button>
        <div className="specimen-nav">
          <button type="button" className="icon-btn" onClick={() => go(-1)} aria-label="Previous example">
            <ChevronLeft size={16} />
          </button>
          {SPECIMENS.map((sp, n) => (
            <button
              key={sp.url}
              type="button"
              className={`dot-btn${n === i ? ' on' : ''}`}
              onClick={() => setI(n)}
              aria-label={`Show ${sp.technique} example`}
              aria-current={n === i}
            />
          ))}
          <button type="button" className="icon-btn" onClick={() => go(1)} aria-label="Next example">
            <ChevronRight size={16} />
          </button>
        </div>
      </div>
    </figure>
  );
}
