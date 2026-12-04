import LogoLoop, { type LogoItem } from './reactbits/LogoLoop';

// The evasion techniques PhishGuard's attack generator uses, each with a sample of what it produces.
const TECHNIQUES: [string, string][] = [
  ['Homoglyph', 'pаypal.com'],
  ['Typosquat', 'paypa1.com'],
  ['Combosquat', 'paypal-secure-login.com'],
  ['Brand in subdomain', 'paypal.com.verify-id.net'],
  ['Keyword obfuscation', '/l0gin-upd4te'],
  ['HTTPS upgrade', 'https://verify-paypal.xyz'],
  ['Path shortening', 'verify-pp.net/a'],
  ['Benign mimicry', '/blog/help/account'],
  ['Chained attack', 'pаypa1-login.com.secure.io'],
];

export default function TechniqueLoop({ reducedMotion }: { reducedMotion: boolean }) {
  const items: LogoItem[] = TECHNIQUES.map(([name, sample]) => ({
    node: (
      <span className="tech-item">
        <span className="tech-name">{name}</span>
        <span className="tech-sample">{sample}</span>
      </span>
    ),
    ariaLabel: `${name}, for example ${sample}`,
  }));

  return (
    <section className="techniques" aria-label="Evasion techniques PhishGuard is trained against">
      <p className="container techniques-intro">Nine ways attackers disguise a link. PhishGuard is trained against all of them.</p>
      <LogoLoop
        logos={items}
        speed={reducedMotion ? 0 : 40}
        gap={56}
        logoHeight={28}
        pauseOnHover
        fadeOut
        fadeOutColor="#070A0F"
        ariaLabel="Evasion techniques"
      />
    </section>
  );
}
