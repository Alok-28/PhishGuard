import { ChevronRight } from 'lucide-react';
import SpotlightCard from './reactbits/SpotlightCard';

interface Node {
  title: string;
  body: string;
  tone?: 'in' | 'out';
}

// The inference pipeline is a real sequence, so it is laid out left to right.
const COLUMNS: Node[][] = [
  [{ title: 'The link', body: 'Only the text of the URL. The page is never fetched.', tone: 'in' }],
  [
    { title: '31 lexical features', body: 'Length, entropy, punycode, bait words, edit distance to known brands and a homoglyph skeleton.' },
    { title: 'Raw characters', body: 'Every character, encoded as-is, so look-alike letters stay visible to the model.' },
  ],
  [
    { title: 'Random Forest', body: 'Reads the features. Fast, and every decision can be traced back through its trees.' },
    { title: 'Character CNN', body: 'Reads the raw string. Catches patterns no hand-written feature describes. Trained on a T4 GPU.' },
  ],
  [{ title: 'Verdict and reasons', body: 'The two probabilities are averaged, then the forest explains which features moved the score.', tone: 'out' }],
];

export default function Method() {
  return (
    <section className="section" id="method">
      <div className="container">
        <div className="section-head">
          <h2>How a link becomes a verdict</h2>
          <p>Two models read the same link in different ways, so each covers the other's blind spots.</p>
        </div>

        <ol className="pipeline">
          {COLUMNS.map((col, ci) => (
            <li key={ci} className="pipe-col">
              <div className="pipe-stack">
                {col.map(n => (
                  <SpotlightCard key={n.title} className={`pipe-node ${n.tone ?? ''}`} spotlightColor="rgba(230, 235, 242, 0.07)">
                    <h3>{n.title}</h3>
                    <p>{n.body}</p>
                  </SpotlightCard>
                ))}
              </div>
              {ci < COLUMNS.length - 1 && <ChevronRight className="pipe-arrow" size={20} aria-hidden />}
            </li>
          ))}
        </ol>

        <div className="method-notes">
          <div>
            <h3>Hardened against its own attacks</h3>
            <p>
              An attack generator rewrites phishing links with homoglyphs, typosquats, combosquats and subdomain tricks. Both
              models are retrained on those rewrites, then tested on attacks impersonating brands that were held out of
              retraining entirely.
            </p>
          </div>
          <div>
            <h3>Explained, not just scored</h3>
            <p>
              Each Random Forest decision is decomposed along its tree paths, so you see exactly which features pushed a link
              towards phishing, along with plain-language red flags anyone can read.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
