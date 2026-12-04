import { ArrowDown, Link2, Loader2, ScanSearch, Shield, TriangleAlert } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { api, IS_REMOTE_API, type ModelInfo, type Prediction, type Variant } from './api';
import AttackLab from './components/AttackLab';
import Method from './components/Method';
import ModelStats from './components/ModelStats';
import BlurText from './components/reactbits/BlurText';
import ClickSpark from './components/reactbits/ClickSpark';
import Magnet from './components/reactbits/Magnet';
import ResultCard from './components/ResultCard';
import Specimen from './components/Specimen';
import TechniqueLoop from './components/TechniqueLoop';

export const GITHUB_URL = 'https://github.com/Alok-28/PhishGuard';

const SAFE_EXAMPLES = ['https://en.wikipedia.org/wiki/Phishing', 'https://github.com/Alok-28'];

const reducedMotion = typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

type ApiState = 'checking' | 'waking' | 'online' | 'offline';

// Free hosting puts the API to sleep when idle; waking it takes up to about a minute.
const WAKE_BUDGET_MS = 120_000;

export default function App() {
  const [url, setUrl] = useState('');
  const [variant, setVariant] = useState<Variant>('hardened');
  const [result, setResult] = useState<Prediction | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<ModelInfo | null>(null);
  const [apiState, setApiState] = useState<ApiState>('checking');
  const resultRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let cancelled = false;
    const started = Date.now();
    const slow = setTimeout(() => !cancelled && setApiState(s => (s === 'checking' ? 'waking' : s)), 2500);
    const connect = async () => {
      while (!cancelled) {
        try {
          const i = await api.modelInfo();
          if (cancelled) return;
          setInfo(i);
          setApiState('online');
          return;
        } catch {
          if (!IS_REMOTE_API || Date.now() - started > WAKE_BUDGET_MS) {
            if (!cancelled) setApiState('offline');
            return;
          }
          if (!cancelled) setApiState('waking');
          await new Promise(r => setTimeout(r, 4000));
        }
      }
    };
    connect();
    return () => {
      cancelled = true;
      clearTimeout(slow);
    };
  }, []);

  async function scan(target = url, v = variant) {
    const u = target.trim();
    if (!u) {
      inputRef.current?.focus();
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const r = await api.predict(u, v);
      setResult(r);
      setApiState('online');
      requestAnimationFrame(() => resultRef.current?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' }));
    } catch (e) {
      setError((e as Error).message || 'Could not reach the PhishGuard API.');
    } finally {
      setLoading(false);
    }
  }

  function scanExample(u: string) {
    setUrl(u);
    scan(u);
  }

  return (
    <>
      <a className="skip" href="#scan">Skip to the scanner</a>
      <nav className="nav">
        <div className="container nav-inner">
          <a href="#top" className="brand">
            <Shield size={18} aria-hidden strokeWidth={2.4} /> PhishGuard
          </a>
          <div className="nav-links">
            <a href="#lab">Attack lab</a>
            <a href="#performance">Results</a>
            <a href="#method">How it works</a>
            <a className="gh" href={GITHUB_URL} target="_blank" rel="noreferrer">
              <GithubMark /> Source
            </a>
          </div>
        </div>
      </nav>

      <header className="hero" id="top">
        <div className="hero-grid-bg" aria-hidden />
        <div className="container hero-grid">
          <div className="hero-copy">
            <h1>
              <BlurText
                text="Spot the forged character before you click."
                animateBy="words"
                delay={70}
                direction="bottom"
                trigger={reducedMotion ? 'hover' : 'load'}
                className="h1-text"
              />
            </h1>
            <p className="lede">
              PhishGuard reads a link one character at a time and flags typosquats, look-alike letters and brands hiding in
              subdomains. It never opens the page, so the verdict is instant and safe.
            </p>

            <form
              id="scan"
              className="console"
              onSubmit={e => {
                e.preventDefault();
                scan();
              }}
            >
              <label htmlFor="url-input" className="console-label">
                Paste a link to check
                <ApiBadge state={apiState} />
              </label>
              <div className="console-row">
                <div className="input-wrap">
                  <Link2 size={18} aria-hidden className="input-icon" />
                  <input
                    id="url-input"
                    ref={inputRef}
                    className="url-input"
                    value={url}
                    onChange={e => setUrl(e.target.value)}
                    placeholder="https://paypa1.com/login"
                    spellCheck={false}
                    autoComplete="off"
                    inputMode="url"
                  />
                </div>
                <ClickSpark className="spark-wrap" sparkColor={['#FF5A64', '#E6EBF2']} sparkCount={10} sparkRadius={24} disabled={reducedMotion}>
                  <button type="submit" className="btn-primary" disabled={loading}>
                    {loading ? <Loader2 size={18} className="spin" aria-hidden /> : <ScanSearch size={18} aria-hidden />}
                    {loading ? 'Scanning…' : 'Scan link'}
                  </button>
                </ClickSpark>
              </div>

              <div className="console-foot">
                <div className="segmented" role="radiogroup" aria-label="Model">
                  {(['hardened', 'baseline'] as Variant[]).map(v => (
                    <button
                      key={v}
                      type="button"
                      role="radio"
                      aria-checked={variant === v}
                      className={variant === v ? 'on' : ''}
                      onClick={() => {
                        setVariant(v);
                        if (result) scan(result.url, v);
                      }}
                    >
                      {v === 'hardened' ? 'Hardened model' : 'Baseline model'}
                    </button>
                  ))}
                </div>
                <div className="safe-examples">
                  Try a real one:
                  {SAFE_EXAMPLES.map(u => (
                    <button key={u} type="button" className="text-btn mono" onClick={() => scanExample(u)}>
                      {u.replace(/^https?:\/\/(www\.)?/, '')}
                    </button>
                  ))}
                </div>
              </div>
            </form>

            {error && (
              <div className="error" role="alert">
                <TriangleAlert size={16} aria-hidden />
                <span>
                  {error}
                  {apiState === 'waking' && ' The free server is waking up (up to a minute). Try again shortly.'}
                  {apiState === 'offline' &&
                    (IS_REMOTE_API
                      ? ' The API is not responding right now. Please try again in a minute.'
                      : ' Start the API with "uvicorn api.main:app" and try again.')}
                </span>
              </div>
            )}
          </div>

          <Specimen reducedMotion={reducedMotion} onScan={scanExample} />
        </div>

        <div className="container" ref={resultRef} style={{ scrollMarginTop: 84 }}>
          {result && <ResultCard result={result} />}
        </div>

        {!result && (
          <a href="#lab" className="scroll-cue">
            <ArrowDown size={14} aria-hidden /> See how attackers try to fool it
          </a>
        )}
      </header>

      <TechniqueLoop reducedMotion={reducedMotion} />
      <AttackLab />
      <ModelStats info={info} />
      <Method />

      <footer className="footer">
        <div className="container footer-grid">
          <div>
            <p className="footer-title">Built by Alok as an open-source research project.</p>
            <p className="muted">
              Verdicts are based on the URL text alone and can be wrong, so never rely on them as your only protection. Links
              you submit are scored in memory and never stored.
            </p>
          </div>
          <div className="footer-side">
            <Magnet padding={60} magnetStrength={4} disabled={reducedMotion}>
              <a className="btn-outline" href={GITHUB_URL} target="_blank" rel="noreferrer">
                <GithubMark /> Read the source
              </a>
            </Magnet>
            <ul className="credits">
              <li>Data from PhiUSIIL (UCI) and ealvaradob/phishing-dataset</li>
              <li>
                Interface effects from <a href="https://reactbits.dev" target="_blank" rel="noreferrer">React Bits</a>
              </li>
              <li>MIT licensed</li>
            </ul>
          </div>
        </div>
      </footer>
    </>
  );
}

function ApiBadge({ state }: { state: ApiState }) {
  const text =
    state === 'online' ? 'Models loaded' : state === 'offline' ? 'API offline' : state === 'waking' ? 'Waking server…' : 'Connecting';
  return (
    <span className={`api-badge ${state}`}>
      <i aria-hidden /> {text}
    </span>
  );
}

export function GithubMark() {
  return (
    <svg width="15" height="15" viewBox="0 0 16 16" fill="currentColor" aria-hidden>
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}
