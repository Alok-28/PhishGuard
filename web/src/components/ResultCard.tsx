import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Prediction } from '../api';
import ContributionChart from './ContributionChart';
import DecryptedText from './reactbits/DecryptedText';
import ElectricBorder from './reactbits/ElectricBorder';

const THREAT = '#FF5A64';
const SAFE = '#3FE0A8';

function pct(v: number | null | undefined) {
  return v === null || v === undefined ? 'n/a' : `${(v * 100).toFixed(1)}%`;
}

function Meter({ value, threshold, color, label }: { value: number; threshold: number; color: string; label: string }) {
  return (
    <div className="meter" role="meter" aria-label={label} aria-valuenow={Math.round(value * 100)} aria-valuemin={0} aria-valuemax={100}>
      <span style={{ width: `${Math.max(2, value * 100)}%`, background: color }} />
      <i className="tick" style={{ left: `${threshold * 100}%` }} title={`Decision threshold ${threshold}`} />
    </div>
  );
}

export default function ResultCard({ result }: { result: Prediction }) {
  const phishing = result.verdict === 'phishing';
  const color = phishing ? THREAT : SAFE;
  const Icon = phishing ? ShieldAlert : ShieldCheck;

  const body = (
    <div className={`result-card ${phishing ? 'is-threat' : 'is-safe'}`}>
      <div className="result-head">
        <div className="verdict">
          <Icon size={34} aria-hidden style={{ color }} />
          <div>
            <div className="verdict-word" style={{ color }}>
              <DecryptedText
                key={result.url + result.model_variant}
                text={phishing ? 'Looks like phishing' : 'Looks legitimate'}
                animateOn="view"
                sequential
                speed={30}
                characters="abcdefghijklmnopqrstuvwxyz"
              />
            </div>
            <div className="verdict-url mono">{result.url}</div>
          </div>
        </div>
        <div className="verdict-prob">
          <div className="prob-num" style={{ color }}>{pct(result.probability)}</div>
          <div className="muted small">chance of phishing</div>
          <Meter value={result.probability} threshold={result.threshold} color={color} label="Ensemble probability of phishing" />
        </div>
      </div>

      <div className="model-scores">
        <div>
          <div className="ms-row">
            <span>Random Forest</span>
            <b>{pct(result.scores.random_forest)}</b>
          </div>
          <Meter value={result.scores.random_forest} threshold={result.threshold} color="#8A97A8" label="Random Forest probability" />
        </div>
        <div>
          <div className="ms-row">
            <span>Character CNN</span>
            <b>{pct(result.scores.char_cnn)}</b>
          </div>
          <Meter value={result.scores.char_cnn ?? 0} threshold={result.threshold} color="#8A97A8" label="Character CNN probability" />
        </div>
      </div>

      <div className="result-body">
        <div>
          <h3>What moved the score</h3>
          {result.explanation.features.length ? (
            <ContributionChart items={result.explanation.features} />
          ) : (
            <p className="muted">No single feature stood out for this link.</p>
          )}
        </div>
        <div>
          <h3>Red flags</h3>
          <ul className="signals">
            {result.signals.length ? (
              result.signals.map(s => (
                <li key={s}>
                  <AlertTriangle size={16} color="#F5B83D" aria-hidden />
                  <span>{s}</span>
                </li>
              ))
            ) : (
              <li>
                <CheckCircle2 size={16} color={SAFE} aria-hidden />
                <span>None of the rule-based red flags fired.</span>
              </li>
            )}
          </ul>
          <p className="muted small fine">
            Scored by the {result.model_variant} model with a decision threshold of {result.threshold.toFixed(2)}. The verdict
            comes from the link text alone, so use your own judgement too.
          </p>
        </div>
      </div>
    </div>
  );

  return (
    <div className="result">
      {phishing ? (
        <ElectricBorder color={THREAT} borderRadius={20} speed={0.8} chaos={0.4}>
          {body}
        </ElectricBorder>
      ) : (
        body
      )}
    </div>
  );
}
