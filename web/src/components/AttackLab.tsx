import { CheckCircle2, Loader2, Swords, XCircle } from 'lucide-react';
import { useState } from 'react';
import { Bar, BarChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, ATTACK_LABELS, type AttackRow } from '../api';

const BASE = '#5B6B80';
const HARD = '#6FA8FF';

function Caught({ p, thr }: { p?: number; thr: number }) {
  if (p === undefined) return null;
  return p >= thr ? (
    <span className="tag caught"><CheckCircle2 size={12} aria-hidden /> caught</span>
  ) : (
    <span className="tag evaded"><XCircle size={12} aria-hidden /> evaded</span>
  );
}

export default function AttackLab() {
  const [url, setUrl] = useState('http://secure-login-update.xyz/account/verify.php?id=8812');
  const [rows, setRows] = useState<AttackRow[] | null>(null);
  const [thr, setThr] = useState(0.5);
  const [seed, setSeed] = useState(7);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(nextSeed = seed) {
    if (!url.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.attack(url.trim(), nextSeed);
      setRows(res.variants);
      setThr(res.threshold);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  const data = (rows ?? []).map(r => ({ ...r, label: ATTACK_LABELS[r.attack] ?? r.attack }));
  const evadedBase = data.filter(r => (r.baseline ?? 1) < thr).length;
  const evadedHard = data.filter(r => (r.hardened ?? 1) < thr).length;

  return (
    <section className="section" id="lab">
      <div className="container">
        <div className="section-head">
          <h2>Try to sneak a link past it</h2>
          <p>
            Give it a phishing link and PhishGuard rewrites it ten ways, the way a real attacker would. Then see which
            rewrites fool the <b className="c-base">baseline</b> model, trained on clean data, and which the{' '}
            <b className="c-hard">hardened</b> model, retrained on attacks like these, still catches.
          </p>
        </div>

        <div className="panel">
          <form
            className="lab-form"
            onSubmit={e => {
              e.preventDefault();
              run();
            }}
          >
            <input className="url-input boxed mono" value={url} onChange={e => setUrl(e.target.value)} aria-label="Phishing URL to attack" spellCheck={false} />
            <button className="btn-primary" type="submit" disabled={loading}>
              {loading ? <Loader2 size={16} className="spin" aria-hidden /> : <Swords size={16} aria-hidden />} {loading ? 'Attacking…' : 'Run attacks'}
            </button>
            {rows && (
              <button
                className="btn-outline"
                type="button"
                disabled={loading}
                onClick={() => {
                  const s = seed + 1;
                  setSeed(s);
                  run(s);
                }}
              >
                Try new rewrites
              </button>
            )}
          </form>
          {error && <div className="error" role="alert">{error}</div>}
          {!rows && !error && <p className="muted empty">Run the attacks to see each rewritten link and both models' scores.</p>}

          {rows && (
            <>
              <div className="lab-score">
                <div>
                  <span className="lab-num c-base">{data.length - evadedBase}<small>/{data.length}</small></span>
                  <span className="muted">caught by the baseline model</span>
                </div>
                <div>
                  <span className="lab-num c-hard">{data.length - evadedHard}<small>/{data.length}</small></span>
                  <span className="muted">caught by the hardened model</span>
                </div>
              </div>
              <div className="legend">
                <span><i style={{ background: BASE }} /> baseline</span>
                <span><i style={{ background: HARD }} /> hardened</span>
                <span><i className="dash" /> decision threshold</span>
              </div>
              <ResponsiveContainer width="100%" height={300}>
                <BarChart data={data} margin={{ top: 10, right: 8, bottom: 30, left: 0 }} barGap={2} barCategoryGap="22%">
                  <XAxis dataKey="label" tick={{ fill: '#8A97A8', fontSize: 11 }} interval={0} angle={-25} textAnchor="end" axisLine={false} tickLine={false} />
                  <YAxis domain={[0, 1]} tickFormatter={v => `${Math.round(v * 100)}%`} tick={{ fill: '#8A97A8', fontSize: 11 }} axisLine={false} tickLine={false} width={44} />
                  <ReferenceLine y={thr} stroke="#8A97A8" strokeDasharray="5 4" />
                  <Tooltip
                    cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const d = payload[0].payload as (typeof data)[number];
                      return (
                        <div className="chart-tooltip" style={{ maxWidth: 360 }}>
                          <div className="t">{d.label}</div>
                          <div className="mono small" style={{ wordBreak: 'break-all', marginBottom: 6 }}>{d.url}</div>
                          <div><i style={{ color: BASE }}>■</i> baseline {((d.baseline ?? 0) * 100).toFixed(1)}%</div>
                          <div><i style={{ color: HARD }}>■</i> hardened {((d.hardened ?? 0) * 100).toFixed(1)}%</div>
                        </div>
                      );
                    }}
                  />
                  <Bar dataKey="baseline" name="baseline" fill={BASE} radius={[4, 4, 0, 0]} maxBarSize={26} />
                  <Bar dataKey="hardened" name="hardened" fill={HARD} radius={[4, 4, 0, 0]} maxBarSize={26} />
                </BarChart>
              </ResponsiveContainer>

              <div className="table-wrap">
                <table className="attack-table">
                  <thead>
                    <tr>
                      <th>Attack</th>
                      <th>Rewritten URL</th>
                      <th>Baseline</th>
                      <th>Hardened</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.map(r => (
                      <tr key={r.attack}>
                        <td>{r.label}</td>
                        <td className="url">{r.url}</td>
                        <td className="num">{((r.baseline ?? 0) * 100).toFixed(0)}% <Caught p={r.baseline} thr={thr} /></td>
                        <td className="num">{((r.hardened ?? 0) * 100).toFixed(0)}% <Caught p={r.hardened} thr={thr} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
