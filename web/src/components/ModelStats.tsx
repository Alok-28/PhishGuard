import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ATTACK_LABELS, type ModelInfo } from '../api';
import { useIsPhone } from '../useMedia';
import CountUp from './reactbits/CountUp';

const BASE = '#5B6B80';
const HARD = '#6FA8FF';

const ROWS: [string, string][] = [
  ['rf_baseline', 'Random Forest'],
  ['cnn_baseline', 'Char-CNN'],
  ['ensemble_baseline', 'Ensemble'],
  ['rf_hardened', 'Random Forest (hardened)'],
  ['cnn_hardened', 'Char-CNN (hardened)'],
  ['ensemble_hardened', 'Ensemble (hardened)'],
];

function Stat({ label, value, suffix = '%', decimals = 1, detail, accent }: { label: string; value: number; suffix?: string; decimals?: number; detail: string; accent?: boolean }) {
  return (
    <div className={`stat${accent ? ' accent' : ''}`}>
      <div className="v">
        <CountUp to={value} decimals={decimals} duration={1.6} suffix={suffix} separator="," />
      </div>
      <div className="k">{label}</div>
      <div className="d">{detail}</div>
    </div>
  );
}

export default function ModelStats({ info }: { info: ModelInfo | null }) {
  const clean = info?.metrics.clean;
  const adv = info?.metrics.adversarial;
  const phone = useIsPhone();

  return (
    <section className="section" id="performance">
      <div className="container">
        <div className="section-head">
          <h2>The numbers, straight from the models</h2>
          <p>
            Read live from the trained models' metadata. The attack results use links that impersonate brands the hardened
            model never saw during retraining, so they measure generalisation, not memory.
          </p>
        </div>

        {!info && <p className="muted empty">Model metrics appear here once the API is running.</p>}
        {info && (!clean || !adv) && <p className="muted">These models were exported without evaluation metrics.</p>}

        {clean && adv && (
          <>
            <div className="stat-strip">
              <Stat label="Accuracy on the clean test set" value={clean.ensemble_hardened.accuracy * 100} detail="Hardened ensemble" />
              <Stat label="ROC-AUC" value={clean.ensemble_hardened.roc_auc} suffix="" decimals={3} detail="Hardened ensemble" />
              <Stat label="Attacks caught before hardening" value={adv.ensemble_baseline.overall * 100} detail="Unseen brands" />
              <Stat label="Attacks caught after hardening" value={adv.ensemble_hardened.overall * 100} detail="Unseen brands" accent />
            </div>

            <div className="split">
              <div className="panel">
                <h3>Detection rate by attack</h3>
                <div className="legend">
                  <span><i style={{ background: BASE }} /> baseline</span>
                  <span><i style={{ background: HARD }} /> hardened</span>
                </div>
                <PerAttack adv={adv} phone={phone} />
              </div>

              <div className="panel">
                <h3>Clean test set</h3>
                <div className="table-wrap">
                  <table className="metrics-table">
                    <thead>
                      {phone ? (
                        <tr><th>Model</th><th title="Accuracy">Acc.</th><th title="Precision">Prec.</th><th title="Recall">Rec.</th><th title="False positive rate">FPR</th></tr>
                      ) : (
                        <tr><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>FPR</th></tr>
                      )}
                    </thead>
                    <tbody>
                      {ROWS.filter(([k]) => clean[k]).map(([k, name]) => (
                        <tr key={k} className={k === 'ensemble_hardened' ? 'hl' : ''}>
                          <td>{name}</td>
                          <td>{(clean[k].accuracy * 100).toFixed(1)}%</td>
                          <td>{(clean[k].precision * 100).toFixed(1)}%</td>
                          <td>{(clean[k].recall * 100).toFixed(1)}%</td>
                          <td>{(clean[k].false_positive_rate * 100).toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="muted small" style={{ marginTop: 14 }}>
                  {[
                    info?.dataset,
                    info?.sizes?.n_test ? `${info.sizes.n_test.toLocaleString()} test links` : null,
                    info?.sizes?.n_adv_test ? `${info.sizes.n_adv_test.toLocaleString()} adversarial test links` : null,
                  ]
                    .filter(Boolean)
                    .join(', ')}
                </p>
              </div>
            </div>
          </>
        )}
      </div>
    </section>
  );
}

function PerAttack({ adv, phone }: { adv: NonNullable<ModelInfo['metrics']['adversarial']>; phone: boolean }) {
  const b = adv.ensemble_baseline?.per_attack ?? {};
  const h = adv.ensemble_hardened?.per_attack ?? {};
  const data = Object.keys(b)
    .map(k => ({ label: ATTACK_LABELS[k] ?? k, baseline: b[k], hardened: h[k] }))
    .sort((x, y) => x.baseline - y.baseline);
  return (
    <ResponsiveContainer width="100%" height={30 * data.length + 30}>
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 12, bottom: 0, left: 0 }} barGap={2} barCategoryGap="20%">
        <XAxis type="number" domain={[0, 1]} tickFormatter={v => `${Math.round(v * 100)}%`} tick={{ fill: '#8A97A8', fontSize: 11 }} axisLine={false} tickLine={false} />
        <YAxis type="category" dataKey="label" width={phone ? 104 : 140} tick={{ fill: '#C9D2DD', fontSize: phone ? 11 : 12 }} axisLine={false} tickLine={false} />
        <Tooltip
          cursor={{ fill: 'rgba(255,255,255,0.04)' }}
          content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const d = payload[0].payload as (typeof data)[number];
            return (
              <div className="chart-tooltip">
                <div className="t">{d.label}</div>
                <div><i style={{ color: BASE }}>■</i> baseline {(d.baseline * 100).toFixed(1)}%</div>
                <div><i style={{ color: HARD }}>■</i> hardened {(d.hardened * 100).toFixed(1)}%</div>
              </div>
            );
          }}
        />
        <Bar dataKey="baseline" fill={BASE} radius={[0, 4, 4, 0]} maxBarSize={12} />
        <Bar dataKey="hardened" fill={HARD} radius={[0, 4, 4, 0]} maxBarSize={12} />
      </BarChart>
    </ResponsiveContainer>
  );
}
