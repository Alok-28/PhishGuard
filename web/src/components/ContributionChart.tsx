import { Bar, BarChart, Cell, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { FEATURE_LABELS, type Contribution } from '../api';
import { useIsPhone } from '../useMedia';

const PHISH = '#FF5A64'; // pushes towards phishing
const LEGIT = '#3FE0A8'; // pushes towards legitimate

function fmtValue(v: number) {
  return Number.isInteger(v) ? String(v) : v.toFixed(3);
}

export default function ContributionChart({ items }: { items: Contribution[] }) {
  const phone = useIsPhone();
  const data = items.map(c => ({
    name: FEATURE_LABELS[c.feature] ?? c.feature,
    value: c.value,
    contribution: c.contribution,
  }));
  // Symmetric axis in "nice" steps of 5/10/20/25 percentage points.
  const raw = Math.max(0.05, ...data.map(d => Math.abs(d.contribution)));
  const step = [0.05, 0.1, 0.2, 0.25].find(s => raw <= s * 2) ?? 0.25;
  const max = Math.ceil(raw / step) * step;
  const ticks: number[] = [];
  for (let t = -max; t <= max + 1e-9; t += phone ? max : step) ticks.push(Math.round(t * 100) / 100);

  return (
    <div>
      <div className="legend">
        <span><i style={{ background: PHISH }} /> pushes towards phishing</span>
        <span><i style={{ background: LEGIT }} /> pushes towards legitimate</span>
      </div>
      <ResponsiveContainer width="100%" height={(phone ? 38 : 34) * data.length + 30}>
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: phone ? 8 : 16, bottom: 4, left: 0 }} barCategoryGap={6}>
          <XAxis
            type="number"
            domain={[-max, max]}
            ticks={ticks}
            tickFormatter={v => (v > 0 ? '+' : '') + (v * 100).toFixed(0)}
            tick={{ fill: '#8A97A8', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis type="category" dataKey="name" width={phone ? 108 : 180} tick={{ fill: '#C9D2DD', fontSize: phone ? 11 : 12 }} axisLine={false} tickLine={false} />
          <ReferenceLine x={0} stroke="#8A97A8" />
          <Tooltip
            cursor={{ fill: 'rgba(255,255,255,0.04)' }}
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null;
              const d = payload[0].payload as (typeof data)[number];
              return (
                <div className="chart-tooltip">
                  <div className="t">{d.name} = {fmtValue(d.value)}</div>
                  <div>
                    shifts P(phishing) by <b>{d.contribution > 0 ? '+' : ''}{(d.contribution * 100).toFixed(1)} pts</b>
                  </div>
                </div>
              );
            }}
          />
          <Bar dataKey="contribution" radius={4} maxBarSize={18}>
            {data.map(d => (
              <Cell key={d.name} fill={d.contribution > 0 ? PHISH : LEGIT} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <p className="muted small" style={{ margin: '6px 0 0' }}>
        Random Forest attribution in percentage points of P(phishing). Each bar is how much that feature moved this
        URL's score away from the training base rate.
      </p>
    </div>
  );
}
