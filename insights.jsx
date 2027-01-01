import { AppearanceProvider, AppearanceContext } from './Appearance.jsx';
import React, { useState, useContext } from 'react';
import { createRoot } from 'react-dom/client';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { motion, useReducedMotion } from 'framer-motion';
import { Activity } from 'lucide-react';
function ActivityPanel({ scans, shared }) {
  const [range, change] = useState(7),
    [team, switchTeam] = useState(false),
    [selected, pick] = useState(null);
  const remote = team && !!shared;
  const rows = remote ? shared : scans;
  const { motion: animate, size } = useContext(AppearanceContext);
  const reduce = useReducedMotion() || !animate;
  const tickSize = size === 'large' ? 13 : size === 'small' ? 10 : 11;
  const days = Array.from({ length: range }, (_, i) => {
    const date = new Date();
    date.setDate(date.getDate() - range + 1 + i);
    const day = rows.filter(
      (s) => new Date(remote ? s.at : s.createdAt).toDateString() === date.toDateString(),
    );
    return {
      date: date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
      Total: day.length,
      Flagged: day.filter((s) => (remote ? s.status === 'Open' : s.riskLevel === 'High')).length,
    };
  });
  const label = remote ? 'Open cases' : 'High risk';
  const peak = Math.max(1, ...days.map((d) => d.Flagged));
  return (
    <motion.section
      className="panel insight"
      initial={reduce ? false : { opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25 }}
    >
      <div className="flexrow">
        <h3>
          <Activity size={17} /> {remote ? 'Shared cases' : 'Scan activity'}
        </h3>
        {shared && (
          <select
            aria-label="Activity source"
            value={remote ? 'team' : 'local'}
            onChange={(e) => {
              switchTeam(e.target.value === 'team');
              pick(null);
            }}
          >
            <option value="local">This browser</option>
            <option value="team">Team cases</option>
          </select>
        )}
        <select
          value={range}
          aria-label="Chart period"
          onChange={(e) => {
            change(+e.target.value);
            pick(null);
          }}
        >
          {[7, 14, 30].map((n) => (
            <option key={n} value={n}>
              Last {n} days
            </option>
          ))}
        </select>
      </div>
      <p>
        {remote ? 'Latest 100 cases visible to you' : 'Local history including samples'} ·{' '}
        {days.reduce((a, d) => a + d.Total, 0)} total
      </p>
      <div style={{ height: 166 }}>
        <ResponsiveContainer width="100%" minWidth={1} height={166}>
          <AreaChart data={days} margin={{ left: 0, top: 15, right: 10 }}>
            <defs>
              <linearGradient id="wave" x1="0" y1="0" x2="0" y2="1">
                <stop stopColor="var(--accent-2)" stopOpacity=".45" />
                <stop offset="1" stopColor="var(--accent-2)" stopOpacity=".01" />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="4 5" />
            <XAxis
              dataKey="date"
              axisLine={false}
              tickLine={false}
              minTickGap={20}
              tick={{ fill: 'var(--text-muted)', fontSize: tickSize }}
            />
            <YAxis
              width={25}
              allowDecimals={false}
              axisLine={false}
              tickLine={false}
              tick={{ fill: 'var(--text-muted)', fontSize: tickSize }}
            />
            <Tooltip
              isAnimationActive={false}
              contentStyle={{
                background: 'var(--bg-elevated)',
                border: '1px solid var(--border)',
                borderRadius: 12,
              }}
            />
            <Area
              type="monotone"
              dataKey="Total"
              stroke="var(--ink)"
              strokeWidth={2.5}
              fill="url(#wave)"
              isAnimationActive={!reduce}
              animationDuration={300}
            />
            <Area
              type="monotone"
              dataKey="Flagged"
              name={label}
              stroke="var(--danger)"
              strokeWidth={1.8}
              fill="transparent"
              isAnimationActive={!reduce}
              animationDuration={300}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className="heat">
        {days.map((d, i) => (
          <button
            key={d.date}
            aria-label={d.date + ' · ' + d.Flagged + ' ' + label}
            title={d.date + ' · ' + d.Flagged + ' ' + label}
            onFocus={() => pick(i)}
            onClick={() => pick(i)}
            style={{
              background: d.Flagged
                ? 'rgba(248,113,113,' + (0.35 + (0.65 * d.Flagged) / peak) + ')'
                : 'var(--border)',
            }}
          />
        ))}
      </div>
      <p>
        {selected !== null
          ? days[selected].date +
            ' · ' +
            days[selected].Total +
            ' total · ' +
            days[selected].Flagged +
            ' ' +
            label
          : label + ' by day · Select a tile to inspect'}
      </p>
    </motion.section>
  );
}
const root = createRoot(document.getElementById('insights'));
window.paintActivity = (scans, team) =>
  root.render(
    <AppearanceProvider>
      <ActivityPanel scans={scans} shared={team} />
    </AppearanceProvider>,
  );
window.paintActivity([], null);
window.syncStudio();
