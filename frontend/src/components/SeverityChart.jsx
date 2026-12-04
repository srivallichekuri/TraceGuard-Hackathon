
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts'

function SeverityChart({ findings = [] }) {
  const severityLevels = [
    { name: 'LOW', color: '#22c55e' },
    { name: 'MEDIUM', color: '#eab308' },
    { name: 'HIGH', color: '#f97316' },
    { name: 'CRITICAL', color: '#ef4444' },
  ]

  const data = severityLevels.map((level) => ({
    name: level.name,
    color: level.color,
    count: findings.filter(
      (finding) =>
        finding.severity?.toUpperCase() === level.name
    ).length,
  }))

  const unknownCount =
    findings.length -
    data.reduce((total, item) => total + item.count, 0)

  return (
    <section className="dashboard-card">

      <h3 className="section-title">
        Severity Distribution
      </h3>

      <p className="section-description">
        Identified exposures by severity
      </p>

      {findings.length === 0 ? (
        <div className="empty-state">
          No findings available to display.
        </div>
      ) : (
        <>
          <div className="severity-chart-container">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data}>

                <CartesianGrid
                  stroke="#233249"
                  strokeDasharray="3 3"
                  vertical={false}
                />

                <XAxis
                  dataKey="name"
                  stroke="#94a3b8"
                  tick={{ fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />

                <YAxis
                  allowDecimals={false}
                  stroke="#94a3b8"
                  axisLine={false}
                  tickLine={false}
                  width={30}
                />

                <Tooltip
                  cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                  contentStyle={{
                    backgroundColor: '#0d1525',
                    border: '1px solid #233249',
                    borderRadius: '8px',
                    color: '#f1f5f9',
                  }}
                  labelStyle={{ color: '#f1f5f9' }}
                  itemStyle={{ color: '#f1f5f9' }}
                />

                <Bar
                  dataKey="count"
                  name="Findings"
                  radius={[6, 6, 0, 0]}
                  maxBarSize={55}
                >
                  {data.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={entry.color}
                    />
                  ))}
                </Bar>

              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="severity-legend">
            {data.map((item) => (
              <div
                className="severity-legend-item"
                key={item.name}
              >
                <span
                  className="severity-dot"
                  style={{ background: item.color }}
                />

                <span>{item.name}</span>

                <strong style={{ color: item.color }}>
                  {item.count}
                </strong>
              </div>
            ))}
          </div>

          {unknownCount > 0 && (
            <p className="section-description">
              {unknownCount} finding(s) have an
              unrecognised severity.
            </p>
          )}
        </>
      )}

    </section>
  )
}

export default SeverityChart
