import { useId } from 'react'

function RiskGauge({ score, riskLevel }) {
  const gradientId = useId()

  const riskColors = {
    LOW: '#22c55e',
    MODERATE: '#84cc16',
    ELEVATED: '#eab308',
    HIGH: '#f97316',
    CRITICAL: '#ef4444',
  }

  const color = riskColors[riskLevel] || '#94a3b8'

  const validScore =
    typeof score === 'number' &&
    Number.isFinite(score) &&
    score >= 0 &&
    score <= 100

  const radius = 78
  const circumference = 2 * Math.PI * radius

  const offset = validScore
    ? circumference - (score / 100) * circumference
    : circumference

  return (
    <section className="dashboard-card risk-card">
      <h3>Digital Exposure Score</h3>

      <div className="gauge-container">
        <svg
          viewBox="0 0 200 200"
          role="img"
          aria-label={
            validScore
              ? `Exposure score ${score} out of 100`
              : 'Exposure score unavailable'
          }
        >
          <defs>
            <linearGradient
              id={gradientId}
              x1="0%"
              y1="100%"
              x2="100%"
              y2="0%"
            >
              <stop
                offset="0%"
                stopColor={color}
              />

              <stop
                offset="55%"
                stopColor={color}
              />

              <stop
                offset="100%"
                stopColor={
                  riskLevel === 'HIGH'
                    ? '#fbbf24'
                    : color
                }
              />
            </linearGradient>
          </defs>

          {/* Decorative outer ring */}

          <circle
            cx="100"
            cy="100"
            r="94"
            fill="none"
            stroke="#234052"
            strokeWidth="1"
            strokeDasharray="2 5"
          />

          {/* Background track */}

          <circle
            cx="100"
            cy="100"
            r={radius}
            fill="none"
            stroke="#233249"
            strokeWidth="14"
          />

          {/* Dynamic exposure progress */}

          <circle
            cx="100"
            cy="100"
            r={radius}
            fill="none"
            stroke={`url(#${gradientId})`}
            strokeWidth="14"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            strokeLinecap="round"
            transform="rotate(-90 100 100)"
            className="gauge-progress"
            style={{
              color,
              filter: `drop-shadow(0 0 5px ${color}88)`,
            }}
            visibility={
              validScore && score > 0
                ? 'visible'
                : 'hidden'
            }
          >
            {validScore && (
              <animate
                attributeName="stroke-dashoffset"
                from={circumference}
                to={offset}
                dur="1.5s"
                fill="freeze"
                calcMode="spline"
                keyTimes="0;1"
                keySplines="0.22 1 0.36 1"
              />
            )}
          </circle>

          {/* Dynamic exposure score */}

          <text
            x="100"
            y="105"
            textAnchor="middle"
            className="gauge-score"
          >
            {validScore ? score : 'N/A'}
          </text>

          <text
            x="100"
            y="130"
            textAnchor="middle"
            className="gauge-total"
          >
            OUT OF 100
          </text>
        </svg>
      </div>

      <div
        className="risk-level"
        style={{ color }}
      >
        {riskLevel
          ? `${riskLevel} RISK`
          : 'UNAVAILABLE'}
      </div>

      <p className="gauge-description">
        Exposure indicator, not the probability
        of being compromised.
      </p>
    </section>
  )
}

export default RiskGauge