import {
  Users,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
} from 'lucide-react'

function SummaryCards({ summary, findingsCount }) {
  const cards = [
    {
      title: 'Total Profiles',
      value: summary?.total_profiles ?? 'N/A',
      icon: Users,
      color: '#22d3ee',
      points: '0,65 20,52 38,58 58,32 78,40 98,18 120,8',
    },
    {
      title: 'Successful Scans',
      value: summary?.successful_scans ?? 'N/A',
      icon: CheckCircle2,
      color: '#22c55e',
      points: '0,65 20,55 38,59 58,35 78,40 98,18 120,5',
    },
    {
      title: 'Failed Scans',
      value: summary?.failed_scans ?? 'N/A',
      icon: AlertTriangle,
      color: '#f59e0b',
      points: '0,60 20,35 38,48 58,20 78,42 98,28 120,35',
    },
    {
      title: 'Total Findings',
      value: findingsCount,
      icon: ShieldAlert,
      color: '#fb4767',
      points: '0,65 20,48 38,56 58,28 78,38 98,15 120,5',
    },
  ]

  return (
    <div className="summary-grid">
      {cards.map((card) => {
        const Icon = card.icon

        return (
          <section
            key={card.title}
            className="dashboard-card summary-card"
            style={{
              position: 'relative',
              overflow: 'hidden',
              isolation: 'isolate',
              borderColor: `${card.color}35`,
              background: `
                radial-gradient(
                  ellipse at bottom right,
                  ${card.color}12,
                  transparent 65%
                ),
                linear-gradient(
                  145deg,
                  #0c1b2c,
                  #040b15
                )
              `,
            }}
          >
            {/* Decorative top accent */}

            <div
              aria-hidden="true"
              style={{
                position: 'absolute',
                top: 0,
                left: '10%',
                width: '80%',
                height: '1px',
                background: `linear-gradient(
                  90deg,
                  transparent,
                  ${card.color}80,
                  transparent
                )`,
                pointerEvents: 'none',
              }}
            />

            {/* Statistics icon */}

            <div
              className="summary-icon"
              style={{
                color: card.color,
                background: `${card.color}12`,
                border: `1px solid ${card.color}35`,
                boxShadow: `
                  0 0 15px ${card.color}15,
                  inset 0 0 12px ${card.color}08
                `,
                position: 'relative',
                zIndex: 1,
              }}
            >
              <Icon size={25} />
            </div>

            {/* Dynamic statistic value */}

            <h2
              style={{
                color: card.color,
                fontSize: 'clamp(32px, 3vw, 48px)',
                fontWeight: 700,
                textShadow: `0 0 18px ${card.color}40`,
                position: 'relative',
                zIndex: 1,
              }}
            >
              {card.value}
            </h2>

            {/* Statistic label */}

            <p
              style={{
                position: 'relative',
                zIndex: 1,
              }}
            >
              {card.title}
            </p>

            {/* Decorative animated graphic */}

            <svg
              viewBox="0 0 120 80"
              aria-hidden="true"
              focusable="false"
              style={{
                position: 'absolute',
                right: '6%',
                bottom: '17%',
                width: '42%',
                maxWidth: '180px',
                opacity: 0.8,
                pointerEvents: 'none',
                zIndex: -1,
                filter: `drop-shadow(
                  0 0 5px ${card.color}50
                )`,
              }}
            >
              {/* Graphic grid */}

              {[20, 40, 60].map((y) => (
                <line
                  key={y}
                  x1="0"
                  y1={y}
                  x2="120"
                  y2={y}
                  stroke={card.color}
                  strokeOpacity="0.08"
                  strokeWidth="0.7"
                />
              ))}

              {/* Shaded area */}

              <polygon
                points={`${card.points} 120,80 0,80`}
                fill={card.color}
                fillOpacity="0.06"
              />

              {/* Glowing decorative line */}

              <polyline
                points={card.points}
                fill="none"
                stroke={card.color}
                strokeWidth="5"
                strokeOpacity="0.12"
                strokeLinejoin="round"
              />

              <polyline
                points={card.points}
                fill="none"
                stroke={card.color}
                strokeWidth="1.8"
                strokeLinejoin="round"
                strokeLinecap="round"
                pathLength="100"
                strokeDasharray="100"
                strokeDashoffset="0"
              >
                <animate
                  attributeName="stroke-dashoffset"
                  from="100"
                  to="0"
                  dur="1.8s"
                  fill="freeze"
                />
              </polyline>
            </svg>
          </section>
        )
      })}
    </div>
  )
}

export default SummaryCards