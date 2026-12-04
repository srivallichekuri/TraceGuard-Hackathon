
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
    },
    {
      title: 'Successful Scans',
      value: summary?.successful_scans ?? 'N/A',
      icon: CheckCircle2,
      color: '#22c55e',
    },
    {
      title: 'Failed Scans',
      value: summary?.failed_scans ?? 'N/A',
      icon: AlertTriangle,
      color: '#f59e0b',
    },
    {
      title: 'Total Findings',
      value: findingsCount,
      icon: ShieldAlert,
      color: '#f97316',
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
          >
            <div
              className="summary-icon"
              style={{ color: card.color }}
            >
              <Icon size={25} />
            </div>

            <h2 style={{ color: card.color }}>
              {card.value}
            </h2>

            <p>{card.title}</p>
          </section>
        )
      })}
    </div>
  )
}

export default SummaryCards
