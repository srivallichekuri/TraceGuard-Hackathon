
import { useState } from 'react'
import {
  ShieldAlert,
  ShieldCheck,
  Globe,
  Info,
} from 'lucide-react'

const severityColors = {
  LOW: '#22c55e',
  MEDIUM: '#eab308',
  HIGH: '#f97316',
  CRITICAL: '#ef4444',
}

const filters = [
  'ALL',
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]

function FindingsList({ findings = [] }) {
  const [activeFilter, setActiveFilter] =
    useState('ALL')

  const filteredFindings =
    activeFilter === 'ALL'
      ? findings
      : findings.filter(
          (finding) =>
            finding.severity?.toUpperCase() ===
            activeFilter
        )

  function getCount(severity) {
    if (severity === 'ALL') {
      return findings.length
    }

    return findings.filter(
      (finding) =>
        finding.severity?.toUpperCase() === severity
    ).length
  }

  return (
    <section className="dashboard-card">

      <h3 className="section-title">
        Exposure Findings
      </h3>

      <p className="section-description">
        Detailed exposures identified during the
        investigation
      </p>

      <div className="findings-filters">

        {filters.map((filter) => (
          <button
            key={filter}
            type="button"
            aria-pressed={activeFilter === filter}
            className={`filter-btn ${
              activeFilter === filter
                ? 'active'
                : ''
            }`}
            onClick={() => setActiveFilter(filter)}
          >
            {filter} ({getCount(filter)})
          </button>
        ))}

      </div>

      <p className="findings-count">
        Showing {filteredFindings.length} of{' '}
        {findings.length} findings
      </p>

      {filteredFindings.length === 0 ? (
        <div className="empty-state">
          {findings.length === 0
            ? 'No findings available in this report.'
            : 'No findings match this severity.'}
        </div>
      ) : (
        <div className="findings-list">

          {filteredFindings.map((finding, index) => {
            const severity =
              finding.severity?.toUpperCase() ||
              'UNKNOWN'

            const color =
              severityColors[severity] || '#94a3b8'

            return (
              <article
                className="finding-card"
                key={`${finding.type}-${index}`}
                style={{ borderLeftColor: color }}
              >

                <div className="finding-header">

                  <div className="finding-title">

                    <ShieldAlert
                      size={23}
                      color={color}
                    />

                    <h4>
                      {finding.type ||
                        'Untitled Finding'}
                    </h4>

                  </div>

                  <span
                    className="severity-badge"
                    style={{
                      color,
                      borderColor: color,
                    }}
                  >
                    {severity}
                  </span>

                </div>

                <div className="finding-metadata">

                  <span>
                    <Globe size={15} />
                    Source: {finding.source || 'Unknown'}
                  </span>

                  <span>
                    <Info size={15} />
                    Confidence:{' '}
                    {finding.confidence || 'Unknown'}
                  </span>

                </div>

                <p className="finding-description">
                  {finding.description ||
                    'No description available.'}
                </p>

                {finding.recommendation && (
                  <div className="finding-recommendation">

                    <div className="recommendation-heading">
                      <ShieldCheck size={18} />
                      Recommended Action
                    </div>

                    <p>
                      {finding.recommendation}
                    </p>

                  </div>
                )}

              </article>
            )
          })}

        </div>
      )}

    </section>
  )
}

export default FindingsList
