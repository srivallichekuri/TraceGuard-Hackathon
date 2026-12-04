
import {
  Globe,
  CheckCircle2,
  AlertCircle,
  XCircle,
  HelpCircle,
} from 'lucide-react'

const platformNames = {
  github: 'GitHub',
  linkedin: 'LinkedIn',
  reddit: 'Reddit',
  instagram: 'Instagram',
  facebook: 'Facebook',
  twitter: 'Twitter / X',
  x: 'X',
}

const statusConfig = {
  success: {
    label: 'Successful',
    color: '#22c55e',
    icon: CheckCircle2,
  },
  unavailable: {
    label: 'Unavailable',
    color: '#f59e0b',
    icon: AlertCircle,
  },
  failed: {
    label: 'Failed',
    color: '#ef4444',
    icon: XCircle,
  },
  error: {
    label: 'Error',
    color: '#ef4444',
    icon: XCircle,
  },
}

function PlatformStatus({ profiles = [] }) {
  return (
    <section className="dashboard-card">

      <h3 className="section-title">
        Platform Scan Status
      </h3>

      <p className="section-description">
        Individual profile collection results
      </p>

      {profiles.length === 0 ? (
        <div className="empty-state">
          No platform results available.
        </div>
      ) : (
        <div className="platform-list">

          {profiles.map((profile, index) => {
            const platform =
              profile.platform?.toLowerCase() || ''

            const status =
              profile.status?.toLowerCase() || ''

            const config = statusConfig[status] || {
              label: profile.status || 'Unknown',
              color: '#94a3b8',
              icon: HelpCircle,
            }

            const StatusIcon = config.icon

            return (
              <div
                className="platform-card"
                key={`${profile.profile_url}-${index}`}
              >

                <div className="platform-card-top">

                  <div className="platform-identity">

                    <div className="platform-icon">
                      <Globe size={21} />
                    </div>

                    <h4>
                      {platformNames[platform] ||
                        profile.platform ||
                        'Unknown Platform'}
                    </h4>

                  </div>

                  <div
                    className="platform-status-label"
                    style={{ color: config.color }}
                  >
                    <StatusIcon size={17} />
                    {config.label}
                  </div>

                </div>

                <p className="platform-url">
                  {profile.profile_url || 'URL unavailable'}
                </p>

              </div>
            )
          })}

        </div>
      )}

    </section>
  )
}

export default PlatformStatus
