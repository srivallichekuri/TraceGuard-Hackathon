
import {
  Network,
  Globe,
  ArrowLeftRight,
} from 'lucide-react'

function Correlations({ correlations = [] }) {
  return (
    <section className="dashboard-card">

      <div className="report-section-heading">
        <Network size={23} />
        <h3>Cross-Platform Correlations</h3>
      </div>

      <p className="section-description">
        Combined exposure across public profiles
      </p>

      {correlations.length === 0 ? (
        <div className="empty-state">
          No cross-platform correlations available.
        </div>
      ) : (
        <div className="report-item-list">

          {correlations.map((item, index) => {
            const correlation =
              typeof item === 'string'
                ? { description: item }
                : item || {}

            const platforms = Array.isArray(
              correlation.platforms
            )
              ? correlation.platforms
              : []

            return (
              <article
                className="report-item-card"
                key={index}
              >

                <h4>
                  {correlation.title ||
                    `Correlation ${index + 1}`}
                </h4>

                <div className="correlation-platforms">

                  {platforms.map((platform, i) => (
                    <div
                      className="correlation-node-group"
                      key={i}
                    >

                      {i > 0 && (
                        <ArrowLeftRight
                          size={20}
                          className="correlation-arrow"
                        />
                      )}

                      <div className="correlation-node">
                        <Globe size={25} />
                        <span>{platform}</span>
                      </div>

                    </div>
                  ))}

                </div>

                <p className="report-item-description">
                  {correlation.description ||
                    'No description available.'}
                </p>

                {correlation.confidence && (
                  <div className="correlation-confidence">
                    Confidence: {correlation.confidence}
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

export default Correlations
