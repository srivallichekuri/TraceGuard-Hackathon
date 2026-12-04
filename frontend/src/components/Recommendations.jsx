
import { ListChecks } from 'lucide-react'

function Recommendations({ recommendations = [] }) {
  return (
    <section className="dashboard-card">
      <div className="report-section-heading security-heading">
        <ListChecks size={24} />
        <h3>Security Recommendations</h3>
      </div>

      <p className="section-description">
        Suggested actions to reduce your digital
        footprint exposure
      </p>

      {recommendations.length === 0 ? (
        <div className="empty-state">
          No security recommendations available.
        </div>
      ) : (
        <div className="security-recommendation-list">
          {recommendations.map((item, index) => {
            const recommendation =
              typeof item === 'string'
                ? item
                : item?.description ||
                  item?.recommendation ||
                  item?.title ||
                  'Recommendation details unavailable.'

            return (
              <div
                className="security-recommendation-card"
                key={index}
              >
                <div className="recommendation-number">
                  {String(index + 1).padStart(2, '0')}
                </div>

                <p>{recommendation}</p>
              </div>
            )
          })}
        </div>
      )}
    </section>
  )
}

export default Recommendations
