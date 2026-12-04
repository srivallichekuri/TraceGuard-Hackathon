
import { ShieldAlert, ShieldCheck } from 'lucide-react'

function AttackScenarios({ scenarios = [] }) {
  return (
    <section className="dashboard-card">
      <div className="report-section-heading scenario-heading">
        <ShieldAlert size={23} />
        <h3>Potential Attack Scenarios</h3>
      </div>

      <p className="section-description">
        Potential security risks based on reported
        exposures. These are not confirmed attacks.
      </p>

      {scenarios.length === 0 ? (
        <div className="empty-state">
          No potential attack scenarios available.
        </div>
      ) : (
        <div className="scenario-grid">
          {scenarios.map((item, index) => {
            const scenario =
              typeof item === 'string'
                ? { description: item }
                : item || {}

            const recommendations = Array.isArray(
              scenario.recommendations
            )
              ? scenario.recommendations
              : []

            return (
              <article
                className="report-item-card scenario-card"
                key={index}
              >
                <div className="scenario-number">
                  SCENARIO{' '}
                  {String(index + 1).padStart(2, '0')}
                </div>

                <h4>
                  {scenario.title ||
                    `Potential Scenario ${index + 1}`}
                </h4>

                <p className="report-item-description">
                  {scenario.description ||
                    'No description available.'}
                </p>

                {recommendations.length > 0 && (
                  <div className="scenario-mitigation">
                    <div className="recommendation-heading">
                      <ShieldCheck size={18} />
                      Protective Measures
                    </div>

                    <ul>
                      {recommendations.map(
                        (recommendation, i) => (
                          <li key={i}>
                            {recommendation}
                          </li>
                        )
                      )}
                    </ul>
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

export default AttackScenarios
