
import {
  Plus,
  Info,
  AlertTriangle,
} from 'lucide-react'

import RiskGauge from '../components/RiskGauge'
import SummaryCards from '../components/SummaryCards'
import SeverityChart from '../components/SeverityChart'
import PlatformStatus from '../components/PlatformStatus'
import FindingsList from '../components/FindingsList'
import Correlations from '../components/Correlations'
import AttackScenarios from '../components/AttackScenarios'
import Recommendations from '../components/Recommendations'

function Dashboard({ report, onNewScan, isDemo }) {
  const findings = Array.isArray(report.findings)
    ? report.findings
    : []

  const profiles = Array.isArray(report.profile_results)
    ? report.profile_results
    : []

  const correlations = Array.isArray(report.correlations)
    ? report.correlations
    : []

  const scenarios = Array.isArray(report.attack_scenarios)
    ? report.attack_scenarios
    : []

  const recommendations = Array.isArray(
    report.recommendations
  )
    ? report.recommendations
    : []

  const failedScans =
    report.scan_summary?.failed_scans ?? 0

  return (
    <div className="dashboard">

      <div className="dashboard-header">
        <div>
          <h1>Investigation Report</h1>
          <p>Digital footprint exposure analysis</p>
        </div>

        <button
          className="new-scan-btn"
          onClick={onNewScan}
        >
          <Plus size={19} />
          New Investigation
        </button>
      </div>

      {isDemo && (
        <div className="demo-notice">
          <Info size={21} />

          <div>
            <strong>Synthetic Sample Report</strong>
            <p>
              These results are illustrative and are not
              based on your submitted profiles.
            </p>
          </div>
        </div>
      )}

      <div className="dashboard-overview">
        <RiskGauge
          score={report.exposure_score}
          riskLevel={report.risk_level}
        />

        <SummaryCards
          summary={report.scan_summary}
          findingsCount={findings.length}
        />
      </div>

      {failedScans > 0 && (
        <div className="partial-scan-notice">
          <AlertTriangle size={23} />

          <div>
            <strong>Partial Investigation</strong>
            <p>
              {failedScans} profile(s) could not be
              scanned successfully. Available findings
              are displayed.
            </p>
          </div>
        </div>
      )}

      <div className="dashboard-analysis-grid">
        <SeverityChart findings={findings} />
        <PlatformStatus profiles={profiles} />
      </div>

      <FindingsList findings={findings} />

      <Correlations correlations={correlations} />

      <AttackScenarios scenarios={scenarios} />

      <Recommendations
        recommendations={recommendations}
      />

    </div>
  )
}

export default Dashboard
