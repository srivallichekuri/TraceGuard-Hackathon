
import { useEffect, useState } from 'react'
import {
  ScanSearch,
  CheckCircle2,
  LoaderCircle,
} from 'lucide-react'

const stages = [
  'Preparing investigation',
  'Simulating public profile collection',
  'Simulating exposure detection',
  'Simulating cross-platform analysis',
  'Preparing sample report',
]

function ScanProgress({ onComplete, isDemo = true }) {
  const [progress, setProgress] = useState(0)

  useEffect(() => {
    if (!isDemo) return

    const interval = setInterval(() => {
      setProgress((previous) =>
        Math.min(previous + 2, 100)
      )
    }, 80)

    return () => clearInterval(interval)
  }, [isDemo])

  useEffect(() => {
    if (!isDemo || progress !== 100) return

    const timeout = setTimeout(() => {
      onComplete?.()
    }, 500)

    return () => clearTimeout(timeout)
  }, [progress, onComplete, isDemo])

  if (!isDemo) {
    return (
      <section className="scan-progress-card">

        <div className="scan-animation">
          <LoaderCircle
            size={42}
            className="spinning"
          />
        </div>

        <h2>Analysing your digital footprint</h2>

        <div className="live-scan-label">
          LIVE INVESTIGATION
        </div>

        <p className="scan-description">
          Waiting for the backend to complete
          the investigation. This may take a moment.
        </p>

        <div
          className="progress-track"
          role="progressbar"
          aria-label="Investigation in progress"
        >
          <div className="indeterminate-progress" />
        </div>

        <p className="live-scan-message">
          Please keep this page open.
        </p>

      </section>
    )
  }

  const currentStage = Math.min(
    Math.floor(progress / 20),
    stages.length - 1
  )

  return (
    <section className="scan-progress-card">

      <div className="scan-animation">
        <ScanSearch size={42} />
      </div>

      <h2>Preparing your sample report</h2>

      <div className="scan-demo-label">
        DEMO MODE — SIMULATED INVESTIGATION
      </div>

      <p className="scan-description">
        No actual profiles are being investigated.
      </p>

      <div className="progress-heading">
        <span>Simulated progress</span>
        <strong>{progress}%</strong>
      </div>

      <div
        className="progress-track"
        role="progressbar"
        aria-label="Simulated scan progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progress}
      >
        <div
          className="progress-fill"
          style={{ width: `${progress}%` }}
        />
      </div>

      <div className="scan-stages">
        {stages.map((stage, index) => {
          const completed =
            index < currentStage || progress === 100

          const active =
            index === currentStage && progress < 100

          return (
            <div
              key={stage}
              className={`scan-stage ${
                completed
                  ? 'completed'
                  : active
                    ? 'active'
                    : ''
              }`}
            >
              {completed ? (
                <CheckCircle2 size={20} />
              ) : active ? (
                <LoaderCircle
                  size={20}
                  className="spinning"
                />
              ) : (
                <span className="pending-circle" />
              )}

              <span>{stage}</span>
            </div>
          )
        })}
      </div>

    </section>
  )
}

export default ScanProgress
