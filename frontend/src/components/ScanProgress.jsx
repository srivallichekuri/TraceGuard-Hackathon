
import { useEffect, useState } from 'react'
import { ScanSearch, CheckCircle2, LoaderCircle } from 'lucide-react'

const stages = [
  'Preparing investigation',
  'Simulating public profile collection',
  'Simulating exposure detection',
  'Simulating cross-platform analysis',
  'Preparing sample report',
]

function ScanProgress({ onComplete }) {
  const [progress, setProgress] = useState(0)

  useEffect(() => {
    const timer = setInterval(() => {
      setProgress(previous => Math.min(previous + 2, 100))
    }, 80)

    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    if (progress === 100) {
      const timer = setTimeout(onComplete, 500)
      return () => clearTimeout(timer)
    }
  }, [progress, onComplete])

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

      <p className="scan-demo-label">
        DEMO MODE — SIMULATED INVESTIGATION
      </p>

      <p className="scan-description">
        No actual profiles are being investigated.
      </p>

      <div className="progress-heading">
        <span>Simulation progress</span>
        <strong>{progress}%</strong>
      </div>

      <div
        className="progress-track"
        role="progressbar"
        aria-valuenow={progress}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Simulation progress"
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
                completed ? 'completed' : active ? 'active' : ''
              }`}
            >
              {completed ? (
                <CheckCircle2 size={20} />
              ) : active ? (
                <LoaderCircle size={20} className="spinning" />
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
