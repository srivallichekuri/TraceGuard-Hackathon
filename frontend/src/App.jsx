
import {
  useState,
  useCallback,
  lazy,
  Suspense,
} from 'react'

import {
  AlertCircle,
  ArrowLeft,
  LoaderCircle,
} from 'lucide-react'

import Navbar from './components/Navbar'
import ScannerForm from './components/ScannerForm'
import ScanProgress from './components/ScanProgress'
import mockData from './data/mockData'

import {
  IS_DEMO_MODE,
  scanProfiles,
} from './services/api'

import './App.css'
import './CyberDashboard.css'
import './CyberReport.css'

const Dashboard = lazy(() => import('./pages/Dashboard'))

function App() {
  const [screen, setScreen] = useState('scanner')
  const [report, setReport] = useState(null)
  const [error, setError] = useState('')

  async function handleScan(requestData) {
    setReport(null)
    setError('')
    setScreen('scanning')

    if (IS_DEMO_MODE) {
      return
    }

    try {
      const response = await scanProfiles(requestData)

      setReport(response)
      setScreen('results')
    } catch (err) {
      setError(
        err.message ||
        'Unable to complete the investigation.'
      )

      setScreen('error')
    }
  }

  const handleScanComplete = useCallback(() => {
    setReport(mockData)
    setScreen('results')
  }, [])

  function handleNewScan() {
    setReport(null)
    setError('')
    setScreen('scanner')
  }

  return (
    <div className="app">

      <Navbar />

      <main className="main-content">

        {screen === 'scanner' && (
          <>
            <section className="hero-section">

              <div className="hero-label">
                AI-POWERED EXPOSURE ANALYSIS
              </div>

              <h1>
                Discover your
                <br />
                <span>digital footprint.</span>
              </h1>

              <p className="hero-description">
                Understand what your public online
                profiles collectively reveal about you.
                Identify potential privacy exposures
                and take control of your digital presence.
              </p>

            </section>

            <ScannerForm onScan={handleScan} />
          </>
        )}

        {screen === 'scanning' && (
          <ScanProgress
            isDemo={IS_DEMO_MODE}
            onComplete={handleScanComplete}
          />
        )}

        {screen === 'results' && report && (
          <Suspense
            fallback={
              <section
                className="scan-progress-card"
                role="status"
              >
                <div className="scan-animation">
                  <LoaderCircle
                    size={42}
                    className="spinning"
                  />
                </div>

                <h2>Loading investigation report</h2>

                <p className="scan-description">
                  Preparing your dashboard...
                </p>
              </section>
            }
          >
            <Dashboard
              report={report}
              onNewScan={handleNewScan}
              isDemo={IS_DEMO_MODE}
            />
          </Suspense>
        )}

        {screen === 'error' && (
          <section
            className="investigation-error-card"
            role="alert"
          >

            <div className="investigation-error-icon">
              <AlertCircle size={42} />
            </div>

            <h2>Investigation unsuccessful</h2>

            <p>{error}</p>

            <button
              className="new-scan-btn"
              onClick={handleNewScan}
            >
              <ArrowLeft size={19} />
              Return to Scanner
            </button>

          </section>
        )}

      </main>

    </div>
  )
}

export default App
