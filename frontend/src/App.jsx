
import { useState, useCallback } from 'react'

import Navbar from './components/Navbar'
import ScannerForm from './components/ScannerForm'
import ScanProgress from './components/ScanProgress'
import Dashboard from './pages/Dashboard'
import mockData from './data/mockData'

import './App.css'

function App() {
  const [screen, setScreen] = useState('scanner')
  const [report, setReport] = useState(null)

  function handleScan() {
    setReport(null)
    setScreen('scanning')
  }

  const handleScanComplete = useCallback(() => {
    setReport(mockData)
    setScreen('results')
  }, [])

  function handleNewScan() {
    setReport(null)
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
                Discover your<br />
                <span>digital footprint.</span>
              </h1>

              <p className="hero-description">
                Understand what your public online profiles
                collectively reveal about you. Identify
                potential privacy exposures and take control
                of your digital presence.
              </p>

            </section>

            <ScannerForm onScan={handleScan} />
          </>
        )}

        {screen === 'scanning' && (
          <ScanProgress
            onComplete={handleScanComplete}
          />
        )}

        {screen === 'results' && report && (
          <Dashboard
            report={report}
            onNewScan={handleNewScan}
            isDemo={true}
          />
        )}

      </main>

    </div>
  )
}

export default App
