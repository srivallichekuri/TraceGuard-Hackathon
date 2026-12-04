
import { ShieldCheck } from 'lucide-react'
import { IS_DEMO_MODE } from '../services/api'

function Navbar() {
  return (
    <header className="navbar">
      <div className="navbar-inner">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={28} />
          </div>

          <div>
            <h2 className="brand-name">
              Trace<span>Guard</span>
            </h2>

            <p className="brand-subtitle">
              DIGITAL FOOTPRINT INTELLIGENCE
            </p>
          </div>
        </div>

        <div className="mode-label">
          <span
            className="mode-dot"
            style={{
              background: IS_DEMO_MODE
                ? '#f59e0b'
                : '#22c55e',
            }}
          />

          {IS_DEMO_MODE ? 'Demo Mode' : 'Live Mode'}
        </div>
      </div>
    </header>
  )
}

export default Navbar
