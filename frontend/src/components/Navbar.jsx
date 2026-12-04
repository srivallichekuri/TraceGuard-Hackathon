
import { ShieldCheck } from 'lucide-react'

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
          <span className="mode-dot"></span>
          Demo Mode
        </div>

      </div>
    </header>
  )
}

export default Navbar
