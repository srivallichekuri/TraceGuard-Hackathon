
import { useState } from 'react'
import {
  Plus,
  ScanSearch,
  ShieldCheck,
  AlertCircle,
} from 'lucide-react'

import ProfileInput from './ProfileInput'

function ScannerForm({ onScan }) {
  const [profileUrls, setProfileUrls] = useState([''])
  const [additionalInformation, setAdditionalInformation] =
    useState('')
  const [error, setError] = useState('')

  function addProfile() {
    setProfileUrls((previous) => [...previous, ''])
    setError('')
  }

  function removeProfile(index) {
    setProfileUrls((previous) =>
      previous.filter((_, i) => i !== index)
    )
    setError('')
  }

  function updateProfile(index, value) {
    setProfileUrls((previous) =>
      previous.map((url, i) =>
        i === index ? value : url
      )
    )
    setError('')
  }

  function handleSubmit(event) {
    event.preventDefault()

    setError('')

    const cleanedUrls = profileUrls.map((url) =>
      url.trim()
    )

    if (cleanedUrls.some((url) => url === '')) {
      setError('Please fill in all profile URL fields.')
      return
    }

    const normalizedUrls = []

    for (const url of cleanedUrls) {
      try {
        const parsedUrl = new URL(url)

        if (
          !['http:', 'https:'].includes(parsedUrl.protocol) ||
          !parsedUrl.hostname.includes('.') ||
          parsedUrl.username ||
          parsedUrl.password
        ) {
          throw new Error('Invalid URL')
        }

        parsedUrl.hash = ''

        normalizedUrls.push(
          parsedUrl.href.replace(/\/$/, '')
        )
      } catch {
        setError(
          'Please enter valid HTTP or HTTPS profile URLs.'
        )
        return
      }
    }

    if (
      new Set(normalizedUrls).size !==
      normalizedUrls.length
    ) {
      setError('Duplicate profile URLs are not allowed.')
      return
    }

    const requestData = {
      profile_urls: cleanedUrls,
      additional_information:
        additionalInformation.trim(),
    }

    onScan(requestData)
  }

  return (
    <section className="scanner-card">
      <div className="scanner-heading">
        <div className="scanner-icon">
          <ScanSearch size={26} />
        </div>

        <div>
          <h2>Start an investigation</h2>
          <p>
            Enter one or more public profile URLs.
          </p>
        </div>
      </div>

      <form onSubmit={handleSubmit} noValidate>
        <div className="profile-list">
          {profileUrls.map((url, index) => (
            <ProfileInput
              key={index}
              index={index}
              value={url}
              onChange={(value) =>
                updateProfile(index, value)
              }
              onRemove={() => removeProfile(index)}
              canRemove={profileUrls.length > 1}
            />
          ))}
        </div>

        <button
          type="button"
          className="add-profile-btn"
          onClick={addProfile}
        >
          <Plus size={19} />
          Add another profile
        </button>

        <div className="additional-info">
          <label htmlFor="additional-information">
            Additional information
            <span> (optional)</span>
          </label>

          <textarea
            id="additional-information"
            rows={3}
            placeholder="Public information you voluntarily wish to include..."
            value={additionalInformation}
            onChange={(event) => {
              setAdditionalInformation(event.target.value)
            }}
          />
        </div>

        {error && (
          <div className="form-error" role="alert">
            <AlertCircle size={19} />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          className="analyse-btn"
        >
          <ScanSearch size={21} />
          Analyse Footprint
        </button>

        <div className="privacy-note">
          <ShieldCheck size={17} />
          <p>
            Submit only public profiles you are
            authorised to investigate. Automated
            collection may be unavailable on some
            platforms.
          </p>
        </div>
      </form>
    </section>
  )
}

export default ScannerForm

