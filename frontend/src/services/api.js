
const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  'http://127.0.0.1:5000'
).replace(/\/+$/, '')

export const IS_DEMO_MODE =
  import.meta.env.VITE_DEMO_MODE !== 'false'

async function apiRequest(endpoint, options = {}) {
  let response

  try {
    response = await fetch(
      `${API_BASE_URL}${endpoint}`,
      options
    )
  } catch {
    throw new Error(
      'Unable to connect to the TraceGuard backend. ' +
      'Please check whether the server is running.'
    )
  }

  let data

  try {
    data = await response.json()
  } catch {
    throw new Error(
      'The backend returned an invalid response.'
    )
  }

  if (!response.ok || data?.success !== true) {
    throw new Error(
      typeof data?.error === 'string'
        ? data.error
        : `Request failed (${response.status}).`
    )
  }

  return data
}

export async function checkBackendHealth() {
  return apiRequest('/api/health')
}

export async function scanProfiles(requestData) {
  return apiRequest('/api/scan', {
    method: 'POST',

    headers: {
      'Content-Type': 'application/json',
    },

    body: JSON.stringify({
      profile_urls: requestData.profile_urls,
      additional_information:
        requestData.additional_information || '',
    }),
  })
}
