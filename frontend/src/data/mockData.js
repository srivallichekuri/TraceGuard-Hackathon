
const mockData = {
  success: true,

  scan_summary: {
    total_profiles: 3,
    successful_scans: 2,
    failed_scans: 1,
  },

  profile_results: [
    {
      platform: 'github',
      profile_url: 'https://github.com/example',
      status: 'success',
    },
    {
      platform: 'linkedin',
      profile_url: 'https://www.linkedin.com/in/example',
      status: 'unavailable',
    },
    {
      platform: 'reddit',
      profile_url: 'https://www.reddit.com/user/example',
      status: 'success',
    },
  ],

  exposure_score: 65,

  risk_level: 'HIGH',

  findings: [
    {
      type: 'Public Email',
      severity: 'MEDIUM',
      description:
        'A publicly accessible email address was identified in the synthetic profile data.',
      source: 'GitHub',
      confidence: 'HIGH',
      recommendation:
        'Review public email visibility and remove unnecessary contact information.',
    },
    {
      type: 'Potential Credential Exposure',
      severity: 'HIGH',
      description:
        'A synthetic repository contains a pattern resembling an API credential. The sensitive value has been redacted.',
      source: 'GitHub',
      confidence: 'MEDIUM',
      recommendation:
        'Review repository contents and rotate any genuinely exposed credentials.',
    },
    {
      type: 'Public Personal Information',
      severity: 'LOW',
      description:
        'The synthetic profile contains publicly visible personal interests and biographical information.',
      source: 'Reddit',
      confidence: 'HIGH',
      recommendation:
        'Limit unnecessary personal information in public profiles.',
    },
    {
      type: 'Repository Information Exposure',
      severity: 'MEDIUM',
      description:
        'Public repository descriptions reveal technical interests and project information.',
      source: 'GitHub',
      confidence: 'HIGH',
      recommendation:
        'Review repository descriptions for unnecessary sensitive details.',
    },
  ],

  correlations: [
    {
      title: 'Combined Public Information',
      description:
        'Public technical interests and contact information across the synthetic GitHub and Reddit profiles could increase exposure to personalised social engineering.',
      platforms: ['GitHub', 'Reddit'],
      confidence: 'MEDIUM',
    },
  ],

  attack_scenarios: [
    {
      title: 'Targeted Phishing',
      description:
        'Public contact information combined with technical interests could increase the risk of personalised phishing messages.',
      recommendations: [
        'Verify unexpected messages independently.',
        'Enable multifactor authentication.',
      ],
    },
    {
      title: 'Potential Credential Misuse',
      description:
        'If a publicly exposed credential were genuine and active, it could potentially allow unauthorised access to associated services.',
      recommendations: [
        'Review potentially exposed credentials.',
        'Revoke and rotate confirmed exposed keys.',
      ],
    },
  ],

  recommendations: [
    'Review publicly visible contact information.',
    'Enable multifactor authentication.',
    'Remove unnecessary personal information.',
    'Review public repositories for sensitive data.',
    'Rotate any confirmed exposed credentials.',
    'Regularly review your digital footprint.',
  ],
}

export default mockData
