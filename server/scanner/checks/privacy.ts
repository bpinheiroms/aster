import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

interface TrackerInfo {
  name: string;
  patterns: RegExp[];
  category: "analytics" | "ads" | "social" | "other";
}

const KNOWN_TRACKERS: TrackerInfo[] = [
  { name: "Google Analytics", patterns: [/google-analytics\.com\/analytics/i, /gtag\(/i, /GoogleAnalyticsObject/i, /\/gtag\/js/i], category: "analytics" },
  { name: "Google Tag Manager", patterns: [/googletagmanager\.com/i, /gtm\.js/i], category: "analytics" },
  { name: "Facebook Pixel", patterns: [/connect\.facebook\.net/i, /fbq\s*\(/i, /facebook\.com\/tr/i], category: "social" },
  { name: "Hotjar", patterns: [/static\.hotjar\.com/i, /hotjar/i], category: "analytics" },
  { name: "Mixpanel", patterns: [/cdn\.mxpnl\.com/i, /mixpanel/i], category: "analytics" },
  { name: "Segment", patterns: [/cdn\.segment\.com/i, /analytics\.js/i], category: "analytics" },
  { name: "Amplitude", patterns: [/cdn\.amplitude\.com/i, /amplitude/i], category: "analytics" },
  { name: "Heap", patterns: [/heap-\d+\.js/i, /heapanalytics\.com/i], category: "analytics" },
  { name: "Twitter/X Pixel", patterns: [/platform\.twitter\.com/i, /static\.ads-twitter\.com/i, /t\.co\/i/i], category: "social" },
  { name: "LinkedIn Insight", patterns: [/snap\.licdn\.com/i, /linkedin\.com\/px/i], category: "social" },
  { name: "TikTok Pixel", patterns: [/analytics\.tiktok\.com/i, /ttq\.load/i], category: "social" },
  { name: "Pinterest Tag", patterns: [/pintrk/i, /ct\.pinterest\.com/i], category: "social" },
  { name: "Microsoft Clarity", patterns: [/clarity\.ms/i], category: "analytics" },
  { name: "AdSense", patterns: [/pagead2\.googlesyndication\.com/i, /adsbygoogle/i], category: "ads" },
  { name: "DoubleClick", patterns: [/doubleclick\.net/i], category: "ads" },
  { name: "Criteo", patterns: [/static\.criteo\.net/i, /criteo/i], category: "ads" },
  { name: "Matomo/Piwik", patterns: [/matomo\.js/i, /piwik\.js/i], category: "analytics" },
  { name: "Plausible", patterns: [/plausible\.io/i], category: "analytics" },
];

const FINGERPRINTING_PATTERNS = [
  { pattern: /canvas.*toDataURL|toDataURL.*canvas/i, name: "Canvas fingerprinting" },
  { pattern: /getContext\s*\(\s*['"]webgl['"]\s*\)/i, name: "WebGL fingerprinting" },
  { pattern: /AudioContext|webkitAudioContext/i, name: "AudioContext fingerprinting" },
  { pattern: /navigator\.plugins/i, name: "Plugin enumeration" },
  { pattern: /navigator\.hardwareConcurrency/i, name: "Hardware fingerprinting" },
  { pattern: /screen\.colorDepth|screen\.pixelDepth/i, name: "Screen fingerprinting" },
  { pattern: /Intl\.DateTimeFormat\(\)\.resolvedOptions\(\)\.timeZone/i, name: "Timezone fingerprinting" },
];

const COOKIE_CONSENT_PATTERNS = [
  /cookie.?consent/i,
  /cookie.?banner/i,
  /cookie.?notice/i,
  /cookie.?policy/i,
  /gdpr/i,
  /CookieConsent/i,
  /cookie.?law/i,
  /onetrust/i,
  /cookiebot/i,
  /quantcast/i,
  /klaro/i,
  /tarteaucitron/i,
  /cc-window/i,
  /cookie.?accept/i,
];

const PRIVACY_POLICY_PATTERNS = [
  /href=["'][^"']*privacy[\w-]*["']/i,
  /href=["'][^"']*datenschutz["']/i,
  /privacy.?policy/i,
  /data.?protection/i,
];

export async function checkPrivacy(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html: string;
  let resp: Response;
  try {
    resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  // Detect trackers
  const detectedTrackers: { name: string; category: string }[] = [];
  for (const tracker of KNOWN_TRACKERS) {
    for (const pattern of tracker.patterns) {
      if (pattern.test(html)) {
        detectedTrackers.push({ name: tracker.name, category: tracker.category });
        break;
      }
    }
  }

  if (detectedTrackers.length > 0) {
    const byCategory = new Map<string, string[]>();
    for (const t of detectedTrackers) {
      if (!byCategory.has(t.category)) byCategory.set(t.category, []);
      byCategory.get(t.category)!.push(t.name);
    }
    const summary = [...byCategory.entries()]
      .map(([cat, names]) => `${cat}: ${names.join(", ")}`)
      .join("; ");

    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Privacy",
        title: `${detectedTrackers.length} tracking service(s) detected`,
        description: `The page includes ${detectedTrackers.length} tracking services/pixels. These collect user behavior data and may have privacy implications.`,
        evidence: `Trackers: ${summary}`,
        remediation:
          "Ensure all trackers are disclosed in the privacy policy and that proper consent is obtained (GDPR, CCPA).",
        cwe_id: "CWE-359",
      })
    );

    if (detectedTrackers.length > 5) {
      findings.push(
        makeFinding({
          severity: "LOW",
          category: "Privacy",
          title: "Excessive number of trackers",
          description: `The page loads ${detectedTrackers.length} different tracking services, which may be excessive and impact user privacy and page performance.`,
          evidence: `${detectedTrackers.length} trackers: ${detectedTrackers.map((t) => t.name).join(", ")}`,
          remediation: "Audit trackers and remove unnecessary ones. Consolidate analytics where possible.",
          cwe_id: "CWE-359",
        })
      );
    }
  }

  // Check for cookie consent mechanism
  const hasCookieConsent = COOKIE_CONSENT_PATTERNS.some((p) => p.test(html));

  if (!hasCookieConsent && detectedTrackers.length > 0) {
    findings.push(
      makeFinding({
        severity: "MEDIUM",
        category: "Privacy",
        title: "Tracking without visible cookie consent mechanism",
        description:
          "The page loads tracking scripts but no cookie consent banner/mechanism was detected. This may violate GDPR, ePrivacy, and similar regulations.",
        evidence: `Trackers found: ${detectedTrackers.map((t) => t.name).join(", ")}\nCookie consent mechanism: not detected`,
        remediation:
          "Implement a cookie consent management platform (CMP) that loads tracking scripts only after user consent.",
        cwe_id: "CWE-359",
      })
    );
  } else if (hasCookieConsent) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Privacy",
        title: "Cookie consent mechanism detected",
        description: "A cookie consent banner or mechanism was detected on the page.",
        evidence: "Cookie consent pattern found in page source",
        remediation: "Ensure the consent mechanism properly blocks tracking until consent is given.",
        cwe_id: "CWE-359",
      })
    );
  }

  // Check for privacy policy link
  const hasPrivacyPolicy = PRIVACY_POLICY_PATTERNS.some((p) => p.test(html));
  if (!hasPrivacyPolicy) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Privacy",
        title: "No privacy policy link detected",
        description:
          "No link to a privacy policy was found on the page. A privacy policy is required by most data protection regulations.",
        evidence: "No privacy policy link pattern found in page HTML",
        remediation:
          "Add a visible link to a comprehensive privacy policy that discloses data collection practices.",
        cwe_id: "CWE-359",
      })
    );
  }

  // P3P header (legacy but still checked)
  const p3p = resp.headers.get("p3p");
  if (p3p) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Privacy",
        title: "Legacy P3P header present",
        description:
          "The P3P (Platform for Privacy Preferences) header is present. P3P is deprecated and no longer supported by modern browsers.",
        evidence: `P3P: ${p3p}`,
        remediation: "The P3P header can be removed as it is no longer effective.",
        cwe_id: "CWE-359",
      })
    );
  }

  // DNT response header
  const dnt = resp.headers.get("tk") ?? resp.headers.get("dnt");
  if (dnt) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Privacy",
        title: "Do-Not-Track response header present",
        description: "The server sends a tracking status header, indicating it acknowledges DNT preferences.",
        evidence: `Tracking header: ${dnt}`,
        remediation: "No action needed.",
        cwe_id: "CWE-359",
      })
    );
  }

  // Check for fingerprinting scripts
  const detectedFingerprinting: string[] = [];
  for (const { pattern, name } of FINGERPRINTING_PATTERNS) {
    if (pattern.test(html)) {
      detectedFingerprinting.push(name);
    }
  }

  if (detectedFingerprinting.length >= 2) {
    findings.push(
      makeFinding({
        severity: "LOW",
        category: "Privacy",
        title: `Potential browser fingerprinting detected`,
        description: `The page contains JavaScript patterns commonly associated with browser fingerprinting: ${detectedFingerprinting.join(", ")}. Multiple fingerprinting techniques suggest active user tracking.`,
        evidence: `Fingerprinting techniques: ${detectedFingerprinting.join(", ")}`,
        remediation:
          "If fingerprinting is used, disclose it in the privacy policy and ensure proper consent. Consider less invasive alternatives.",
        cwe_id: "CWE-359",
      })
    );
  }

  return findings;
}
