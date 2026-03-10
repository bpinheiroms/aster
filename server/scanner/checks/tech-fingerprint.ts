import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

interface TechSignature {
  name: string;
  patterns: {
    headers?: Record<string, RegExp>;
    html?: RegExp[];
    meta?: { name: RegExp; content?: RegExp }[];
  };
}

const TECH_SIGNATURES: TechSignature[] = [
  {
    name: "Nginx",
    patterns: { headers: { server: /nginx/i } },
  },
  {
    name: "Apache",
    patterns: { headers: { server: /apache/i } },
  },
  {
    name: "Cloudflare",
    patterns: { headers: { server: /cloudflare/i, "cf-ray": /.+/ } },
  },
  {
    name: "IIS",
    patterns: { headers: { server: /microsoft-iis/i } },
  },
  {
    name: "Express.js",
    patterns: { headers: { "x-powered-by": /express/i } },
  },
  {
    name: "PHP",
    patterns: { headers: { "x-powered-by": /php/i } },
  },
  {
    name: "ASP.NET",
    patterns: { headers: { "x-powered-by": /asp\.net/i, "x-aspnet-version": /.+/ } },
  },
  {
    name: "Next.js",
    patterns: {
      headers: { "x-powered-by": /next\.js/i },
      html: [/__NEXT_DATA__/, /_next\/static/],
    },
  },
  {
    name: "React",
    patterns: { html: [/__REACT_DEVTOOLS_GLOBAL_HOOK__/, /data-reactroot/, /react\.production\.min\.js/, /react-dom/] },
  },
  {
    name: "Vue.js",
    patterns: { html: [/vue\.runtime/, /data-v-[a-f0-9]/, /Vue\.js/, /__VUE__/] },
  },
  {
    name: "Angular",
    patterns: { html: [/ng-version=/, /angular\.min\.js/, /ng-app/, /\[\(ngModel\)\]/] },
  },
  {
    name: "WordPress",
    patterns: {
      html: [/wp-content/, /wp-includes/, /wp-json/],
      meta: [{ name: /generator/i, content: /wordpress/i }],
    },
  },
  {
    name: "Drupal",
    patterns: {
      html: [/drupal\.js/, /Drupal\.settings/],
      meta: [{ name: /generator/i, content: /drupal/i }],
    },
  },
  {
    name: "jQuery",
    patterns: { html: [/jquery[\.-][\d\.]+\.min\.js/, /jquery\.min\.js/] },
  },
  {
    name: "Bootstrap",
    patterns: { html: [/bootstrap\.min\.css/, /bootstrap\.min\.js/] },
  },
  {
    name: "Varnish",
    patterns: { headers: { via: /varnish/i, "x-varnish": /.+/ } },
  },
  {
    name: "Vercel",
    patterns: { headers: { server: /vercel/i, "x-vercel-id": /.+/ } },
  },
  {
    name: "Netlify",
    patterns: { headers: { server: /netlify/i } },
  },
  {
    name: "AWS",
    patterns: { headers: { server: /amazons3|awselb|cloudfront/i, "x-amz-cf-id": /.+/ } },
  },
  {
    name: "Svelte/SvelteKit",
    patterns: { html: [/__sveltekit/, /svelte-[\w]+/] },
  },
  {
    name: "Nuxt.js",
    patterns: { html: [/__nuxt/, /_nuxt\//] },
  },
];

export async function checkTechFingerprint(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const detected = new Set<string>();
  const evidenceMap = new Map<string, string[]>();

  const resp = await safeFetch(url);
  const body = await resp.text();

  for (const tech of TECH_SIGNATURES) {
    let matched = false;
    const evidence: string[] = [];

    // Check headers
    if (tech.patterns.headers) {
      for (const [header, pattern] of Object.entries(tech.patterns.headers)) {
        const value = resp.headers.get(header);
        if (value && pattern.test(value)) {
          matched = true;
          evidence.push(`Header ${header}: ${value}`);
        }
      }
    }

    // Check HTML patterns
    if (tech.patterns.html) {
      for (const pattern of tech.patterns.html) {
        if (pattern.test(body)) {
          matched = true;
          evidence.push(`HTML pattern match: ${pattern.source}`);
          break; // One match is enough
        }
      }
    }

    // Check meta tags
    if (tech.patterns.meta) {
      const metaRegex = /<meta[^>]+>/gi;
      const metas = body.match(metaRegex) || [];
      for (const meta of metas) {
        for (const sig of tech.patterns.meta) {
          const nameMatch = meta.match(/name=["']([^"']+)["']/i);
          const contentMatch = meta.match(/content=["']([^"']+)["']/i);
          if (nameMatch && sig.name.test(nameMatch[1])) {
            if (!sig.content || (contentMatch && sig.content.test(contentMatch[1]))) {
              matched = true;
              evidence.push(`Meta tag: ${meta.substring(0, 100)}`);
            }
          }
        }
      }
    }

    if (matched && !detected.has(tech.name)) {
      detected.add(tech.name);
      evidenceMap.set(tech.name, evidence);
    }
  }

  // Check additional headers for technology info
  const techHeaders = ["server", "x-powered-by", "via", "x-generator"];
  for (const h of techHeaders) {
    const v = resp.headers.get(h);
    if (v && !detected.has(v)) {
      // Already reported above via signatures, no need to double-report
    }
  }

  if (detected.size > 0) {
    const techList = Array.from(detected).join(", ");
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "Technology Fingerprint",
        title: `Detected technologies: ${techList}`,
        description: `The following technologies were identified on the target: ${techList}. This information can help attackers look for version-specific vulnerabilities.`,
        evidence: Array.from(evidenceMap.entries())
          .map(([name, ev]) => `${name}: ${ev.join("; ")}`)
          .join("\n"),
        remediation:
          "Where possible, remove or obfuscate technology identifiers from headers, HTML, and meta tags.",
        cwe_id: "CWE-200",
      })
    );
  }

  return findings;
}
