/**
 * AI-powered real-time vulnerability analysis via OpenRouter (Gemini 2.5 Flash)
 */

const OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions";
const MODEL = "google/gemini-2.5-flash";

// API key is set via setApiKey() from the Worker/DO env binding
let _apiKey = "";
export function setApiKey(key: string) { _apiKey = key; }
function getApiKey(): string {
  // Support Workers env (set via setApiKey), process.env, and Bun.env
  return _apiKey || (typeof process !== "undefined" ? process.env?.OPENROUTER_API_KEY : "") || "";
}

export interface TokenUsage {
  input: number;
  output: number;
}

export interface AiAction {
  type:
    | "xss_test"           // Inject XSS payloads in inputs/params
    | "sqli_test"          // SQL injection on form fields
    | "csrf_test"          // Check forms for CSRF tokens
    | "auth_test"          // Access page without cookies
    | "idor_test"          // Manipulate IDs in URL
    | "api_probe"          // Probe API endpoints
    | "form_test"          // Test form security (autocomplete, validation)
    | "open_redirect"      // Test URL params for open redirect
    | "path_traversal"     // Test for directory traversal (../../)
    | "cors_test"          // Test CORS misconfiguration
    | "clickjacking_test"  // Check X-Frame-Options / frame-ancestors
    | "sensitive_exposure" // Search JS/HTML for secrets, keys, tokens
    | "jwt_test"           // Decode and inspect JWT tokens
    | "session_test"       // Test session fixation / cookie flags
    | "rate_limit_test"    // Rapid-fire requests to test rate limiting
    | "command_injection"  // OS command injection on inputs
    | "file_upload_test"   // Test file upload restrictions
    | "graphql_test"       // GraphQL introspection / injection
    | "websocket_test"     // WebSocket security checks
    | "prototype_pollution" // JS prototype pollution
    | "subdomain_enum"     // Discover subdomains
    | "error_disclosure"   // Trigger errors to expose stack traces
    | "header_check"       // Verify security headers
    | "cookie_test";       // Verify cookie attributes
  target: string;
  payload?: string;
  description: string;
}

export interface AiAnalysisResult {
  vulnerabilities: Array<{
    type: string;
    severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
    title: string;
    description: string;
    evidence: string;
    remediation: string;
    cwe_id: string;
  }>;
  actions: AiAction[];
  suggestions: string[];
  summary: string;
  tokensUsed?: TokenUsage;
}

interface ModelResponse {
  content: string;
  tokensUsed: TokenUsage;
}

async function callModel(prompt: string, maxTokens: number, timeoutMs: number): Promise<ModelResponse> {
  const apiKey = getApiKey();
  if (!apiKey) return { content: "", tokensUsed: { input: 0, output: 0 } };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const resp = await fetch(OPENROUTER_URL, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Authorization": `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        "HTTP-Referer": "https://aster.dev",
        "X-Title": "Aster Pentest",
      },
      body: JSON.stringify({
        model: MODEL,
        messages: [{ role: "user", content: prompt }],
        temperature: 0.3,
        max_tokens: maxTokens,
      }),
    });
    clearTimeout(timeout);

    if (!resp.ok) {
      const errBody = await resp.text().catch(() => "");
      console.error(`[AI] ${MODEL} failed: ${resp.status} ${errBody.slice(0, 200)}`);
      return { content: "", tokensUsed: { input: 0, output: 0 } };
    }

    const data = await resp.json() as any;
    const msg = data.choices?.[0]?.message;
    let content = msg?.content || "";

    // Extract real token usage from OpenRouter response
    const tokensUsed: TokenUsage = {
      input: data.usage?.prompt_tokens || 0,
      output: data.usage?.completion_tokens || 0,
    };

    // Gemini may return content in reasoning field
    if (!content && msg?.reasoning) {
      const reasoningJson = msg.reasoning.match(/\{[\s\S]*\}/);
      if (reasoningJson) content = reasoningJson[0];
    }

    if (content) {
      console.log(`[AI] ${MODEL} responded (${content.length} chars, ${tokensUsed.input}in/${tokensUsed.output}out tokens)`);
    }
    return { content, tokensUsed };
  } catch (e) {
    clearTimeout(timeout);
    console.error(`[AI] ${MODEL} error:`, e);
    return { content: "", tokensUsed: { input: 0, output: 0 } };
  }
}

function extractJson(content: string): string {
  let s = content;
  s = s.replace(/<think>[\s\S]*?<\/think>/g, "").trim();
  const codeBlock = s.match(/```(?:json)?\s*([\s\S]*?)```/);
  if (codeBlock) s = codeBlock[1].trim();
  const jsonMatch = s.match(/\{[\s\S]*\}/);
  return jsonMatch ? jsonMatch[0] : s;
}

export async function analyzePageWithAi(
  context: {
    url: string;
    html: string;
    cookies: Array<{ name: string; value: string; httpOnly?: boolean; secure?: boolean; sameSite?: string }>;
    localStorage: Record<string, string>;
    networkRequests: Array<{ url: string; method: string; status: number; headers: Record<string, string> }>;
    forms: Array<{ action: string; method: string; inputs: string[] }>;
    links: string[];
    pageTitle: string;
    consoleLogs: string[];
  }
): Promise<AiAnalysisResult> {
  const apiKey = getApiKey();
  if (!apiKey) {
    return { vulnerabilities: [], actions: [], suggestions: ["No OpenRouter API key configured"], summary: "AI analysis unavailable" };
  }

  const truncatedHtml = context.html.length > 8000 ? context.html.slice(0, 8000) + "..." : context.html;

  const prompt = `You are a senior penetration tester analyzing a web page for security vulnerabilities.
Analyze the following page data and identify ALL security issues. Be thorough but avoid false positives.

## Page: ${context.url}
Title: ${context.pageTitle}

## HTML (truncated):
\`\`\`html
${truncatedHtml}
\`\`\`

## Cookies (${context.cookies.length}):
${context.cookies.map(c => `- ${c.name}: httpOnly=${c.httpOnly}, secure=${c.secure}, sameSite=${c.sameSite}`).join("\n")}

## LocalStorage Keys:
${Object.keys(context.localStorage).join(", ") || "empty"}

## Network Requests (${context.networkRequests.length}):
${context.networkRequests.slice(0, 20).map(r => `- ${r.method} ${r.url} → ${r.status}`).join("\n")}

## Forms:
${context.forms.map(f => `- ${f.method} ${f.action} [${f.inputs.join(", ")}]`).join("\n") || "none"}

## Links found: ${context.links.length}
${context.links.slice(0, 20).join("\n")}

## Console Logs:
${context.consoleLogs.slice(0, 10).join("\n") || "none"}

Respond in JSON format ONLY (no markdown, no explanation outside JSON):
{
  "vulnerabilities": [
    {
      "type": "XSS|SQLi|CSRF|IDOR|...",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
      "title": "Short description",
      "description": "Detailed explanation of the vulnerability",
      "evidence": "Specific evidence from the page data",
      "remediation": "How to fix it",
      "cwe_id": "CWE-XXX"
    }
  ],
  "actions": [
    {
      "type": "one of: xss_test, sqli_test, csrf_test, auth_test, idor_test, api_probe, form_test, open_redirect, path_traversal, cors_test, clickjacking_test, sensitive_exposure, jwt_test, session_test, rate_limit_test, command_injection, file_upload_test, graphql_test, websocket_test, prototype_pollution, subdomain_enum, error_disclosure, header_check, cookie_test",
      "target": "CSS selector for input fields, URL to test, or API endpoint",
      "payload": "specific test payload to inject (optional)",
      "description": "what this test will verify"
    }
  ],
  "suggestions": ["High-level observations for the report"],
  "summary": "Brief security assessment of this page"
}`;

  try {
    const { content, tokensUsed } = await callModel(prompt, 4096, 30_000);

    if (!content) {
      return { vulnerabilities: [], actions: [], suggestions: [], summary: "AI unavailable" };
    }

    const jsonStr = extractJson(content);
    const result = JSON.parse(jsonStr) as AiAnalysisResult;

    if (!Array.isArray(result.vulnerabilities)) result.vulnerabilities = [];
    if (!Array.isArray(result.actions)) result.actions = [];
    if (!Array.isArray(result.suggestions)) result.suggestions = [];
    if (!result.summary) result.summary = "";

    result.tokensUsed = tokensUsed;
    return result;
  } catch (err) {
    console.error(`[AI] Analysis failed:`, err);
    return { vulnerabilities: [], actions: [], suggestions: [], summary: `AI analysis failed: ${err}` };
  }
}

/**
 * AI navigation suggestion - what to click/explore next
 */
export async function getAiNavigationSuggestion(
  context: {
    url: string;
    visitedUrls: string[];
    availableLinks: string[];
    forms: Array<{ action: string; method: string; inputs: string[] }>;
    pageTitle: string;
  }
): Promise<{ nextActions: Array<{ type: "click" | "navigate" | "form" | "api"; target: string; reason: string }>; tokensUsed?: TokenUsage }> {
  const apiKey = getApiKey();
  if (!apiKey) return { nextActions: [] };

  const prompt = `You are an AI pentester deciding what to explore next on a web application.

Current page: ${context.url} (${context.pageTitle})
Already visited: ${context.visitedUrls.slice(-10).join(", ")}

Available links (${context.availableLinks.length}):
${context.availableLinks.slice(0, 30).join("\n")}

Forms on page:
${context.forms.map(f => `- ${f.method} ${f.action} [${f.inputs.join(", ")}]`).join("\n") || "none"}

Pick the TOP 5 most interesting targets for security testing. Prioritize:
1. Admin/settings/profile pages
2. API endpoints
3. Forms with file uploads or sensitive data
4. Pages with authentication/authorization logic
5. Pages that might have IDOR, privilege escalation, or data exposure

Respond in JSON ONLY:
{
  "nextActions": [
    { "type": "navigate|click|form|api", "target": "url or selector", "reason": "why this is interesting" }
  ]
}`;

  try {
    const { content, tokensUsed } = await callModel(prompt, 2048, 15_000);
    if (!content) return { nextActions: [] };

    const jsonStr = extractJson(content);
    const parsed = JSON.parse(jsonStr);
    return { ...parsed, tokensUsed };
  } catch {
    return { nextActions: [] };
  }
}
