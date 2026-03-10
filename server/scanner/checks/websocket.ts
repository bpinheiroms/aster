import type { Finding } from "../types";
import { makeFinding, safeFetch } from "../utils";

const WS_URL_REGEX = /(?:wss?):\/\/[^\s"'`<>)\]},;]+/gi;
const SOCKET_IO_REGEX = /\/socket\.io\//i;
const SOCKJS_REGEX = /\/sockjs\//i;
const WS_CONSTRUCTOR_REGEX = /new\s+WebSocket\s*\(/gi;
const WS_FRAMEWORKS = [
  { pattern: /socket\.io/i, name: "Socket.IO" },
  { pattern: /sockjs/i, name: "SockJS" },
  { pattern: /signalr/i, name: "SignalR" },
  { pattern: /stompjs|stomp\.js/i, name: "STOMP.js" },
  { pattern: /phoenix\.?socket/i, name: "Phoenix Channels" },
  { pattern: /actioncable/i, name: "ActionCable" },
  { pattern: /graphql-ws/i, name: "GraphQL WebSocket" },
];

export async function checkWebsocket(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];

  let html: string;
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  // Find WebSocket URLs in page source
  const wsUrls = new Set<string>();
  let match: RegExpExecArray | null;

  WS_URL_REGEX.lastIndex = 0;
  while ((match = WS_URL_REGEX.exec(html)) !== null) {
    wsUrls.add(match[0]);
  }

  // Find WebSocket constructor usage
  WS_CONSTRUCTOR_REGEX.lastIndex = 0;
  const wsConstructorCount = (html.match(WS_CONSTRUCTOR_REGEX) ?? []).length;

  // Detect WS frameworks
  const detectedFrameworks: string[] = [];
  for (const { pattern, name } of WS_FRAMEWORKS) {
    if (pattern.test(html)) {
      detectedFrameworks.push(name);
    }
  }

  // Check for Socket.IO endpoint
  const hasSocketIo = SOCKET_IO_REGEX.test(html);
  const hasSockJs = SOCKJS_REGEX.test(html);

  // Check for unencrypted WebSocket connections
  const wsInsecure = [...wsUrls].filter((u) => u.startsWith("ws://"));
  const wsSecure = [...wsUrls].filter((u) => u.startsWith("wss://"));

  if (wsInsecure.length > 0) {
    findings.push(
      makeFinding({
        severity: "HIGH",
        category: "WebSocket Security",
        title: `Unencrypted WebSocket (ws://) connections found`,
        description:
          "The page references unencrypted WebSocket URLs (ws://). Data sent over ws:// can be intercepted by man-in-the-middle attackers, potentially exposing sensitive real-time data.",
        evidence: `Insecure WebSocket URLs: ${wsInsecure.slice(0, 5).join(", ")}`,
        remediation:
          "Use wss:// (WebSocket Secure) instead of ws:// for all WebSocket connections.",
        cwe_id: "CWE-319",
      })
    );
  }

  if (wsSecure.length > 0) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "WebSocket Security",
        title: `${wsSecure.length} secure WebSocket endpoint(s) discovered`,
        description:
          "Encrypted WebSocket (wss://) endpoints were found in the page source.",
        evidence: `WebSocket URLs: ${wsSecure.slice(0, 5).join(", ")}`,
        remediation:
          "Ensure WebSocket endpoints validate authentication tokens and implement proper authorization checks.",
        cwe_id: "CWE-319",
      })
    );
  }

  // Socket.IO endpoint discovery
  if (hasSocketIo) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "WebSocket Security",
        title: "Socket.IO framework detected",
        description:
          "The application uses Socket.IO for real-time communication. Socket.IO endpoints (/socket.io/) should be properly secured with authentication.",
        evidence: "Socket.IO references found in page source",
        remediation:
          "Ensure Socket.IO connections require authentication. Use namespaces and rooms for access control. Validate all incoming events.",
        cwe_id: "CWE-306",
      })
    );

    // Try to discover the Socket.IO endpoint
    try {
      const parsed = new URL(url);
      const socketUrl = `${parsed.origin}/socket.io/?EIO=4&transport=polling`;
      const resp = await safeFetch(socketUrl);
      if (resp.ok) {
        const body = await resp.text();
        findings.push(
          makeFinding({
            severity: "MEDIUM",
            category: "WebSocket Security",
            title: "Socket.IO endpoint accessible without authentication",
            description:
              "The Socket.IO polling endpoint is accessible without authentication. This may allow unauthorized clients to establish WebSocket connections.",
            evidence: `GET ${socketUrl} returned status ${resp.status}\nResponse preview: ${body.substring(0, 100)}`,
            remediation:
              "Implement authentication middleware for Socket.IO connections. Verify tokens before allowing connections.",
            cwe_id: "CWE-306",
          })
        );
      }
    } catch {
      // endpoint not accessible
    }
  }

  if (hasSockJs) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "WebSocket Security",
        title: "SockJS framework detected",
        description: "The application uses SockJS for WebSocket-like communication with fallback transports.",
        evidence: "SockJS references found in page source",
        remediation: "Ensure SockJS endpoints require authentication and validate all messages.",
        cwe_id: "CWE-306",
      })
    );
  }

  // Detected frameworks summary
  if (detectedFrameworks.length > 0 && !hasSocketIo && !hasSockJs) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "WebSocket Security",
        title: `WebSocket framework(s) detected: ${detectedFrameworks.join(", ")}`,
        description: `The page references the following WebSocket/real-time framework(s): ${detectedFrameworks.join(", ")}.`,
        evidence: `Frameworks: ${detectedFrameworks.join(", ")}`,
        remediation: "Ensure all real-time communication endpoints implement proper authentication and input validation.",
        cwe_id: "CWE-306",
      })
    );
  }

  // WebSocket constructor usage without visible URLs
  if (wsConstructorCount > 0 && wsUrls.size === 0) {
    findings.push(
      makeFinding({
        severity: "INFO",
        category: "WebSocket Security",
        title: `WebSocket constructor used ${wsConstructorCount} time(s)`,
        description:
          "The page uses the WebSocket constructor but URLs are dynamically constructed (not visible in static source). The actual WebSocket endpoints could not be determined from static analysis.",
        evidence: `${wsConstructorCount} 'new WebSocket(' occurrence(s) found`,
        remediation:
          "Ensure dynamically constructed WebSocket URLs use wss:// and that endpoints require authentication.",
        cwe_id: "CWE-319",
      })
    );
  }

  return findings;
}
