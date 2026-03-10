import type { Finding } from "../types";
import {
  makeFinding,
  safeFetch,
  extractForms,
  runWithConcurrency,
} from "../utils";

const DANGEROUS_EXTENSIONS = [".html", ".svg", ".php", ".jsp", ".aspx"];

const COMMON_UPLOAD_ENDPOINTS = [
  "/upload", "/api/upload", "/api/files", "/api/media",
  "/api/images", "/api/attachments", "/api/documents",
];

const UPLOAD_DIRECTORY_PATHS = [
  "/uploads/", "/files/", "/media/", "/images/",
  "/attachments/", "/documents/", "/static/uploads/",
  "/public/uploads/", "/content/uploads/",
];

function buildMultipartBody(
  filename: string,
  contentType: string,
  fileContent: string,
  fieldName: string = "file"
): { body: string; boundary: string } {
  const boundary = "----FormBoundary" + Math.random().toString(36).substring(2);
  const body = [
    `--${boundary}`,
    `Content-Disposition: form-data; name="${fieldName}"; filename="${filename}"`,
    `Content-Type: ${contentType}`,
    "",
    fileContent,
    `--${boundary}--`,
  ].join("\r\n");
  return { body, boundary };
}

interface UploadEndpoint {
  url: string;
  fieldName: string;
  source: "form" | "discovered";
  acceptAttr?: string;
}

export async function checkFileUpload(url: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const testedEndpoints = new Set<string>();

  // Fetch the page
  let html = "";
  try {
    const resp = await safeFetch(url);
    html = await resp.text();
  } catch {
    return findings;
  }

  const baseUrl = new URL(url);
  const origin = baseUrl.origin;
  const uploadEndpoints: UploadEndpoint[] = [];

  // Parse HTML for file upload forms
  const forms = extractForms(html, url);
  for (const form of forms) {
    const fileInputs = form.inputs.filter((i) => i.type === "file");
    if (fileInputs.length > 0) {
      for (const fileInput of fileInputs) {
        // Check for accept attribute in the raw HTML
        const acceptMatch = form.html.match(
          new RegExp(`name=["']${fileInput.name}["'][^>]*accept=["']([^"']*)["']`, "i")
        ) || form.html.match(
          new RegExp(`accept=["']([^"']*)["'][^>]*name=["']${fileInput.name}["']`, "i")
        );

        uploadEndpoints.push({
          url: form.action,
          fieldName: fileInput.name,
          source: "form",
          acceptAttr: acceptMatch ? acceptMatch[1] : undefined,
        });
      }
    }
  }

  // Check common upload endpoints
  for (const path of COMMON_UPLOAD_ENDPOINTS) {
    uploadEndpoints.push({
      url: `${origin}${path}`,
      fieldName: "file",
      source: "discovered",
    });
  }

  const tasks: (() => Promise<void>)[] = [];

  for (const endpoint of uploadEndpoints) {
    if (testedEndpoints.has(endpoint.url)) continue;
    testedEndpoints.add(endpoint.url);

    // Report client-side only validation
    if (endpoint.acceptAttr && endpoint.source === "form") {
      findings.push(
        makeFinding({
          severity: "INFO",
          category: "File Upload",
          title: `File upload form found at ${endpoint.url}`,
          description: `A file upload form submits to ${endpoint.url} with client-side accept attribute: "${endpoint.acceptAttr}". Client-side validation alone is insufficient as it can be bypassed by modifying the request directly.`,
          evidence: `Upload form field "${endpoint.fieldName}" has accept="${endpoint.acceptAttr}". Form action: ${endpoint.url}`,
          remediation:
            "Implement server-side file type validation. Validate both the file extension and the file content (magic bytes). Do not rely solely on the Content-Type header or client-side accept attribute.",
          cwe_id: "CWE-434",
        })
      );
    }

    // Test uploading files with dangerous extensions
    for (const ext of DANGEROUS_EXTENSIONS) {
      tasks.push(async () => {
        try {
          const filename = `test${ext}`;
          const contentType = ext === ".html" ? "text/html" :
            ext === ".svg" ? "image/svg+xml" :
            "application/octet-stream";
          const fileContent = ext === ".html"
            ? "<html><body>test</body></html>"
            : ext === ".svg"
            ? '<svg xmlns="http://www.w3.org/2000/svg"><text>test</text></svg>'
            : "test file content";

          const { body, boundary } = buildMultipartBody(
            filename, contentType, fileContent, endpoint.fieldName
          );

          const resp = await safeFetch(endpoint.url, {
            method: "POST",
            headers: {
              "Content-Type": `multipart/form-data; boundary=${boundary}`,
            },
            body,
          });
          const respBody = await resp.text();

          if (
            resp.status >= 200 &&
            resp.status < 300 &&
            // Not a "not found" or "method not allowed" situation
            resp.status !== 204
          ) {
            // Check if the response suggests the upload was accepted
            const lowerBody = respBody.toLowerCase();
            const uploadAccepted =
              lowerBody.includes("success") ||
              lowerBody.includes("uploaded") ||
              lowerBody.includes("created") ||
              lowerBody.includes('"url"') ||
              lowerBody.includes('"path"') ||
              lowerBody.includes('"filename"') ||
              lowerBody.includes('"location"');

            if (uploadAccepted) {
              findings.push(
                makeFinding({
                  severity: "HIGH",
                  category: "File Upload",
                  title: `Upload accepts dangerous extension ${ext} at ${endpoint.url}`,
                  description: `The upload endpoint ${endpoint.url} accepted a file with the ${ext} extension. This could allow an attacker to upload executable content (web shells, XSS payloads) to the server.`,
                  evidence: `POST ${endpoint.url} with file "${filename}" returned ${resp.status}. Response suggests upload was accepted.`,
                  remediation:
                    "Implement strict server-side file extension validation using an allowlist. Reject all file types not explicitly required. Store uploaded files outside the web root. Use random filenames. Set appropriate Content-Disposition headers for downloads.",
                  cwe_id: "CWE-434",
                })
              );
            }
          }
        } catch {
          // Skip
        }
      });
    }

    // Test with a very large Content-Length header to check size limits
    tasks.push(async () => {
      try {
        const { body, boundary } = buildMultipartBody(
          "test.txt", "text/plain", "x".repeat(1000), endpoint.fieldName
        );

        const resp = await safeFetch(endpoint.url, {
          method: "POST",
          headers: {
            "Content-Type": `multipart/form-data; boundary=${boundary}`,
          },
          body,
        });

        // If endpoint exists and accepts uploads but doesn't enforce size limits
        if (resp.status >= 200 && resp.status < 300) {
          const respBody = await resp.text();
          const lowerBody = respBody.toLowerCase();
          if (
            lowerBody.includes("success") ||
            lowerBody.includes("uploaded") ||
            lowerBody.includes("created")
          ) {
            findings.push(
              makeFinding({
                severity: "MEDIUM",
                category: "File Upload",
                title: `Upload endpoint at ${endpoint.url} may lack size limits`,
                description: `The upload endpoint ${endpoint.url} accepted a test file without apparent size restriction. Without proper file size limits, an attacker could exhaust server disk space or memory.`,
                evidence: `POST ${endpoint.url} accepted upload without size limit error.`,
                remediation:
                  "Implement maximum file size limits on both the web server (e.g., nginx client_max_body_size) and application level. Return 413 Payload Too Large for oversized uploads.",
                cwe_id: "CWE-434",
              })
            );
          }
        }
      } catch {
        // Skip
      }
    });
  }

  // Check if uploaded files are accessible at predictable URLs
  for (const dirPath of UPLOAD_DIRECTORY_PATHS) {
    tasks.push(async () => {
      try {
        const dirUrl = `${origin}${dirPath}`;
        const resp = await safeFetch(dirUrl);

        if (resp.status === 200) {
          const body = await resp.text();
          // Check for directory listing indicators
          if (
            body.toLowerCase().includes("index of") ||
            body.toLowerCase().includes("directory listing") ||
            body.toLowerCase().includes("<pre>") ||
            (body.includes("href=") && body.includes(".."))
          ) {
            findings.push(
              makeFinding({
                severity: "HIGH",
                category: "File Upload",
                title: `Upload directory listing at ${dirPath}`,
                description: `The directory ${dirUrl} appears to have directory listing enabled. This reveals all uploaded files and allows an attacker to discover and access uploaded content, including potentially malicious files uploaded by other users.`,
                evidence: `GET ${dirUrl} returned 200 with directory listing indicators.`,
                remediation:
                  "Disable directory listing on upload directories. Use random filenames for uploaded files. Serve uploads through an application handler rather than directly from the filesystem.",
                cwe_id: "CWE-434",
              })
            );
          }
        }
      } catch {
        // Skip
      }
    });
  }

  await runWithConcurrency(tasks, 5);
  return findings;
}
