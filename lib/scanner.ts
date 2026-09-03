import * as dns from 'dns/promises';
import * as tls from 'tls';
import * as net from 'net';
import { detectTechnologies } from '@/lib/fingerprint';

export type SecurityStatus = 'PASS' | 'LOW' | 'MEDIUM' | 'HIGH';

export interface AuditCheck {
  id: string;
  name: string;
  category: 'Headers' | 'SSL/TLS' | 'DNS & Domain' | 'Sensitive Files' | 'Cookies & State' | 'DOM Integrity' | 'Network Exposure';
  status: SecurityStatus;
  present: boolean;
  value?: string;
  description: string;
  owasp?: string;
  cwe?: string;
  potentialAttack?: string;
  recommendation: string;
  remediation?: {
    nginx?: string;
    apache?: string;
    nextjs?: string;
  };
  deduction: number;
}

export interface GeoLocation {
  country: string;
  countryCode: string;
  city: string;
  region: string;
  isp: string;
  org: string;
  asn: string;
  isDataCenter: boolean;
}

export interface ScanResult {
  url: string;
  domain: string;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  ipAddresses: string[];
  geo?: GeoLocation;
  tls?: {
    valid: boolean;
    issuer: string;
    validTo: string;
    daysRemaining: number;
    protocol: string;
  };
  technologies: string[];
  headers: Record<string, string>;
  openPorts: number[];
  checks: AuditCheck[];
  summary: {
    pass: number;
    low: number;
    medium: number;
    high: number;
  };
  timestamp: string;
}

const DEDUCTIONS: Record<SecurityStatus, number> = {
  PASS: 0,
  LOW: 2,
  MEDIUM: 4,
  HIGH: 10,
};

export function isDisallowedIp(ip: string): boolean {
  if (ip === '127.0.0.1' || ip === '::1' || ip === '0.0.0.0') return true;
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(ip)) return true;
  return false;
}

const PORTS_TO_SCAN = [21, 22, 25, 80, 443, 3306, 8080, 8443];

function checkPort(host: string, port: number, timeout = 1000): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let status = false;

    socket.setTimeout(timeout);
    socket.on('connect', () => {
      status = true;
      socket.destroy();
    });
    socket.on('timeout', () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('close', () => resolve(status));

    socket.connect(port, host);
  });
}

function getTlsDetails(hostname: string): Promise<any> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 3000,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        socket.end();

        let daysRemaining = 0;
        if (cert?.valid_to) {
          const expiryDate = new Date(cert.valid_to).getTime();
          const now = Date.now();
          daysRemaining = Math.max(0, Math.floor((expiryDate - now) / (1000 * 60 * 60 * 24)));
        }

        resolve({
          valid: socket.authorized,
          issuer: cert?.issuer?.O || cert?.issuer?.CN || 'Unknown Authority',
          validTo: cert?.valid_to || 'Unknown',
          daysRemaining,
          protocol: protocol || 'TLS',
        });
      }
    );

    socket.on('error', () =>
      resolve({ valid: false, issuer: 'N/A', validTo: 'N/A', daysRemaining: 0, protocol: 'None' })
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, issuer: 'Timeout', validTo: 'N/A', daysRemaining: 0, protocol: 'None' });
    });
  });
}

async function probeSensitiveEndpoint(origin: string, path: string): Promise<{ exposed: boolean; status: number }> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const res = await fetch(`${origin}${path}`, {
      method: 'GET',
      headers: { 'User-Agent': 'Mozilla/5.0 (SecurityScanner/3.0)' },
      redirect: 'manual',
      signal: controller.signal,
    });
    clearTimeout(timeout);
    return { exposed: res.status === 200, status: res.status };
  } catch {
    return { exposed: false, status: 0 };
  }
}

async function fetchIpGeoDetails(ip: string): Promise<GeoLocation | undefined> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2500);
    const res = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,countryCode,regionName,city,isp,org,as,hosting`, {
      signal: controller.signal,
    });
    clearTimeout(timeout);

    const data = await res.json();
    if (data.status === 'success') {
      return {
        country: data.country || 'Unknown',
        countryCode: data.countryCode || '',
        city: data.city || 'Unknown',
        region: data.regionName || 'Unknown',
        isp: data.isp || 'Unknown ISP',
        org: data.org || data.isp || 'Unknown Host',
        asn: data.as || 'Unknown ASN',
        isDataCenter: !!data.hosting,
      };
    }
  } catch {}
  return undefined;
}

function calculateGrade(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export async function runSecurityAudit(targetUrl: string, onProgress?: (msg: string) => void): Promise<ScanResult> {
  const parsed = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`);
  const domain = parsed.hostname;

  if (domain === 'localhost' || domain.endsWith('.local') || domain.endsWith('.internal')) {
    throw new Error('SSRF Blocked: Scanning of local/internal targets is disallowed.');
  }

  onProgress?.('Resolving DNS records and verifying network boundary...');
  let ipAddresses: string[] = [];
  let txtRecords: string[][] = [];
  try {
    ipAddresses = await dns.resolve4(domain).catch(() => []);
    txtRecords = await dns.resolveTxt(domain).catch(() => []);
  } catch (err) {}

  for (const ip of ipAddresses) {
    if (isDisallowedIp(ip)) {
      throw new Error(`SSRF Blocked: Target resolves to disallowed IP space (${ip}).`);
    }
  }

  let geoDetails: GeoLocation | undefined;
  if (ipAddresses.length > 0) {
    onProgress?.(`Looking up IP Geolocation, ASN, and hosting provider for ${ipAddresses[0]}...`);
    geoDetails = await fetchIpGeoDetails(ipAddresses[0]);
  }

  const flatTxt = txtRecords.flat().join(' ');
  const hasSpf = flatTxt.toLowerCase().includes('v=spf1');
  const hasDmarc = await dns.resolveTxt(`_dmarc.${domain}`).then(() => true).catch(() => false);

  onProgress?.('Executing TLS/SSL handshake and auditing certificate trust...');
  const tlsInfo = await getTlsDetails(domain);

  onProgress?.('Fetching HTTP response headers and application payload...');
  let responseHeaders: Record<string, string> = {};
  let rawCookies: string[] = [];
  let bodySnippet = '';
  try {
    const res = await fetch(parsed.origin, {
      method: 'GET',
      headers: { 'User-Agent': 'Mozilla/5.0 (EnterpriseSecurityScanner/3.0)' },
      redirect: 'follow',
    });
    res.headers.forEach((val, key) => {
      responseHeaders[key.toLowerCase()] = val;
    });
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) rawCookies = [setCookie];
    bodySnippet = await res.text();
  } catch (e) {}

  onProgress?.('Fingerprinting underlying technologies, cloud edges, and frameworks...');
  const detectedTechs = detectTechnologies(responseHeaders, bodySnippet);
  const technologies: string[] = detectedTechs.map((t) => `${t.category}: ${t.name}`);

  if (geoDetails?.org && !technologies.some((t) => t.toLowerCase().includes(geoDetails!.org.toLowerCase()))) {
    technologies.push(`Infrastructure: ${geoDetails.org}`);
  }

  onProgress?.('Auditing perimeter ports for database and administrative exposure...');
  const openPorts: number[] = [];
  await Promise.all(
    PORTS_TO_SCAN.map(async (port) => {
      const isOpen = await checkPort(domain, port);
      if (isOpen) openPorts.push(port);
    })
  );

  onProgress?.('Probing common misconfigured endpoints (.git, .env, security.txt)...');
  const [gitProbe, envProbe, secTxtProbe] = await Promise.all([
    probeSensitiveEndpoint(parsed.origin, '/.git/HEAD'),
    probeSensitiveEndpoint(parsed.origin, '/.env'),
    probeSensitiveEndpoint(parsed.origin, '/.well-known/security.txt'),
  ]);

  onProgress?.('Correlating findings against OWASP Top 10 and CWE taxonomies...');
  const checks: AuditCheck[] = [];

  // 1. TLS/SSL Check
  if (tlsInfo.valid) {
    checks.push({
      id: 'tls',
      name: 'TLS/SSL Transport Encryption',
      category: 'SSL/TLS',
      status: 'PASS',
      present: true,
      value: `${tlsInfo.protocol} (${tlsInfo.issuer})`,
      description: 'Negotiates modern cryptographic cipher suite with valid CA backing.',
      recommendation: 'Ensure automation checks keep certificates current.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'tls',
      name: 'TLS/SSL Transport Encryption',
      category: 'SSL/TLS',
      status: 'HIGH',
      present: false,
      owasp: 'A02:2021 Cryptographic Failures',
      cwe: 'CWE-295 (Improper Certificate Validation)',
      description: 'SSL/TLS certificate is invalid, untrusted, or expired.',
      potentialAttack: 'Adversary-in-the-middle (AITM) credential harvesting and session manipulation.',
      recommendation: 'Install and enforce an active, CA-signed TLS certificate.',
      remediation: {
        nginx: 'listen 443 ssl http2;\nssl_certificate /path/to/cert.pem;\nssl_certificate_key /path/to/key.pem;',
        apache: 'SSLEngine on\nSSLCertificateFile /path/to/cert.pem\nSSLCertificateKeyFile /path/to/key.pem',
      },
      deduction: DEDUCTIONS.HIGH,
    });
  }

  // 2. CSP Check
  if (responseHeaders['content-security-policy']) {
    checks.push({
      id: 'csp',
      name: 'Content-Security-Policy (CSP)',
      category: 'Headers',
      status: 'PASS',
      present: true,
      value: responseHeaders['content-security-policy'].slice(0, 70) + '...',
      description: 'Controls runtime origins allowed to load scripts, styles, and workers.',
      recommendation: 'Keep strict nonces or hashes rather than unsafe-inline.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'csp',
      name: 'Content-Security-Policy (CSP)',
      category: 'Headers',
      status: 'HIGH',
      present: false,
      owasp: 'A03:2021 Injection',
      cwe: 'CWE-79 (Cross-Site Scripting)',
      description: 'Site omits Content-Security-Policy. Injected scripts run without client boundary restrictions.',
      potentialAttack: 'Cross-Site Scripting (XSS), inline data exfiltration, malicious keystroke logging.',
      recommendation: "Deploy a Content-Security-Policy restricting object-src and script-src.",
      remediation: {
        nginx: "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none';\" always;",
        apache: "Header set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none';\"",
        nextjs: "headers: async () => [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: \"default-src 'self';\" }] }]",
      },
      deduction: DEDUCTIONS.HIGH,
    });
  }

  // 3. HSTS Check
  if (responseHeaders['strict-transport-security']) {
    checks.push({
      id: 'hsts',
      name: 'HTTP Strict Transport Security (HSTS)',
      category: 'Headers',
      status: 'PASS',
      present: true,
      value: responseHeaders['strict-transport-security'],
      description: 'Forces clients to communicate exclusively over HTTPS.',
      recommendation: 'Evaluate adding preload directive for HSTS browser inclusion.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'hsts',
      name: 'HTTP Strict Transport Security (HSTS)',
      category: 'Headers',
      status: 'MEDIUM',
      present: false,
      owasp: 'A02:2021 Cryptographic Failures',
      cwe: 'CWE-319 (Cleartext Transmission)',
      description: 'HSTS is absent. Clients can be downgraded to cleartext HTTP during initial connection.',
      potentialAttack: 'SSL stripping and network session downgrade attacks on public Wi-Fi.',
      recommendation: "Transmit Strict-Transport-Security with at least 1-year max-age.",
      remediation: {
        nginx: "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;",
        apache: "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
        nextjs: "headers: async () => [{ source: '/(.*)', headers: [{ key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' }] }]",
      },
      deduction: DEDUCTIONS.MEDIUM,
    });
  }

  // 4. Anti-Clickjacking
  const hasXfo = !!responseHeaders['x-frame-options'];
  const hasFrameAncestors = responseHeaders['content-security-policy']?.includes('frame-ancestors');
  if (hasXfo || hasFrameAncestors) {
    checks.push({
      id: 'xfo',
      name: 'Anti-Clickjacking Framing Defenses',
      category: 'Headers',
      status: 'PASS',
      present: true,
      value: responseHeaders['x-frame-options'] || 'Enforced via CSP frame-ancestors',
      description: 'Restricts third parties from loading this site inside deceptive iframe overlays.',
      recommendation: 'Maintain frame-ancestors directive.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'xfo',
      name: 'Anti-Clickjacking Framing Defenses',
      category: 'Headers',
      status: 'MEDIUM',
      present: false,
      owasp: 'A05:2021 Security Misconfiguration',
      cwe: 'CWE-1021 (Improper Restriction of Rendered UI)',
      description: 'Absence of X-Frame-Options or frame-ancestors permits unauthorized iframe rendering.',
      potentialAttack: 'Clickjacking (UI Redressing) tricking logged-in users into executing state-changing clicks.',
      recommendation: "Provide X-Frame-Options: SAMEORIGIN or CSP frame-ancestors.",
      remediation: {
        nginx: "add_header X-Frame-Options \"SAMEORIGIN\" always;",
        apache: "Header always set X-Frame-Options \"SAMEORIGIN\"",
        nextjs: "headers: async () => [{ source: '/(.*)', headers: [{ key: 'X-Frame-Options', value: 'SAMEORIGIN' }] }]",
      },
      deduction: DEDUCTIONS.MEDIUM,
    });
  }

  // 5. MIME-Sniffing
  if (responseHeaders['x-content-type-options'] === 'nosniff') {
    checks.push({
      id: 'nosniff',
      name: 'MIME-Sniffing Prevention (nosniff)',
      category: 'Headers',
      status: 'PASS',
      present: true,
      value: 'nosniff',
      description: 'Browsers are prevented from executing files with mismatched content-types.',
      recommendation: 'Keep nosniff applied on all endpoints.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'nosniff',
      name: 'MIME-Sniffing Prevention (nosniff)',
      category: 'Headers',
      status: 'LOW',
      present: false,
      cwe: 'CWE-16 (Configuration Vulnerability)',
      description: 'Missing nosniff header allows browsers to guess MIME types contrary to the server declaration.',
      potentialAttack: 'MIME-confusion exploits allowing stored user-uploaded files to execute as HTML/JavaScript.',
      recommendation: "Set X-Content-Type-Options: nosniff.",
      remediation: {
        nginx: "add_header X-Content-Type-Options \"nosniff\" always;",
        apache: "Header set X-Content-Type-Options \"nosniff\"",
        nextjs: "headers: async () => [{ source: '/(.*)', headers: [{ key: 'X-Content-Type-Options', value: 'nosniff' }] }]",
      },
      deduction: DEDUCTIONS.LOW,
    });
  }

  // 6. Sensitive Files: .env & .git
  if (gitProbe.exposed || envProbe.exposed) {
    checks.push({
      id: 'sens_files',
      name: 'Source Repository or Environment File Exposed',
      category: 'Sensitive Files',
      status: 'HIGH',
      present: true,
      value: `${gitProbe.exposed ? '/.git/HEAD ' : ''}${envProbe.exposed ? '/.env' : ''}`,
      owasp: 'A05:2021 Security Misconfiguration',
      cwe: 'CWE-538 (File and Directory Information Exposure)',
      description: 'Public HTTP requests to raw source repo (.git) or environment variable secrets (.env) return HTTP 200.',
      potentialAttack: 'Complete extraction of application database secrets, API keys, and repository history.',
      recommendation: 'Block all dotfile patterns (.*) immediately at the reverse proxy layer.',
      remediation: {
        nginx: 'location ~ /\\.(?!well-known) { deny all; return 404; }',
        apache: '<FilesMatch "^\\.(?!well-known)">\n  Require all denied\n</FilesMatch>',
      },
      deduction: DEDUCTIONS.HIGH,
    });
  } else {
    checks.push({
      id: 'sens_files',
      name: 'Sensitive Path Protection (.git, .env)',
      category: 'Sensitive Files',
      status: 'PASS',
      present: false,
      description: 'Hidden files (.git, .env) are blocked or non-existent.',
      recommendation: 'Maintain web server rewrite blocks against dotfiles.',
      deduction: DEDUCTIONS.PASS,
    });
  }

  // 7. Security Contact Policy (.well-known/security.txt)
  if (secTxtProbe.exposed) {
    checks.push({
      id: 'sectxt',
      name: 'Security Vulnerability Disclosure (security.txt)',
      category: 'Sensitive Files',
      status: 'PASS',
      present: true,
      value: '/.well-known/security.txt present',
      description: 'Publishes standard vulnerability disclosure guidelines (RFC 9116).',
      recommendation: 'Ensure contact emails and PGP keys are up to date.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'sectxt',
      name: 'Security Vulnerability Disclosure (security.txt)',
      category: 'Sensitive Files',
      status: 'LOW',
      present: false,
      description: 'Lacks RFC 9116 security.txt to help ethical researchers disclose vulnerabilities directly.',
      recommendation: 'Create /.well-known/security.txt with security contact and policy details.',
      deduction: DEDUCTIONS.LOW,
    });
  }

  // 8. Cookie Hardening Audit
  if (rawCookies.length > 0) {
    const cookieStr = rawCookies.join('; ').toLowerCase();
    const hasHttpOnly = cookieStr.includes('httponly');
    const hasSecure = cookieStr.includes('secure');
    const hasSameSite = cookieStr.includes('samesite');

    if (!hasHttpOnly || !hasSecure || !hasSameSite) {
      checks.push({
        id: 'cookies',
        name: 'Insecure Cookie Attributes',
        category: 'Cookies & State',
        status: 'MEDIUM',
        present: true,
        owasp: 'A07:2021 Identification and Authentication Failures',
        cwe: 'CWE-614 (Sensitive Cookie in HTTPS Session Without Secure Attribute)',
        description: `Cookies lack hardening flags: ${!hasHttpOnly ? '[HttpOnly] ' : ''}${!hasSecure ? '[Secure] ' : ''}${!hasSameSite ? '[SameSite]' : ''}`,
        potentialAttack: 'XSS session cookie theft (missing HttpOnly) or Cross-Site Request Forgery (missing SameSite).',
        recommendation: 'Configure Set-Cookie with Secure; HttpOnly; SameSite=Lax (or Strict).',
        deduction: DEDUCTIONS.MEDIUM,
      });
    } else {
      checks.push({
        id: 'cookies',
        name: 'Hardened Session Cookies',
        category: 'Cookies & State',
        status: 'PASS',
        present: true,
        description: 'Cookies enforce Secure, HttpOnly, and SameSite scoping.',
        recommendation: 'Maintain cookie prefix conventions (__Host-).',
        deduction: DEDUCTIONS.PASS,
      });
    }
  }

  // 9. DOM Integrity & Mixed Content Audit
  const hasInsecureScripts = /<script[^>]+src=["']http:\/\/[^"']+/i.test(bodySnippet);
  const thirdPartyScriptsWithoutSri = /<script[^>]+src=["']https?:\/\/(?!localhost)[^"']+(?!integrity=)[^>]*>/i.test(bodySnippet);

  if (hasInsecureScripts) {
    checks.push({
      id: 'mixed_content',
      name: 'Mixed Content Detected',
      category: 'DOM Integrity',
      status: 'HIGH',
      present: true,
      cwe: 'CWE-311 (Missing Encryption of Sensitive Data)',
      description: 'HTML page references insecure HTTP resources over an HTTPS origin.',
      potentialAttack: 'Active network adversaries can tamper with insecure scripts to hijack the page.',
      recommendation: 'Update all asset links to HTTPS or enforce upgrade-insecure-requests in CSP.',
      deduction: DEDUCTIONS.HIGH,
    });
  } else if (thirdPartyScriptsWithoutSri) {
    checks.push({
      id: 'sri',
      name: 'Subresource Integrity (SRI) Missing',
      category: 'DOM Integrity',
      status: 'LOW',
      present: false,
      owasp: 'A08:2021 Software and Data Integrity Failures',
      cwe: 'CWE-353 (Missing Support for Integrity Check)',
      description: 'External third-party scripts loaded without cryptographic hash integrity validation.',
      potentialAttack: 'Supply-chain compromise: If the third-party CDN is breached, malicious code runs in your app.',
      recommendation: 'Add integrity="sha384-..." and crossorigin="anonymous" to external scripts.',
      deduction: DEDUCTIONS.LOW,
    });
  } else {
    checks.push({
      id: 'dom_integrity',
      name: 'DOM Integrity & Asset Transport',
      category: 'DOM Integrity',
      status: 'PASS',
      present: true,
      description: 'No active mixed-content assets discovered; assets maintain secure protocol boundaries.',
      recommendation: 'Continue automated link-checking in CI/CD.',
      deduction: DEDUCTIONS.PASS,
    });
  }

  // 10. DNS Anti-Spoofing (SPF & DMARC)
  if (hasSpf && hasDmarc) {
    checks.push({
      id: 'spf_dmarc',
      name: 'DNS Anti-Spoofing Records (SPF & DMARC)',
      category: 'DNS & Domain',
      status: 'PASS',
      present: true,
      value: 'SPF & DMARC records discovered',
      description: 'Domain publishes SPF and DMARC policies to prevent sender impersonation.',
      recommendation: 'Migrate DMARC policy from p=none to p=reject.',
      deduction: DEDUCTIONS.PASS,
    });
  } else {
    checks.push({
      id: 'spf_dmarc',
      name: 'DNS Anti-Spoofing Records (SPF / DMARC)',
      category: 'DNS & Domain',
      status: 'MEDIUM',
      present: false,
      cwe: 'CWE-358 (Cumulative Design Flaw)',
      description: `Domain is missing: ${!hasSpf ? 'SPF ' : ''}${!hasDmarc ? 'DMARC' : ''} TXT records.`,
      potentialAttack: 'Phishing and brand impersonation: Attackers can forge emails from this domain.',
      recommendation: 'Publish standard DNS TXT records for SPF and _dmarc.',
      deduction: DEDUCTIONS.MEDIUM,
    });
  }

  // 11. Perimeter Ports
  const riskyPorts = openPorts.filter((p) => [21, 22, 25, 3306].includes(p));
  if (riskyPorts.length > 0) {
    checks.push({
      id: 'open_ports',
      name: 'Database / Management Ports Exposed',
      category: 'Network Exposure',
      status: 'HIGH',
      present: true,
      value: `Exposed: ${riskyPorts.join(', ')}`,
      cwe: 'CWE-284 (Improper Access Control)',
      description: 'Database or remote management ports are accessible from the public internet.',
      potentialAttack: 'Automated brute-force attacks and zero-day exploitation of backend services.',
      recommendation: 'Restrict database and administrative ports behind a VPN or internal firewall.',
      deduction: DEDUCTIONS.HIGH,
    });
  } else {
    checks.push({
      id: 'open_ports',
      name: 'Perimeter Port Surface Clean',
      category: 'Network Exposure',
      status: 'PASS',
      present: false,
      value: openPorts.length > 0 ? `Ports: ${openPorts.join(', ')}` : 'Filtered / Hidden',
      description: 'No administrative or database management ports were found directly open on the WAN.',
      recommendation: 'Keep default-deny firewall posture in place.',
      deduction: DEDUCTIONS.PASS,
    });
  }

  // 12. Information Leakage via Server Banner
  const serverHeader = responseHeaders['server'] || '';
  if (serverHeader && (serverHeader.includes('/') || /\d/.test(serverHeader))) {
    checks.push({
      id: 'server_leak',
      name: 'Server Version Disclosure',
      category: 'Headers',
      status: 'LOW',
      present: true,
      value: serverHeader,
      description: 'Web server version details leaked in HTTP response headers.',
      potentialAttack: 'Allows attackers to craft version-specific exploit payloads against known CVEs.',
      recommendation: 'Configure your web server to suppress exact version strings.',
      deduction: DEDUCTIONS.LOW,
    });
  }

  const totalDeductions = checks.reduce((sum, c) => sum + c.deduction, 0);
  const finalScore = Math.max(1, Math.min(100, 100 - totalDeductions));

  return {
    url: targetUrl,
    domain,
    score: finalScore,
    grade: calculateGrade(finalScore),
    ipAddresses,
    geo: geoDetails,
    tls: tlsInfo,
    technologies,
    headers: responseHeaders,
    openPorts,
    checks,
    summary: {
      pass: checks.filter((c) => c.status === 'PASS').length,
      low: checks.filter((c) => c.status === 'LOW').length,
      medium: checks.filter((c) => c.status === 'MEDIUM').length,
      high: checks.filter((c) => c.status === 'HIGH').length,
    },
    timestamp: new Date().toISOString(),
  };
}