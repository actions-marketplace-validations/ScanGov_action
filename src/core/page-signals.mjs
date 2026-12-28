/**
 * Pure evaluators for per-page security, usability, and indexing signals from raw
 * HTTP response headers and HTML <meta> elements, plus fallbacks for recorded
 * Lighthouse JSON (LHR) outputs. Kept identical to
 * `dedicatedlightrunner/runner/page-signals.mjs`.
 */

const KNOWN_CSP_DIRECTIVES = new Set([
  'default-src', 'script-src', 'script-src-elem', 'script-src-attr',
  'style-src', 'style-src-elem', 'style-src-attr',
  'img-src', 'font-src', 'connect-src', 'media-src', 'object-src',
  'prefetch-src', 'child-src', 'frame-src', 'worker-src', 'fenced-frame-src',
  'frame-ancestors', 'form-action', 'base-uri', 'manifest-src',
  'sandbox', 'report-uri', 'report-to',
  'upgrade-insecure-requests', 'block-all-mixed-content',
  'require-trusted-types-for', 'trusted-types', 'navigate-to',
  'plugin-types', 'webrtc',
  'reflected-xss', 'referrer', 'disown-opener'
]);

const VALID_CSP_KEYWORDS = new Set([
  "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'wasm-unsafe-eval'",
  "'strict-dynamic'", "'unsafe-hashes'", "'report-sample'",
  "'unsafe-allow-redirects'", "'inline-speculation-rules'", "'trusted-types-eval'"
]);

const NONCE_TOKEN_RE = /^'nonce-([A-Za-z0-9+/_=-]+)'$/i;
const HASH_TOKEN_RE = /^'sha(256|384|512)-[A-Za-z0-9+/_=-]+'$/i;
const UNSAFE_SCHEME_TOKENS = new Set(['*', 'http:', 'https:', 'data:', 'blob:', 'filesystem:']);

const APPLICABLE_ROBOT_AGENTS = new Set([
  'robots', 'scangovbot', 'googlebot', 'googlebot-news', 'bingbot', 'duckduckbot', 'all', '*'
]);

function isValidSingleQuotedCspKeyword(token) {
  const lower = token.toLowerCase();
  if (VALID_CSP_KEYWORDS.has(lower)) return true;
  if (NONCE_TOKEN_RE.test(token)) return true;
  if (HASH_TOKEN_RE.test(token)) return true;
  return false;
}

function isStrongNonceOrHash(token) {
  const nonceMatch = NONCE_TOKEN_RE.exec(token);
  if (nonceMatch && nonceMatch[1].length >= 8) return true;
  return HASH_TOKEN_RE.test(token);
}

export function parseSingleCsp(rawPolicy) {
  if (typeof rawPolicy !== 'string' || !rawPolicy.trim()) {
    return { validSyntax: false, directives: new Map() };
  }
  const directives = new Map();
  const parts = rawPolicy.split(';');

  for (const rawPart of parts) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);

    if (!KNOWN_CSP_DIRECTIVES.has(name)) {
      return { validSyntax: false, directives };
    }

    for (const val of values) {
      const lowerVal = val.toLowerCase();
      if (KNOWN_CSP_DIRECTIVES.has(lowerVal) && name !== 'report-to') {
        return { validSyntax: false, directives };
      }
      if (val.startsWith("'") || val.endsWith("'")) {
        if (!val.startsWith("'") || !val.endsWith("'") || val.length < 3 || !isValidSingleQuotedCspKeyword(val)) {
          return { validSyntax: false, directives };
        }
      }
    }

    if (!directives.has(name)) {
      directives.set(name, values);
    }
  }

  return { validSyntax: directives.size > 0, directives };
}

function isSafeScriptDirective(tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) return false;
  const lower = tokens.map(t => t.toLowerCase());
  if (lower.length === 1 && lower[0] === "'none'") return true;
  if (lower.includes("'unsafe-eval'")) return false;

  const hasStrictDynamic = lower.includes("'strict-dynamic'");
  const hasNonceOrHash = tokens.some(isStrongNonceOrHash);

  if (lower.includes("'unsafe-inline'") && !hasNonceOrHash && !hasStrictDynamic) {
    return false;
  }
  if (!hasStrictDynamic && lower.some(t => UNSAFE_SCHEME_TOKENS.has(t))) {
    return false;
  }
  return true;
}

function isSafeObjectDirective(tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) return false;
  const lower = tokens.map(t => t.toLowerCase());
  if (lower.length === 1 && lower[0] === "'none'") return true;
  if (lower.some(t => UNSAFE_SCHEME_TOKENS.has(t))) return false;
  return true;
}

export function evaluateCsp(cspHeaders = [], cspMetaTags = []) {
  const rawPolicies = [
    ...(cspHeaders || []).flatMap(h => String(h || '').split(',')),
    ...(cspMetaTags || []).flatMap(m => String(m || '').split(','))
  ].map(s => s.trim()).filter(Boolean);

  if (rawPolicies.length === 0) return false;

  let restrictsScripts = false;
  let restrictsObjects = false;

  for (const raw of rawPolicies) {
    const parsed = parseSingleCsp(raw);
    if (!parsed.validSyntax) return false;

    const scriptTokens = parsed.directives.get('script-src')
      ?? parsed.directives.get('script-src-elem')
      ?? parsed.directives.get('default-src');
    if (scriptTokens && isSafeScriptDirective(scriptTokens)) {
      restrictsScripts = true;
    }

    const objectTokens = parsed.directives.get('object-src')
      ?? parsed.directives.get('default-src');
    if (objectTokens && isSafeObjectDirective(objectTokens)) {
      restrictsObjects = true;
    }
  }

  return restrictsScripts && restrictsObjects;
}

export function evaluateHsts(hstsHeaders = []) {
  const headers = (hstsHeaders || []).map(h => String(h || '').trim()).filter(Boolean);
  if (headers.length === 0) return false;

  let hasPositiveMaxAge = false;

  for (const header of headers) {
    const parts = header.split(';').map(p => p.trim()).filter(Boolean);
    if (parts.length === 0) return false;
    let seenMaxAgeInHeader = false;

    for (const part of parts) {
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) {
        const flag = part.toLowerCase();
        if (flag !== 'includesubdomains' && flag !== 'preload') return false;
      } else {
        const name = part.slice(0, eqIdx).trim().toLowerCase();
        let val = part.slice(eqIdx + 1).trim();
        if (name !== 'max-age' || seenMaxAgeInHeader) return false;
        seenMaxAgeInHeader = true;
        if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
          val = val.slice(1, -1);
        }
        if (!/^\d+$/.test(val)) return false;
        const seconds = Number(val);
        if (Number.isFinite(seconds) && seconds > 0) {
          hasPositiveMaxAge = true;
        }
      }
    }

    if (!seenMaxAgeInHeader) return false;
  }

  return hasPositiveMaxAge;
}

export function evaluateClickjacking(xfoHeaders = [], cspHeaders = []) {
  for (const raw of (xfoHeaders || [])) {
    const norm = String(raw || '').trim().toLowerCase();
    if (norm === 'deny' || norm === 'sameorigin') return true;
  }

  for (const rawHeader of (cspHeaders || [])) {
    for (const rawPolicy of String(rawHeader || '').split(',')) {
      const parsed = parseSingleCsp(rawPolicy);
      const ancestors = parsed.directives.get('frame-ancestors');
      if (Array.isArray(ancestors) && ancestors.length > 0) {
        const lower = ancestors.map(t => t.toLowerCase());
        if (!lower.some(t => t === '*' || t === 'http:' || t === 'https:')) {
          return true;
        }
      }
    }
  }

  return false;
}

export function evaluateViewport(viewportContents = []) {
  for (const raw of (viewportContents || [])) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    for (const pair of raw.split(/[,;]/)) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) continue;
      const key = pair.slice(0, eqIdx).trim().toLowerCase();
      const val = pair.slice(eqIdx + 1).trim().toLowerCase();
      if (key === 'width') {
        if (val === 'device-width') return true;
        const num = Number(val);
        if (Number.isFinite(num) && num > 0) return true;
      } else if (key === 'initial-scale') {
        const num = Number(val);
        if (Number.isFinite(num) && num > 0) return true;
      }
    }
  }
  return false;
}

function directiveListHasNoindex(rawDirectives) {
  const tokens = String(rawDirectives || '')
    .toLowerCase()
    .split(/[,\s]+/)
    .map(t => t.trim())
    .filter(Boolean);
  return tokens.includes('noindex') || tokens.includes('none');
}

export function hasNoindexDirective({ xRobotsHeaders = [], robotsMetaTags = [] } = {}) {
  for (const rawHeader of (xRobotsHeaders || [])) {
    const text = String(rawHeader || '').trim();
    if (!text) continue;
    const colonIdx = text.indexOf(':');
    if (colonIdx > -1) {
      const candidateAgent = text.slice(0, colonIdx).trim().toLowerCase();
      if (!candidateAgent.includes(' ') && candidateAgent !== 'unavailable_after') {
        if (APPLICABLE_ROBOT_AGENTS.has(candidateAgent) && directiveListHasNoindex(text.slice(colonIdx + 1))) {
          return true;
        }
        continue;
      }
    }
    if (directiveListHasNoindex(text)) return true;
  }

  for (const entry of (robotsMetaTags || [])) {
    if (typeof entry === 'string') {
      if (directiveListHasNoindex(entry)) return true;
      continue;
    }
    const name = String(entry?.name || 'robots').trim().toLowerCase();
    if (!APPLICABLE_ROBOT_AGENTS.has(name)) continue;
    if (directiveListHasNoindex(entry?.content || '')) return true;
  }

  return false;
}

export function evaluatePageSignals({
  cspHeaders = [],
  cspMetaTags = [],
  hstsHeaders = [],
  xfoHeaders = [],
  xRobotsHeaders = [],
  viewportContents = [],
  robotsMetaTags = []
} = {}) {
  return {
    csp: evaluateCsp(cspHeaders, cspMetaTags),
    hsts: evaluateHsts(hstsHeaders),
    clickjackingMitigation: evaluateClickjacking(xfoHeaders, cspHeaders),
    viewport: evaluateViewport(viewportContents),
    noindex: hasNoindexDirective({ xRobotsHeaders, robotsMetaTags })
  };
}

export function evaluateFromLighthouseAudits(audits = {}) {
  let clickjackingMitigation = true;
  const clickAudit = audits['clickjacking-mitigation'];
  if (clickAudit && clickAudit.scoreDisplayMode !== 'notApplicable') {
    if (clickAudit.scoreDisplayMode === 'informative') {
      const items = clickAudit.details?.items;
      clickjackingMitigation = !Array.isArray(items) || items.length === 0;
    } else {
      clickjackingMitigation = clickAudit.score === 1;
    }
  }

  let hsts = true;
  const hstsAudit = audits['has-hsts'];
  if (hstsAudit && hstsAudit.scoreDisplayMode !== 'notApplicable') {
    if (hstsAudit.scoreDisplayMode === 'informative') {
      const items = Array.isArray(hstsAudit.details?.items) ? hstsAudit.details.items : [];
      const hasHardFailure = items.some(item => {
        const desc = String(item?.description || '');
        const sev = String(item?.severity || '');
        if (/No HSTS header|No `max-age`|Invalid syntax/i.test(desc)) return true;
        if (sev === 'Low') return true;
        if (sev === 'High' && !/`max-age` is too low/i.test(desc)) return true;
        return false;
      });
      hsts = !hasHardFailure;
    } else {
      hsts = hstsAudit.score === 1;
    }
  }

  let csp = true;
  const cspAudit = audits['csp-xss'];
  if (cspAudit && cspAudit.scoreDisplayMode !== 'notApplicable') {
    if (cspAudit.scoreDisplayMode === 'informative') {
      const items = Array.isArray(cspAudit.details?.items) ? cspAudit.details.items : [];
      const hasFailure = items.some(item => {
        const desc = String(item?.description || '');
        const sev = String(item?.severity || '');
        if (sev === 'Syntax' || (Array.isArray(item?.subItems?.items) && item.subItems.items.length > 0)) {
          return true;
        }
        if (sev === 'High' && !/Host allowlists can frequently be bypassed/i.test(desc)) {
          return true;
        }
        return false;
      });
      csp = !hasFailure;
    } else {
      csp = cspAudit.score === 1;
    }
  }

  let viewport = true;
  if (audits['viewport']) {
    if (audits['viewport'].scoreDisplayMode !== 'notApplicable' && audits['viewport'].score !== 1) {
      viewport = false;
    }
  } else if (audits['viewport-insight'] && audits['viewport-insight'].scoreDisplayMode !== 'notApplicable') {
    if (audits['viewport-insight'].score !== null && audits['viewport-insight'].score !== 1) {
      viewport = false;
    }
  } else if (audits['meta-viewport']) {
    if (audits['meta-viewport'].scoreDisplayMode === 'notApplicable') {
      viewport = false;
    }
  }

  return { csp, hsts, clickjackingMitigation, viewport };
}
