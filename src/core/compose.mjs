/*
* Convert a Lighthouse result (LHR) into ScanGov audit attributes by topic.
*
* This is a port of the compose step in ScanGov's production auditor and
* must stay in step with it: the same audit ids, the same not-applicable
* handling, the same thresholds. It is the seed of the shared @scangov/core
* package. Do not add checks here that production does not make.
*
* Returns { requestedUrl, finalUrl, accessibility, security, botability,
* usability }, each topic as { attributes: { id: boolean } }.
*/

import { evaluateFromLighthouseAudits } from './page-signals.mjs';

const NOT_SCORED = new Set(['notApplicable', 'informative', 'manual']);

/* A Lighthouse audit counts as failed when it scored below 1 and was applicable. */
function failed(audits, id) {
  let a = audits[id];
  return Boolean(a) && a.score !== 1 && a.scoreDisplayMode !== 'notApplicable';
}

function readPageSignals(audits) {
  const audit = audits && audits['scangov-page-signals'];
  if (!audit || audit.scoreDisplayMode === 'notApplicable' || audit.scoreDisplayMode === 'error') return null;
  const item = audit.details && audit.details.type === 'debugdata' && Array.isArray(audit.details.items) ? audit.details.items[0] : null;
  if (!item || typeof item.csp !== 'boolean') return null;
  return item;
}

export function composeFromLighthouse(lhr, { performance = false } = {}) {
  let audits = lhr.audits || {};
  let data = {
    requestedUrl: lhr.requestedUrl,
    finalUrl: lhr.finalDisplayedUrl
  };

  /* Accessibility: every scored audit in the category, pass or fail */
  let accessibility = {};
  for (let ref of lhr.categories?.accessibility?.auditRefs || []) {
    let details = audits[ref.id];
    if (!details || NOT_SCORED.has(details.scoreDisplayMode)) continue;
    accessibility[ref.id] = details.score === 1;
  }
  for (let id of ['image-aspect-ratio', 'doctype', 'charset']) {
    if (audits[id] && audits[id].scoreDisplayMode !== 'notApplicable') {
      accessibility[id] = audits[id].score === 1;
    }
  }
  data.accessibility = { attributes: accessibility };

  const signals = readPageSignals(audits) || evaluateFromLighthouseAudits(audits);

  /* Security */
  let security = {
    csp: Boolean(signals.csp),
    hsts: Boolean(signals.hsts),
    'errors-in-console': !failed(audits, 'errors-in-console'),
    'clickjacking-mitigation': Boolean(signals.clickjackingMitigation),
    'paste-preventing-inputs': !failed(audits, 'paste-preventing-inputs'),
    https: true
  };
  if (failed(audits, 'is-on-https')) {
    security.https = String(lhr.finalDisplayedUrl || '').indexOf('https://') > -1;
  }
  if (failed(audits, 'redirects-http') || failed(audits, 'redirect-http')) {
    security.https = false;
  }
  data.security = { attributes: security };

  /* Botability */
  data.botability = {
    attributes: {
      valid: !failed(audits, 'robots-txt'),
      allowed: !failed(audits, 'is-crawlable'),
      canonical: !failed(audits, 'canonical'),
      'link-text': !failed(audits, 'link-text'),
      hreflang: !failed(audits, 'hreflang')
    }
  };

  /* Usability */
  let usability = {
    title: !failed(audits, 'document-title'),
    description: !failed(audits, 'meta-description'),
    viewport: Boolean(signals.viewport)
  };
  if (performance) {
    let num = id => audits[id]?.numericValue;
    let field = key => lhr.loadingExperience?.metrics?.[key]?.category === 'FAST';
    usability.fcp = !(num('first-contentful-paint') > 1800) || field('FIRST_CONTENTFUL_PAINT_MS');
    usability.lcp = !(num('largest-contentful-paint') > 2500) || field('LARGEST_CONTENTFUL_PAINT_MS');
    usability.cls = !(num('cumulative-layout-shift') > 0.1);
    usability.ttfb = !(num('server-response-time') > 800);
    // No `inp` on a lab run: production stopped scoring it from total blocking
    // time in Nov 2026 (one run is not repeatable enough for a pass/fail; the
    // number stays in performanceInfo). INP comes from field data only.
    data.performanceInfo = {
      'first-contentful-paint': num('first-contentful-paint'),
      'largest-contentful-paint': num('largest-contentful-paint'),
      'cumulative-layout-shift': num('cumulative-layout-shift'),
      'server-response-time': num('server-response-time'),
      'total-blocking-time': num('total-blocking-time')
    };
  }
  data.usability = { attributes: usability };

  return data;
}
