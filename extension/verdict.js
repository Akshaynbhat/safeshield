// The headline rules shared with the dashboard (frontend/src/lib/headline.ts). The headline comes
// from the risk components that were flagged, never from which modules merely ran.
// frontend/src/lib/headline.test.ts runs this file and checks it agrees with the dashboard.
// Loaded as a classic script, so it defines a global function and exports nothing.

// eslint-disable-next-line no-unused-vars
function trustfeedHeadline(report) {
  const FLAG_LINE = 0.3;
  const NAMES = { scam: 'scam warning signs', link: 'a suspicious link' };
  const risk = report.overall_risk;
  const flagged = ((report.unified_risk && report.unified_risk.components) || [])
    .filter(item => item.counted && (item.score || 0) >= FLAG_LINE)
    .sort((a, b) => (b.score || 0) - (a.score || 0))
    .map(item => item.name);
  if (flagged.length) {
    const tone = risk === 'critical' || risk === 'high' ? 'fake' : 'careful';
    if (flagged.length === 1 && flagged[0] === 'scam') return { tone, label: tone === 'fake' ? 'Likely scam' : 'Possible scam: warning signs found', flagged };
    if (flagged.length === 1 && flagged[0] === 'link') return { tone, label: tone === 'fake' ? 'Likely dangerous link' : 'Suspicious link', flagged };
    const words = flagged.map(name => NAMES[name] || name);
    const joined = words.length <= 1 ? words[0] : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
    return { tone, label: `${joined.charAt(0).toUpperCase()}${joined.slice(1)} found`, flagged };
  }
  if (!report.unified_risk) {
    return { tone: risk === 'low' ? 'real' : risk === 'inconclusive' ? 'unknown' : 'careful', label: risk === 'inconclusive' ? "We can't tell" : 'Needs a closer look', flagged };
  }
  if (risk === 'critical' || risk === 'high' || risk === 'moderate') return { tone: 'careful', label: 'Be careful', flagged };
  if (risk === 'low') return { tone: 'real', label: 'No warning signs found', flagged };
  return { tone: 'unknown', label: "We can't tell", flagged };
}

/** The figures beside the headline, as in scoreTiles in frontend/src/lib/headline.ts. */
function trustfeedScores(report) {
  const parts = ((report.unified_risk && report.unified_risk.components) || []).filter(item => item.counted && item.score != null);
  const tiles = [];
  const scam = parts.find(item => item.name === 'scam');
  if (scam) {
    const basis = report.scam_analysis && report.scam_analysis.score_basis;
    tiles.push({ value: String(Math.round(scam.score * 100)), label: `Scam risk out of 100${!basis || basis === 'rule_points' ? ' (rules only)' : ''}` });
  }
  const link = parts.find(item => item.name === 'link' && item.score >= 0.3);
  if (link) tiles.push({ value: String(Math.round(link.score * 100)), label: 'Link risk out of 100 (not calibrated)' });
  if (!tiles.length && !report.scam_analysis && !report.link_analysis) {
    const evidence = report.unified_risk && report.unified_risk.trust_score;
    tiles.push(evidence == null ? { value: 'None', label: 'Evidence score' } : { value: evidence.toFixed(2), label: 'Evidence score out of 100' });
  }
  return tiles;
}
