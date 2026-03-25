/**
 * OSV vulnerability scanner — pure TypeScript.
 * Uses the OSV.dev batch HTTP API.
 */

export interface VulnEntry {
  id: string;
  summary: string;
  severity: string;
  aliases: string[];
}

export interface ComponentResult {
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  vulns: VulnEntry[];
}

export interface ScanResult {
  results: ComponentResult[];
  totalVulns: number;
  scanTimestamp: string;
}

const OSV_URL = 'https://api.osv.dev/v1/querybatch';

const ECO_MAP: Record<string, string> = {
  pypi: 'PyPI', npm: 'npm', maven: 'Maven', go: 'Go',
  nuget: 'NuGet', rubygems: 'RubyGems',
};

function purlToOsv(purl: string, ecosystem: string): { ecosystem: string; name: string; version: string } {
  const osvEco = ECO_MAP[ecosystem.toLowerCase()] || ecosystem;
  try {
    const rest = purl.split('/', 2)[1]; // e.g. pypi/requests@2.28
    const nameVer = rest.split('/').pop()!;
    const [name, version = ''] = nameVer.split('@');
    return { ecosystem: osvEco, name, version };
  } catch {
    return { ecosystem: osvEco, name: purl, version: '' };
  }
}

function extractSeverity(vuln: any): string {
  for (const s of vuln.severity || []) {
    const sc = (s.score || '').toUpperCase();
    if (sc.includes('CRITICAL')) return 'CRITICAL';
    if (sc.includes('HIGH')) return 'HIGH';
    if (sc.includes('MEDIUM')) return 'MEDIUM';
    if (sc.includes('LOW')) return 'LOW';
  }
  return 'UNKNOWN';
}

export async function scanVulnerabilities(
  components: Array<{ name: string; version: string; purl: string; ecosystem: string }>
): Promise<ScanResult> {
  const queries = components.map(c => {
    const pkg = purlToOsv(c.purl, c.ecosystem);
    return { package: { ecosystem: pkg.ecosystem, name: pkg.name }, version: pkg.version };
  });

  const results: ComponentResult[] = components.map(c => ({
    name: c.name, version: c.version, purl: c.purl, ecosystem: c.ecosystem, vulns: [],
  }));

  try {
    const resp = await fetch(OSV_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries }),
      signal: AbortSignal.timeout(20000),
    });

    if (!resp.ok) throw new Error(`OSV HTTP ${resp.status}`);
    const data = await resp.json() as any;

    (data.results || []).forEach((item: any, i: number) => {
      const vulns: VulnEntry[] = (item.vulns || []).map((v: any) => ({
        id: v.id || '?',
        summary: (v.summary || v.details || 'No summary').slice(0, 300),
        severity: extractSeverity(v),
        aliases: v.aliases || [],
      }));
      if (results[i]) results[i].vulns = vulns;
    });
  } catch { /* return empty on failure */ }

  return {
    results,
    totalVulns: results.reduce((n, r) => n + r.vulns.length, 0),
    scanTimestamp: new Date().toISOString(),
  };
}
