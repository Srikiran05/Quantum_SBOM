/**
 * Manifest parser — pure TypeScript.
 * Parses requirements.txt / package.json / pyproject.toml
 * and resolves metadata from PyPI / npm registry.
 */

export interface Component {
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  homepage: string;
  license: string;
  description: string;
}

export interface ResolveResult {
  components: Component[];
  warnings: string[];
}

// ── Parsers ───────────────────────────────────────────────

function parseRequirementsTxt(text: string): Array<[string, string]> {
  const pkgs: Array<[string, string]> = [];
  for (const raw of text.split('\n')) {
    const line = raw.split(/;|#/)[0].trim();
    if (!line || line.startsWith('-')) continue;
    const m = line.match(/^([A-Za-z0-9_\-\.]+)\s*(.*)?$/);
    if (m) pkgs.push([m[1], (m[2] || '').trim()]);
  }
  return pkgs;
}

function parsePackageJson(text: string): Array<[string, string]> {
  const data = JSON.parse(text);
  const deps: Record<string, string> = {
    ...(data.dependencies || {}),
    ...(data.devDependencies || {}),
  };
  return Object.entries(deps);
}

function parsePyprojectToml(text: string): Array<[string, string]> {
  const pkgs: Array<[string, string]> = [];
  let inDeps = false;
  for (const line of text.split('\n')) {
    const s = line.trim();
    if (s === 'dependencies = [' || s.startsWith('dependencies=[')) { inDeps = true; continue; }
    if (inDeps) {
      if (s.startsWith(']')) break;
      const dep = s.replace(/['"',]/g, '').trim();
      if (dep) {
        const m = dep.match(/^([A-Za-z0-9_\-\.]+)\s*(.*)?$/);
        if (m) pkgs.push([m[1], (m[2] || '').trim()]);
      }
    }
  }
  return pkgs;
}

// ── Resolvers ─────────────────────────────────────────────

async function resolvePypi(name: string): Promise<Component | null> {
  try {
    const resp = await fetch(`https://pypi.org/pypi/${name}/json`, { signal: AbortSignal.timeout(10000) });
    if (!resp.ok) return null;
    const data = await resp.json() as any;
    const info = data.info || {};
    return {
      name,
      version: info.version || 'unknown',
      purl: `pkg:pypi/${name.toLowerCase()}@${info.version || 'unknown'}`,
      ecosystem: 'pypi',
      homepage: info.home_page || info.project_url || '',
      license: (info.license || 'unknown').slice(0, 80),
      description: (info.summary || '').slice(0, 200),
    };
  } catch { return null; }
}

async function resolveNpm(name: string): Promise<Component | null> {
  try {
    const encoded = name.replace('/', '%2F');
    const resp = await fetch(`https://registry.npmjs.org/${encoded}/latest`, { signal: AbortSignal.timeout(10000) });
    if (!resp.ok) return null;
    const data = await resp.json() as any;
    const lic = typeof data.license === 'string' ? data.license : JSON.stringify(data.license || 'unknown');
    return {
      name,
      version: data.version || 'unknown',
      purl: `pkg:npm/${name}@${data.version || 'unknown'}`,
      ecosystem: 'npm',
      homepage: data.homepage || '',
      license: lic.slice(0, 80),
      description: (data.description || '').slice(0, 200),
    };
  } catch { return null; }
}

// ── Public API ────────────────────────────────────────────

export async function resolveManifest(
  manifestType: string,
  content: string
): Promise<ResolveResult> {
  const type = manifestType.toLowerCase();
  let raw: Array<[string, string]>;
  let ecosystem: 'pypi' | 'npm';

  if (type.includes('requirements') || type.endsWith('.txt')) {
    raw = parseRequirementsTxt(content);
    ecosystem = 'pypi';
  } else if (type.includes('package.json')) {
    raw = parsePackageJson(content);
    ecosystem = 'npm';
  } else if (type.includes('pyproject') || type.endsWith('.toml')) {
    raw = parsePyprojectToml(content);
    ecosystem = 'pypi';
  } else {
    throw new Error(`Unknown manifest type: ${manifestType}`);
  }

  const components: Component[] = [];
  const warnings: string[] = [];

  await Promise.all(
    raw.map(async ([name]) => {
      const comp = ecosystem === 'pypi'
        ? await resolvePypi(name)
        : await resolveNpm(name);
      if (comp) { components.push(comp); }
      else { warnings.push(`Could not resolve: ${name}`); }
    })
  );

  return { components, warnings };
}
