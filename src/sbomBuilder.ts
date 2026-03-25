/**
 * CycloneDX 1.5 SBOM builder — pure TypeScript.
 */
import { randomUUID } from 'crypto';
import type { Component } from './resolver';

export interface Sbom {
  bomFormat: string;
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: object;
  components: object[];
}

export function buildSbom(components: Component[], projectName: string): Sbom {
  const serial = `urn:uuid:${randomUUID()}`;
  const now = new Date().toISOString();

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: serial,
    version: 1,
    metadata: {
      timestamp: now,
      tools: [{ vendor: 'QuantumSBOM', name: 'quantumsbom-vscode', version: '0.1.0' }],
      component: { type: 'application', name: projectName, version: '0.0.0' },
    },
    components: components.map(c => ({
      type: 'library',
      'bom-ref': c.purl,
      name: c.name,
      version: c.version,
      purl: c.purl,
      description: c.description,
      externalReferences: c.homepage ? [{ type: 'website', url: c.homepage }] : [],
      licenses: [{ license: { name: c.license } }],
    })),
  };
}
