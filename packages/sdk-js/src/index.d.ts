// Type definitions for @osint-platform/sdk

export interface PluginMeta {
  name: string;
  version: string;
  author: string;
  description: string;
  category: string;
  inputs: string[];
  outputs: string[];
  permissions: string[];
  passive: boolean;
  active: boolean;
  tags: string[];
}

export interface GraphStats {
  entities: number;
  edges: number;
  evidence: number;
  by_type: Record<string, number>;
  components: number;
}

export interface InvestigationResult {
  target: Record<string, unknown>;
  stats: GraphStats;
  duration_ms: number;
  graph: { entities: unknown[]; edges: unknown[]; evidence: unknown[] };
  investigation_id?: string;
}

export interface InvestigateOptions {
  type?: string;
  depth?: number;
  include?: string[];
  exclude?: string[];
  active?: boolean;
  save?: boolean;
}

export interface ClientOptions {
  baseUrl?: string;
  apiKey?: string;
  fetch?: typeof fetch;
}

export class OsintApiError extends Error {
  status: number;
}

export class OsintClient {
  constructor(opts?: ClientOptions);
  health(): Promise<{ status: string }>;
  plugins(): Promise<PluginMeta[]>;
  plugin(name: string): Promise<PluginMeta>;
  investigate(target: string, opts?: InvestigateOptions): Promise<InvestigationResult>;
  investigations(opts?: { limit?: number; offset?: number }): Promise<{
    total: number;
    items: unknown[];
  }>;
  investigation(id: string): Promise<unknown>;
  search(query: string): Promise<{ query: string; hits: unknown[] }>;
  workflowTemplates(): Promise<{ templates: unknown[] }>;
  runWorkflow(workflow: string, target: string): Promise<unknown>;
}

export default OsintClient;
