export type Variant = 'hardened' | 'baseline';

export interface Contribution {
  feature: string;
  value: number;
  contribution: number;
}

export interface Prediction {
  url: string;
  model_variant: Variant;
  verdict: 'phishing' | 'legitimate';
  probability: number;
  threshold: number;
  scores: { random_forest: number; char_cnn: number | null };
  signals: string[];
  features: Record<string, number>;
  explanation: { base_rate: number; probability: number; features: Contribution[] };
}

export interface AttackRow {
  attack: string;
  url: string;
  baseline?: number;
  hardened?: number;
}

export interface Metric {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number;
  false_positive_rate: number;
}

export interface ModelInfo {
  variants: Variant[];
  char_cnn_loaded: Variant[];
  threshold: number;
  n_features: number;
  feature_names: string[];
  trained_at: string | null;
  dataset: string | null;
  sizes?: Partial<Record<"n_train" | "n_val" | "n_test" | "n_adv_train" | "n_adv_test", number>>;
  metrics: {
    clean?: Record<string, Metric>;
    adversarial?: Record<string, { overall: number; per_attack: Record<string, number> }>;
    by_source?: Record<string, Record<string, number>>;
  };
}

// Where the API lives. Empty = same origin (local dev via the Vite proxy, or the Docker image).
// On Vercel set VITE_API_URL to the backend, e.g. https://phishguard-api.onrender.com
export const API_BASE = ((import.meta.env.VITE_API_URL as string | undefined) ?? '').replace(/\/+$/, '');
export const IS_REMOTE_API = API_BASE !== '';

async function request<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${API_BASE}/api${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const data = await res.json();
      if (typeof data.detail === 'string') detail = data.detail;
      else if (Array.isArray(data.detail)) detail = data.detail.map((d: { msg: string }) => d.msg).join('; ');
    } catch {
      /* not JSON */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  predict: (url: string, variant: Variant) => request<Prediction>('/predict', { url, variant, top_k: 10 }),
  attack: (url: string, seed = 7) => request<{ threshold: number; variants: AttackRow[] }>('/attack', { url, seed }),
  modelInfo: () => request<ModelInfo>('/model-info'),
};

export const ATTACK_LABELS: Record<string, string> = {
  homoglyph: 'Homoglyph',
  homoglyph_brand: 'Homoglyph brand',
  typosquat: 'Typosquat',
  combosquat: 'Combosquat',
  subdomain_brand: 'Brand in subdomain',
  keyword_obfuscation: 'Keyword obfuscation',
  path_shortening: 'Path shortening',
  https_upgrade: 'HTTPS upgrade',
  benign_mimicry: 'Benign mimicry',
  mixed: 'Chained attack',
};

export const FEATURE_LABELS: Record<string, string> = {
  url_length: 'URL length',
  hostname_length: 'Hostname length',
  path_length: 'Path length',
  query_length: 'Query length',
  num_dots: 'Dots',
  num_hyphens: 'Hyphens',
  num_underscores: 'Underscores',
  num_slashes: 'Slashes',
  digit_ratio: 'Digit ratio',
  letter_ratio: 'Letter ratio',
  num_special_chars: 'Special characters',
  has_at_symbol: "'@' in URL",
  has_ip_host: 'IP address host',
  uses_https: 'Uses HTTPS',
  num_subdomains: 'Subdomains',
  hostname_digits: 'Digits in hostname',
  suspicious_tld: 'Suspicious TLD',
  url_entropy: 'Character entropy',
  num_suspicious_keywords: 'Bait keywords',
  non_ascii_chars: 'Non-ASCII characters',
  has_punycode: 'Punycode host',
  is_shortener: 'URL shortener',
  has_port: 'Explicit port',
  double_slash_redirect: "'//' redirect",
  longest_token: 'Longest token',
  is_brand_domain: 'Official brand domain',
  brand_edit_distance: 'Edits from nearest brand',
  typosquat_brand: 'Typosquat of a brand',
  homoglyph_brand: 'Homoglyph of a brand',
  brand_in_domain_combo: 'Brand + words in domain',
  brand_in_subdomain_or_path: 'Brand outside real domain',
};
