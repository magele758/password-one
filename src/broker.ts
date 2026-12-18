import { execFile } from 'node:child_process';
import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpRequest, type IncomingMessage, type OutgoingHttpHeaders } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { basename } from 'node:path';
import { performance } from 'node:perf_hooks';
import { OutputScrubber } from './scrubber.ts';
import {
  LeaseError,
  PasswordOneError,
  PolicyViolationError,
  type ProxyExecRequest,
  type ProxyExecResponse,
  type ProxyHttpRequest,
  type ProxyHttpResponse,
  type RedirectHopRecord,
  type ScrubResult,
} from './types.ts';
import { hostMatchesAny, PasswordOneVault, type ResolvedSecretRecord } from './vault.ts';

const PLACEHOLDER_REGEX = /\{\{pw1:\/\/([a-zA-Z0-9][a-zA-Z0-9._/-]{0,126}[a-zA-Z0-9])\}\}/g;
const DIRECT_HANDLE_REGEX = /pw1:\/\/([a-zA-Z0-9][a-zA-Z0-9._/-]{0,126}[a-zA-Z0-9])/g;
const PLACEHOLDER_DETECT = /\{\{pw1:\/\/([a-zA-Z0-9][a-zA-Z0-9._/-]{0,126}[a-zA-Z0-9])\}\}/;
const DIRECT_HANDLE_DETECT = /pw1:\/\/([a-zA-Z0-9][a-zA-Z0-9._/-]{0,126}[a-zA-Z0-9])/;

const FORBIDDEN_SNIFF_COMMANDS = new Set([
  'env',
  'printenv',
  'set',
  'export',
  'declare',
  'typeset',
]);

const FORBIDDEN_INJECT_ENV_KEYS = new Set([
  'PATH',
  'IFS',
  'ENV',
  'CDPATH',
  'BASH_ENV',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'NODE_OPTIONS',
  'NODE_PATH',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'PYTHONHOME',
  'PERL5OPT',
  'RUBYOPT',
  'JAVA_TOOL_OPTIONS',
  '_JAVA_OPTIONS',
  'OPENSSL_CONF',
  'GCONV_PATH',
]);

const SAFE_OS_ENV_KEYS = ['PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ', 'TERM', 'SystemRoot'];

export interface HostResolveOverride {
  address: string;
  port?: number;
  /**
   * Extra resolved records checked together with `address`.
   * Any forbidden record denies the host (split-horizon / rebinding guard).
   */
  addresses?: string[];
}

export interface ResolvedAddressRecord {
  address: string;
}

export interface PinnedAddress {
  address: string;
  family: 4 | 6;
}

const HANDLE_SCAN_MAX_DEPTH = 40;

export function containsSecretHandle(value: unknown, seen?: WeakSet<object>, depth = 0): boolean {
  if (depth > HANDLE_SCAN_MAX_DEPTH) return true;
  if (typeof value === 'string') {
    return PLACEHOLDER_DETECT.test(value) || DIRECT_HANDLE_DETECT.test(value);
  }
  if (typeof value !== 'object' || value === null) return false;
  const visited = seen ?? new WeakSet<object>();
  if (visited.has(value)) return false;
  visited.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => containsSecretHandle(item, visited, depth + 1));
  }
  return Object.entries(value).some(
    ([key, child]) => containsSecretHandle(key, visited, depth + 1) || containsSecretHandle(child, visited, depth + 1)
  );
}

export function normalizeLookupHostname(hostname: string): string {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  const zone = host.indexOf('%');
  if (zone !== -1) host = host.slice(0, zone);
  return host;
}

function parseIPv4(address: string): number | null {
  const parts = address.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    octets.push(octet);
  }
  return (((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0);
}

function parseIPv6Hextets(address: string): number[] | null {
  let text = normalizeLookupHostname(address);
  if (!text.includes(':')) return null;
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);

  const dot = text.indexOf('.');
  if (dot !== -1) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4 = parseIPv4(text.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  if (text.includes(':::')) return null;
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1) {
    if (left.length !== 8) return null;
  } else if (left.length + right.length > 7) {
    return null;
  }
  const missing = halves.length === 1 ? 0 : 8 - (left.length + right.length);
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  const hextets: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    hextets.push(Number.parseInt(group, 16));
  }
  return hextets;
}

type AddressClass = 'public' | 'private' | 'forbidden';

function classifyIPv4(ip: number): AddressClass {
  const o1 = (ip >>> 24) & 0xff;
  const o2 = (ip >>> 16) & 0xff;
  if (o1 === 0) return 'forbidden';
  if (o1 === 169 && o2 === 254) return 'forbidden';
  if (o1 >= 224 && o1 <= 239) return 'forbidden';
  if (o1 === 127 || o1 === 10) return 'private';
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return 'private';
  if (o1 === 192 && o2 === 168) return 'private';
  if (o1 === 100 && o2 >= 64 && o2 <= 127) return 'private';
  return 'public';
}

function isIpv4Mapped(hextets: readonly number[]): boolean {
  return hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 && hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0xffff;
}

function classifyIPv6(hextets: readonly number[]): AddressClass {
  if (isIpv4Mapped(hextets)) {
    return classifyIPv4((((hextets[6]! << 16) | hextets[7]!) >>> 0));
  }
  const allZero = hextets.every((part) => part === 0);
  if (allZero) return 'forbidden';
  if (hextets.slice(0, 7).every((part) => part === 0) && hextets[7] === 1) return 'private';
  if ((hextets[0]! & 0xff00) === 0xff00) return 'forbidden';
  if ((hextets[0]! & 0xffc0) === 0xfe80) return 'forbidden';
  if (
    hextets[0] === 0xfd00 &&
    hextets[1] === 0x0ec2 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    hextets[6] === 0 &&
    hextets[7] === 0x0254
  ) {
    return 'forbidden';
  }
  if ((hextets[0]! & 0xfe00) === 0xfc00) return 'private';
  return 'public';
}

function classifyAddress(address: string): AddressClass | null {
  const normalized = normalizeLookupHostname(address);
  const v4 = parseIPv4(normalized);
  if (v4 !== null) return classifyIPv4(v4);
  const v6 = parseIPv6Hextets(normalized);
  if (!v6) return null;
  return classifyIPv6(v6);
}

function addressFamily(address: string): 4 | 6 | null {
  const normalized = normalizeLookupHostname(address);
  if (parseIPv4(normalized) !== null) return 4;
  if (parseIPv6Hextets(normalized) !== null) return 6;
  return null;
}

/**
 * Reject link-local, cloud metadata, unspecified, and multicast addresses unconditionally.
 * Reject private and loopback addresses unless `allowPrivateNetwork` is true.
 * Any single bad record fails the whole answer set.
 */
export function assertResolvedAddress(
  hostname: string,
  records: readonly ResolvedAddressRecord[],
  allowPrivateNetwork: boolean
): PinnedAddress {
  if (records.length === 0) {
    throw new PolicyViolationError(`DNS resolution for host "${hostname}" returned no addresses`);
  }
  for (const record of records) {
    const kind = classifyAddress(record.address);
    const blocked = kind === null || kind === 'forbidden' || (kind === 'private' && allowPrivateNetwork !== true);
    if (blocked) {
      throw new PolicyViolationError(`Resolved address for host "${hostname}" is not permitted`);
    }
  }
  const pinned = normalizeLookupHostname(records[0]!.address);
  const family = addressFamily(pinned);
  if (family === null) {
    throw new PolicyViolationError(`Resolved address for host "${hostname}" is not permitted`);
  }
  return { address: pinned, family };
}

export interface BrokerOptions {
  /**
   * Optional DNS/socket routing map (similar to `curl --resolve host:port:addr`)
   * for isolated integration testing without mutating /etc/hosts.
   * Policy and origin checks always run against the logical URL hostname.
   */
  resolveOverrides?: Record<string, HostResolveOverride>;
}

function extractSecretAliasesFromText(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(PLACEHOLDER_REGEX)) {
    if (m[1]) found.add(m[1]);
  }
  for (const m of text.matchAll(DIRECT_HANDLE_REGEX)) {
    if (m[1]) found.add(m[1]);
  }
  return Array.from(found);
}

function replaceHandlesInText(text: string, resolved: ReadonlyMap<string, string>): string {
  let out = text.replace(PLACEHOLDER_REGEX, (full, alias: string) => {
    const val = resolved.get(alias);
    return val !== undefined ? val : full;
  });
  out = out.replace(DIRECT_HANDLE_REGEX, (full, alias: string) => {
    const val = resolved.get(alias);
    return val !== undefined ? val : full;
  });
  return out;
}

interface RawHttpResult {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
}

export class PasswordOneBroker {
  readonly #vault: PasswordOneVault;
  readonly #scrubber: OutputScrubber;
  readonly #resolveOverrides: Record<string, HostResolveOverride>;

  constructor(vault: PasswordOneVault, options?: BrokerOptions) {
    this.#vault = vault;
    this.#scrubber = new OutputScrubber();
    this.#resolveOverrides = {};
    if (options?.resolveOverrides) {
      for (const [k, v] of Object.entries(options.resolveOverrides)) {
        this.#resolveOverrides[k.toLowerCase()] = v;
      }
    }
  }

  scrubText(text: string, source = 'manual_scrub'): ScrubResult {
    const secrets = this.#vault.collectActiveSecretsForScrubber();
    const res = this.#scrubber.scrub(text, secrets);
    if (res.redactionsCount > 0) {
      this.#vault.appendAudit({
        action: 'OUTPUT_SCRUB',
        alias: res.redactedAliases[0] ?? null,
        toolName: source,
        decision: 'SCRUB',
        reason: `Scrubbed ${res.redactionsCount} sensitive token occurrence(s)`,
        redactionsCount: res.redactionsCount,
        metadata: {
          redactedAliases: res.redactedAliases,
          matches: res.matches,
        },
      });
    }
    return res;
  }

  async executeHttp(req: ProxyHttpRequest): Promise<ProxyHttpResponse> {
    const t0 = performance.now();
    if (!req.url || typeof req.url !== 'string') {
      throw new PasswordOneError('INVALID_INPUT', 'HTTP proxy request requires a valid url string');
    }

    // Collect all referenced secret handles across url, query, headers, body, and structured auth
    const referencedAliases = new Set<string>();
    for (const a of extractSecretAliasesFromText(req.url)) referencedAliases.add(a);
    for (const [qk, qv] of Object.entries(req.query ?? {})) {
      if (typeof qv !== 'string') {
        throw new PasswordOneError('INVALID_INPUT', `Query parameter "${qk}" value must be a string`);
      }
      if (extractSecretAliasesFromText(qk).length > 0) {
        throw new PolicyViolationError('Secret handles cannot be placed inside HTTP query parameter names');
      }
      for (const a of extractSecretAliasesFromText(qv)) referencedAliases.add(a);
    }
    for (const [hk, hv] of Object.entries(req.headers ?? {})) {
      if (typeof hv !== 'string') {
        throw new PasswordOneError('INVALID_INPUT', `HTTP header "${hk}" value must be a string`);
      }
      if (extractSecretAliasesFromText(hk).length > 0) {
        throw new PolicyViolationError('Secret handles cannot be placed inside HTTP header names');
      }
      for (const a of extractSecretAliasesFromText(hv)) referencedAliases.add(a);
    }
    if (req.body) {
      for (const a of extractSecretAliasesFromText(req.body)) referencedAliases.add(a);
    }
    if (req.auth) {
      if (req.auth.type === 'header' && extractSecretAliasesFromText(req.auth.headerName).length > 0) {
        throw new PolicyViolationError('Secret handles cannot be placed inside HTTP header names');
      }
      if (req.auth.type === 'query' && extractSecretAliasesFromText(req.auth.paramName).length > 0) {
        throw new PolicyViolationError('Secret handles cannot be placed inside HTTP query parameter names');
      }
      if (req.auth.type === 'basic') {
        for (const a of extractSecretAliasesFromText(req.auth.username)) referencedAliases.add(a);
      }
      if (req.auth.type === 'header' && req.auth.prefix) {
        for (const a of extractSecretAliasesFromText(req.auth.prefix)) referencedAliases.add(a);
      }
      for (const a of extractSecretAliasesFromText(req.auth.secret)) referencedAliases.add(a);
    }

    // Parse initial URL before substitution to ensure hostname/protocol do not carry secret handles
    let preCheckUrl: URL;
    try {
      preCheckUrl = new URL(req.url);
    } catch {
      throw new PasswordOneError('INVALID_INPUT', `Malformed target URL: "${req.url}"`);
    }

    if (preCheckUrl.protocol !== 'https:' && preCheckUrl.protocol !== 'http:') {
      this.#vault.appendAudit({
        action: 'HTTP_DENY',
        agentId: req.agentId ?? null,
        grantId: req.grantId ?? null,
        toolName: 'http',
        target: req.url,
        decision: 'DENY',
        reason: `Disallowed URL protocol "${preCheckUrl.protocol}"`,
      });
      throw new PolicyViolationError(`Unsupported URL protocol "${preCheckUrl.protocol}"; only https: (or policy-enabled http:) is permitted`);
    }

    if (preCheckUrl.username || preCheckUrl.password) {
      this.#vault.appendAudit({
        action: 'HTTP_DENY',
        agentId: req.agentId ?? null,
        grantId: req.grantId ?? null,
        toolName: 'http',
        target: `${preCheckUrl.origin}${preCheckUrl.pathname}`,
        decision: 'DENY',
        reason: 'Embedded URL userinfo authority trick rejected',
      });
      throw new PolicyViolationError('URLs containing embedded username/password authority components are forbidden');
    }

    if (
      extractSecretAliasesFromText(preCheckUrl.hostname).length > 0 ||
      req.url.split('?')[0]?.split('/').slice(0, 3).join('/').includes('pw1://')
    ) {
      this.#vault.appendAudit({
        action: 'HTTP_DENY',
        agentId: req.agentId ?? null,
        toolName: 'http',
        target: preCheckUrl.hostname,
        decision: 'DENY',
        reason: 'Secret handle forbidden inside URL authority/hostname (DNS exfiltration guard)',
      });
      throw new PolicyViolationError('Secret handles are forbidden inside URL hostname/authority');
    }

    // Reject explicit Host header spoofing
    for (const [hk, hv] of Object.entries(req.headers ?? {})) {
      if (hk.toLowerCase() === 'host') {
        const normalizedHeaderHost = hv.trim().toLowerCase();
        if (
          normalizedHeaderHost !== preCheckUrl.host.toLowerCase() &&
          normalizedHeaderHost !== preCheckUrl.hostname.toLowerCase()
        ) {
          this.#vault.appendAudit({
            action: 'HTTP_DENY',
            agentId: req.agentId ?? null,
            toolName: 'http',
            target: preCheckUrl.href,
            decision: 'DENY',
            reason: `Host header spoofing blocked ("${hv}" != "${preCheckUrl.host}")`,
          });
          throw new PolicyViolationError(`Host header "${hv}" does not match target URL host "${preCheckUrl.host}"`);
        }
      }
    }

    // Phase 1: Resolve and verify policy + AAD + grant eligibility for every referenced secret BEFORE consuming any grant
    const resolvedSecrets = new Map<string, ResolvedSecretRecord>();
    const plaintextMap = new Map<string, string>();

    for (const alias of referencedAliases) {
      const record = this.#vault.resolveSecretForBroker(alias);
      const { policy } = record.metadata;

      if (!policy.allowedTools.includes('http')) {
        this.#vault.appendAudit({
          action: 'HTTP_DENY',
          alias,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'http',
          target: preCheckUrl.origin,
          decision: 'DENY',
          reason: `Secret "${alias}" policy forbids "http" gateway`,
        });
        throw new PolicyViolationError(`Secret "${alias}" does not permit "http" execution`);
      }

      if (preCheckUrl.protocol === 'http:' && !policy.allowHttp) {
        this.#vault.appendAudit({
          action: 'HTTP_DENY',
          alias,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'http',
          target: preCheckUrl.origin,
          decision: 'DENY',
          reason: `Secret "${alias}" requires HTTPS; plain HTTP to "${preCheckUrl.hostname}" denied`,
        });
        throw new PolicyViolationError(`Secret "${alias}" requires HTTPS and forbids plain HTTP`);
      }

      if (!hostMatchesAny(preCheckUrl.hostname, policy.allowedHosts)) {
        this.#vault.appendAudit({
          action: 'HTTP_DENY',
          alias,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'http',
          target: preCheckUrl.href,
          decision: 'DENY',
          reason: `Confused-deputy/SSRF guard: host "${preCheckUrl.hostname}" is not in allowedHosts [${policy.allowedHosts.join(', ')}]`,
        });
        throw new PolicyViolationError(
          `Target host "${preCheckUrl.hostname}" is not authorized to receive secret "${alias}" (allowed: ${policy.allowedHosts.join(', ')})`
        );
      }

      if (policy.requireGrant && !req.grantId) {
        this.#vault.appendAudit({
          action: 'HTTP_DENY',
          alias,
          agentId: req.agentId ?? null,
          toolName: 'http',
          target: preCheckUrl.href,
          decision: 'DENY',
          reason: `Secret "${alias}" requires an active scoped grantId`,
        });
        throw new LeaseError(`Secret "${alias}" requires a scoped grantId`);
      }

      if (req.grantId) {
        try {
          this.#vault.validateGrant({
            grantId: req.grantId,
            alias,
            agentId: req.agentId,
            tool: 'http',
            targetHost: preCheckUrl.hostname,
          });
        } catch (err) {
          this.#vault.appendAudit({
            action: 'HTTP_DENY',
            alias,
            agentId: req.agentId ?? null,
            grantId: req.grantId,
            toolName: 'http',
            target: preCheckUrl.href,
            decision: 'DENY',
            reason: err instanceof Error ? err.message : 'Grant validation failed',
          });
          throw err;
        }
      }

      resolvedSecrets.set(alias, record);
      plaintextMap.set(alias, record.plaintext);
    }

    const allowPrivateNetwork =
      resolvedSecrets.size > 0 &&
      Array.from(resolvedSecrets.values()).every((rec) => rec.metadata.policy.allowPrivateNetwork === true);
    const primaryAliasEarly = Array.from(resolvedSecrets.keys())[0] ?? null;

    // Build initial request with JIT secret injection
    const targetUrl = new URL(replaceHandlesInText(req.url, plaintextMap));
    const secretQueryKeys = new Set<string>();
    for (const [qk, qv] of preCheckUrl.searchParams.entries()) {
      if (extractSecretAliasesFromText(qv).length > 0) {
        secretQueryKeys.add(qk);
      }
    }
    for (const [qk, qv] of Object.entries(req.query ?? {})) {
      if (extractSecretAliasesFromText(qv).length > 0) {
        secretQueryKeys.add(qk);
      }
      targetUrl.searchParams.set(qk, replaceHandlesInText(qv, plaintextMap));
    }

    const injectedHeaders: Record<string, string> = {};
    const secretHeaderNames = new Set<string>();

    for (const [hk, hv] of Object.entries(req.headers ?? {})) {
      if (extractSecretAliasesFromText(hv).length > 0) {
        secretHeaderNames.add(hk.toLowerCase());
      }
      injectedHeaders[hk] = replaceHandlesInText(hv, plaintextMap);
    }

    if (req.auth) {
      const resolvedAuthSecret = replaceHandlesInText(req.auth.secret, plaintextMap);
      if (req.auth.type === 'bearer') {
        injectedHeaders['Authorization'] = `Bearer ${resolvedAuthSecret}`;
        secretHeaderNames.add('authorization');
      } else if (req.auth.type === 'basic') {
        const resolvedAuthUser = replaceHandlesInText(req.auth.username, plaintextMap);
        const b64 = Buffer.from(`${resolvedAuthUser}:${resolvedAuthSecret}`, 'utf8').toString('base64');
        injectedHeaders['Authorization'] = `Basic ${b64}`;
        secretHeaderNames.add('authorization');
      } else if (req.auth.type === 'header') {
        const prefix = req.auth.prefix ? replaceHandlesInText(req.auth.prefix, plaintextMap) : '';
        injectedHeaders[req.auth.headerName] = `${prefix}${resolvedAuthSecret}`;
        secretHeaderNames.add(req.auth.headerName.toLowerCase());
      } else if (req.auth.type === 'query') {
        targetUrl.searchParams.set(req.auth.paramName, resolvedAuthSecret);
        secretQueryKeys.add(req.auth.paramName);
      }
    }

    const bodyHadSecrets = req.body ? extractSecretAliasesFromText(req.body).length > 0 : false;
    let currentBody: string | undefined = req.body ? replaceHandlesInText(req.body, plaintextMap) : undefined;
    let currentMethod = (req.method ?? 'GET').toUpperCase();
    let currentUrl = targetUrl;
    let currentHeaders = { ...injectedHeaders };

    const maxRedirects = Math.max(0, Math.min(10, req.maxRedirects ?? 5));
    const timeoutMs = req.timeoutMs ?? 10000;
    const redirects: RedirectHopRecord[] = [];

    try {
      if (normalizeLookupHostname(currentUrl.hostname) !== normalizeLookupHostname(preCheckUrl.hostname)) {
        throw new PolicyViolationError('Secret substitution changed the authorized target hostname');
      }

      let activePin = await this.#resolvePinnedAddress(currentUrl.hostname, allowPrivateNetwork, {
        action: 'HTTP_DENY',
        alias: primaryAliasEarly,
        agentId: req.agentId ?? null,
        grantId: req.grantId ?? null,
        target: `${currentUrl.origin}${currentUrl.pathname}`,
      });

      // Consume grants only after DNS resolution and address checks succeed.
      if (req.grantId) {
        for (const alias of referencedAliases) {
          try {
            this.#vault.consumeGrant({
              grantId: req.grantId,
              alias,
              agentId: req.agentId,
              tool: 'http',
              targetHost: preCheckUrl.hostname,
            });
          } catch (err) {
            this.#vault.appendAudit({
              action: 'HTTP_DENY',
              alias,
              agentId: req.agentId ?? null,
              grantId: req.grantId,
              toolName: 'http',
              target: preCheckUrl.href,
              decision: 'DENY',
              reason: err instanceof Error ? err.message : 'Grant consumption failed',
            });
            throw err;
          }
        }
      }

      let hop = 0;
      let rawRes: RawHttpResult;

      while (true) {
        rawRes = await this.#performSingleHttpHop({
          url: currentUrl,
          method: currentMethod,
          headers: currentHeaders,
          body: currentBody,
          timeoutMs,
          pinnedAddress: activePin.address,
          pinnedFamily: activePin.family,
        });

        const isRedirect =
          (rawRes.statusCode === 301 ||
            rawRes.statusCode === 302 ||
            rawRes.statusCode === 303 ||
            rawRes.statusCode === 307 ||
            rawRes.statusCode === 308) &&
          typeof rawRes.headers['location'] === 'string' &&
          rawRes.headers['location'].length > 0;

        if (!isRedirect || hop >= maxRedirects) {
          break;
        }

        const locationHeader = rawRes.headers['location']!;
        let nextUrl: URL;
        try {
          nextUrl = new URL(locationHeader, currentUrl);
        } catch {
          throw new PolicyViolationError(`Upstream returned malformed redirect Location "${locationHeader}"`);
        }

        if (nextUrl.protocol !== 'https:' && nextUrl.protocol !== 'http:') {
          throw new PolicyViolationError(`Redirect to disallowed protocol "${nextUrl.protocol}" blocked`);
        }
        if (nextUrl.username || nextUrl.password) {
          throw new PolicyViolationError('Redirect Location with embedded userinfo blocked');
        }

        const crossOrigin = nextUrl.origin !== currentUrl.origin;
        let strippedCredentials = false;

        if (crossOrigin && resolvedSecrets.size > 0) {
          for (const [alias, rec] of resolvedSecrets.entries()) {
            const hostAllowed = hostMatchesAny(nextUrl.hostname, rec.metadata.policy.allowedHosts);
            if (!hostAllowed && rec.metadata.policy.crossOriginRedirect === 'block') {
              this.#vault.appendAudit({
                action: 'REDIRECT_BLOCK',
                alias,
                agentId: req.agentId ?? null,
                grantId: req.grantId ?? null,
                toolName: 'http',
                target: `${currentUrl.origin} -> ${nextUrl.origin}`,
                decision: 'DENY',
                reason: `Blocked cross-origin ${rawRes.statusCode} redirect to unauthorized host "${nextUrl.hostname}"`,
              });
              throw new PolicyViolationError(
                `Cross-origin ${rawRes.statusCode} redirect from "${currentUrl.hostname}" to unauthorized host "${nextUrl.hostname}" blocked`
              );
            }
            if (nextUrl.protocol === 'http:' && !rec.metadata.policy.allowHttp && hostAllowed) {
              throw new PolicyViolationError(`HTTPS downgrade redirect to "${nextUrl.href}" blocked`);
            }
          }

          // Even when crossOriginRedirect === 'strip' (or between distinct allowlisted origins),
          // NEVER forward Authorization, Cookie, secret headers, secret query params, or secret bodies across origins!
          const sanitizedHeaders: Record<string, string> = {};
          for (const [hk, hv] of Object.entries(currentHeaders)) {
            const lower = hk.toLowerCase();
            if (
              lower === 'authorization' ||
              lower === 'proxy-authorization' ||
              lower === 'cookie' ||
              lower === 'host' ||
              secretHeaderNames.has(lower)
            ) {
              strippedCredentials = true;
              continue;
            }
            sanitizedHeaders[hk] = hv;
          }
          currentHeaders = sanitizedHeaders;

          for (const sqk of secretQueryKeys) {
            if (nextUrl.searchParams.has(sqk)) {
              nextUrl.searchParams.delete(sqk);
              strippedCredentials = true;
            }
          }

          // Also strip any reflected plaintext secret from redirect query params,
          // and block cross-origin redirects carrying secret material in target hostname/path
          let decodedNextPath = nextUrl.pathname;
          try {
            decodedNextPath = decodeURIComponent(nextUrl.pathname);
          } catch {
            // keep raw pathname if malformed percent-encoding
          }
          for (const secretVal of plaintextMap.values()) {
            if (
              nextUrl.hostname.includes(secretVal) ||
              nextUrl.pathname.includes(secretVal) ||
              decodedNextPath.includes(secretVal)
            ) {
              this.#vault.appendAudit({
                action: 'REDIRECT_BLOCK',
                alias: Array.from(resolvedSecrets.keys())[0] ?? null,
                agentId: req.agentId ?? null,
                grantId: req.grantId ?? null,
                toolName: 'http',
                target: `${currentUrl.origin} -> ${nextUrl.origin}`,
                decision: 'DENY',
                reason: `Blocked cross-origin ${rawRes.statusCode} redirect carrying secret material in target URL authority/path`,
              });
              throw new PolicyViolationError(
                `Cross-origin ${rawRes.statusCode} redirect carrying secret material in target URL blocked`
              );
            }
            for (const [k, v] of Array.from(nextUrl.searchParams.entries())) {
              if (v.includes(secretVal)) {
                nextUrl.searchParams.delete(k);
                strippedCredentials = true;
              }
            }
          }

          if (bodyHadSecrets) {
            currentBody = undefined;
            strippedCredentials = true;
          }

          this.#vault.appendAudit({
            action: 'REDIRECT_STRIP',
            alias: Array.from(resolvedSecrets.keys())[0] ?? null,
            agentId: req.agentId ?? null,
            grantId: req.grantId ?? null,
            toolName: 'http',
            target: `${currentUrl.origin} -> ${nextUrl.origin}`,
            decision: 'ALLOW',
            reason: `Stripped all credentials before following cross-origin ${rawRes.statusCode} redirect`,
          });
        }

        if (rawRes.statusCode === 301 || rawRes.statusCode === 302 || rawRes.statusCode === 303) {
          if (currentMethod !== 'GET' && currentMethod !== 'HEAD') {
            currentMethod = 'GET';
            currentBody = undefined;
          }
        }

        redirects.push({
          fromUrl: `${currentUrl.origin}${currentUrl.pathname}`,
          toUrl: `${nextUrl.origin}${nextUrl.pathname}`,
          statusCode: rawRes.statusCode,
          crossOrigin,
          strippedCredentials,
        });

        if (extractSecretAliasesFromText(nextUrl.hostname).length > 0) {
          throw new PolicyViolationError('Secret handles are forbidden inside redirect hostnames');
        }
        activePin = await this.#resolvePinnedAddress(nextUrl.hostname, allowPrivateNetwork, {
          action: 'REDIRECT_BLOCK',
          alias: primaryAliasEarly,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          target: `${currentUrl.origin} -> ${nextUrl.origin}`,
        });

        currentUrl = nextUrl;
        hop += 1;
      }

      // Scrub response headers, finalUrl, redirect trail, and body before returning to caller / LLM context
      const activeSecrets = this.#vault.collectActiveSecretsForScrubber();
      const bodyScrub = this.#scrubber.scrub(rawRes.body, activeSecrets);
      const headerScrub = this.#scrubber.scrubHeaders(rawRes.headers, activeSecrets);
      const urlScrub = this.#scrubber.scrub(currentUrl.href, activeSecrets);

      let redirectRedactions = 0;
      const redirectRedactedAliases: string[] = [];
      const scrubbedRedirects: RedirectHopRecord[] = redirects.map((hopRec) => {
        const fromScrub = this.#scrubber.scrub(hopRec.fromUrl, activeSecrets);
        const toScrub = this.#scrubber.scrub(hopRec.toUrl, activeSecrets);
        redirectRedactions += fromScrub.redactionsCount + toScrub.redactionsCount;
        redirectRedactedAliases.push(...fromScrub.redactedAliases, ...toScrub.redactedAliases);
        return {
          ...hopRec,
          fromUrl: fromScrub.scrubbedText,
          toUrl: toScrub.scrubbedText,
        };
      });

      const totalRedactions =
        bodyScrub.redactionsCount + headerScrub.redactionsCount + urlScrub.redactionsCount + redirectRedactions;
      const redactedAliases = Array.from(
        new Set([
          ...bodyScrub.redactedAliases,
          ...headerScrub.redactedAliases,
          ...urlScrub.redactedAliases,
          ...redirectRedactedAliases,
        ])
      ).sort();

      const primaryAlias = Array.from(resolvedSecrets.keys())[0] ?? null;
      this.#vault.appendAudit({
        action: 'HTTP_ALLOW',
        alias: primaryAlias,
        agentId: req.agentId ?? null,
        grantId: req.grantId ?? null,
        toolName: 'http',
        target: `${preCheckUrl.origin}${preCheckUrl.pathname}`,
        decision: 'ALLOW',
        reason: `Completed ${req.method ?? 'GET'} -> HTTP ${rawRes.statusCode}`,
        redactionsCount: totalRedactions,
        metadata: {
          referencedAliases: Array.from(resolvedSecrets.keys()),
          statusCode: rawRes.statusCode,
          redirectsCount: scrubbedRedirects.length,
          redactedAliases,
          pinnedAddress: activePin.address,
          resolvedAddresses: activePin.records,
        },
      });

      if (totalRedactions > 0) {
        this.#vault.appendAudit({
          action: 'OUTPUT_SCRUB',
          alias: redactedAliases[0] ?? primaryAlias,
          agentId: req.agentId ?? null,
          toolName: 'http',
          target: `${preCheckUrl.origin}${preCheckUrl.pathname}`,
          decision: 'SCRUB',
          reason: `Redacted ${totalRedactions} echoed credential artifact(s) from HTTP response`,
          redactionsCount: totalRedactions,
          metadata: {
            redactedAliases,
            bodyMatches: bodyScrub.matches,
          },
        });
      }

      return {
        status: rawRes.statusCode,
        headers: headerScrub.headers,
        body: bodyScrub.scrubbedText,
        finalUrl: urlScrub.scrubbedText,
        redirects: scrubbedRedirects,
        redactionsCount: totalRedactions,
        redactedAliases,
        durationMs: Number((performance.now() - t0).toFixed(3)),
      };
    } finally {
      plaintextMap.clear();
    }
  }

  #performSingleHttpHop(params: {
    url: URL;
    method: string;
    headers: Record<string, string>;
    body?: string;
    timeoutMs: number;
    pinnedAddress: string;
    pinnedFamily: 4 | 6;
  }): Promise<RawHttpResult> {
    return new Promise((resolve, reject) => {
      const logicalHostname = normalizeLookupHostname(params.url.hostname);
      const rawHost = params.url.hostname.toLowerCase();
      const override = this.#resolveOverrides[logicalHostname] ?? this.#resolveOverrides[rawHost];

      const connectPort = override?.port
        ? override.port
        : params.url.port
          ? Number(params.url.port)
          : params.url.protocol === 'https:'
            ? 443
            : 80;
      const pinnedAddress = params.pinnedAddress;
      const pinnedFamily = params.pinnedFamily;
      const servername = addressFamily(logicalHostname) === null ? logicalHostname : undefined;

      const outgoingHeaders: OutgoingHttpHeaders = { ...params.headers };
      const hasHost = Object.keys(outgoingHeaders).some((k) => k.toLowerCase() === 'host');
      if (!hasHost) {
        outgoingHeaders['Host'] = params.url.host;
      }
      if (params.body !== undefined) {
        const hasLen = Object.keys(outgoingHeaders).some((k) => k.toLowerCase() === 'content-length');
        if (!hasLen) {
          outgoingHeaders['Content-Length'] = Buffer.byteLength(params.body, 'utf8');
        }
      }

      const reqFn = params.url.protocol === 'https:' ? httpsRequest : httpRequest;
      let clientReq: ReturnType<typeof httpRequest>;
      try {
        clientReq = reqFn(
          {
            protocol: params.url.protocol,
            hostname: logicalHostname,
            port: connectPort,
            method: params.method,
            path: `${params.url.pathname}${params.url.search}`,
            headers: outgoingHeaders,
            timeout: params.timeoutMs,
            servername,
            autoSelectFamily: false,
            family: pinnedFamily,
            lookup: (_hostname, options, callback) => {
              const opts = typeof options === 'object' && options !== null ? options : {};
              if (opts.all === true) {
                callback(null, [{ address: pinnedAddress, family: pinnedFamily }]);
                return;
              }
              callback(null, pinnedAddress, pinnedFamily);
            },
          },
          (res: IncomingMessage) => {
            const chunks: Buffer[] = [];
            res.on('data', (chunk: Buffer | string) => {
              chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
            });
            res.on('end', () => {
              const flatHeaders: Record<string, string> = {};
              for (const [k, v] of Object.entries(res.headers)) {
                if (Array.isArray(v)) {
                  flatHeaders[k.toLowerCase()] = v.join(', ');
                } else if (typeof v === 'string') {
                  flatHeaders[k.toLowerCase()] = v;
                }
              }
              resolve({
                statusCode: res.statusCode ?? 0,
                headers: flatHeaders,
                body: Buffer.concat(chunks).toString('utf8'),
              });
            });
            res.on('error', (err: Error) => {
              const safeMsg = this.#scrubber.scrub(err.message, this.#vault.collectActiveSecretsForScrubber()).scrubbedText;
              reject(new PasswordOneError('UPSTREAM_ERROR', `Upstream response error: ${safeMsg}`, 502));
            });
          }
        );
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : 'Invalid outbound HTTP request';
        const safeMsg = this.#scrubber.scrub(rawMsg, this.#vault.collectActiveSecretsForScrubber()).scrubbedText;
        reject(new PasswordOneError('INVALID_INPUT', `Outbound HTTP request rejected: ${safeMsg}`, 400));
        return;
      }

      clientReq.setTimeout(params.timeoutMs, () => {
        clientReq.destroy(new Error(`HTTP request timed out after ${params.timeoutMs}ms`));
      });

      clientReq.on('error', (err: Error) => {
        // Scrub any error message before bubbling up
        const safeMsg = this.#scrubber.scrub(err.message, this.#vault.collectActiveSecretsForScrubber()).scrubbedText;
        reject(new PasswordOneError('UPSTREAM_ERROR', `Upstream connection failed: ${safeMsg}`, 502));
      });

      if (params.body !== undefined) {
        clientReq.write(params.body, 'utf8');
      }
      clientReq.end();
    });
  }

  async executeCommand(req: ProxyExecRequest): Promise<ProxyExecResponse> {
    const t0 = performance.now();
    const rawCommand = (req.command ?? '').trim();
    if (!rawCommand) {
      throw new PasswordOneError('INVALID_INPUT', 'Command binary name or path is required');
    }

    const cmdBase = basename(rawCommand);
    if (FORBIDDEN_SNIFF_COMMANDS.has(cmdBase.toLowerCase())) {
      this.#vault.appendAudit({
        action: 'EXEC_DENY',
        agentId: req.agentId ?? null,
        grantId: req.grantId ?? null,
        toolName: 'exec',
        target: rawCommand,
        decision: 'DENY',
        reason: `Blocked environment harvesting command "${cmdBase}"`,
      });
      throw new PolicyViolationError(
        `Environment inspection command "${cmdBase}" is forbidden by Password One clean-room policy`
      );
    }

    if (extractSecretAliasesFromText(rawCommand).length > 0) {
      throw new PolicyViolationError('Secret handles cannot be used as the executable binary path');
    }

    const args = req.args ?? [];
    const envAliases = new Set<string>();
    const argAliases = new Set<string>();

    for (const a of args) {
      for (const alias of extractSecretAliasesFromText(a)) {
        argAliases.add(alias);
      }
    }

    for (const [envKey, envVal] of Object.entries(req.secretEnv ?? {})) {
      if (typeof envVal !== 'string') {
        throw new PasswordOneError('INVALID_INPUT', `secretEnv "${envKey}" value must be a string`);
      }
      if (FORBIDDEN_INJECT_ENV_KEYS.has(envKey.toUpperCase())) {
        throw new PolicyViolationError(`Dynamic linker / runtime hijack variable "${envKey}" is forbidden`);
      }
      if (extractSecretAliasesFromText(envKey).length > 0) {
        throw new PolicyViolationError('Secret handles cannot be placed inside environment variable names');
      }
      const extracted = extractSecretAliasesFromText(envVal);
      if (extracted.length === 0) {
        // Support bare alias string in secretEnv if passed without pw1:// prefix
        envAliases.add(envVal.trim());
      } else {
        for (const alias of extracted) envAliases.add(alias);
      }
    }

    for (const [envKey, envVal] of Object.entries(req.env ?? {})) {
      if (typeof envVal !== 'string') {
        throw new PasswordOneError('INVALID_INPUT', `env "${envKey}" value must be a string`);
      }
      if (FORBIDDEN_INJECT_ENV_KEYS.has(envKey.toUpperCase())) {
        throw new PolicyViolationError(`Dynamic linker / runtime hijack variable "${envKey}" is forbidden`);
      }
      if (
        extractSecretAliasesFromText(envKey).length > 0 ||
        extractSecretAliasesFromText(envVal).length > 0
      ) {
        this.#vault.appendAudit({
          action: 'EXEC_DENY',
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'exec',
          target: cmdBase,
          decision: 'DENY',
          reason: `Rejected secret handle in non-secret env "${envKey}" (must use secretEnv)`,
        });
        throw new PolicyViolationError(
          `Secret handles are forbidden inside non-secret "env" ("${envKey}"); use "secretEnv" when policy permits allowEnvInjection`
        );
      }
    }

    const allAliases = new Set<string>([...envAliases, ...argAliases]);
    const plaintextMap = new Map<string, string>();

    // Phase 1: Validate all referenced secrets, policies, and grant eligibility BEFORE consuming grants
    for (const alias of allAliases) {
      const record = this.#vault.resolveSecretForBroker(alias);
      const { policy } = record.metadata;

      if (!policy.allowedTools.includes('exec')) {
        this.#vault.appendAudit({
          action: 'EXEC_DENY',
          alias,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'exec',
          target: cmdBase,
          decision: 'DENY',
          reason: `Secret "${alias}" policy forbids "exec" subprocess gateway`,
        });
        throw new PolicyViolationError(`Secret "${alias}" does not permit "exec" subprocess execution`);
      }

      if (policy.allowedCommands.length === 0 || !policy.allowedCommands.includes(cmdBase)) {
        this.#vault.appendAudit({
          action: 'EXEC_DENY',
          alias,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'exec',
          target: cmdBase,
          decision: 'DENY',
          reason: `Command "${cmdBase}" is not in allowedCommands [${policy.allowedCommands.join(', ')}]`,
        });
        throw new PolicyViolationError(
          `Command "${cmdBase}" is not authorized to access secret "${alias}" (allowed: ${policy.allowedCommands.join(', ')})`
        );
      }

      if (envAliases.has(alias) && !policy.allowEnvInjection) {
        this.#vault.appendAudit({
          action: 'EXEC_DENY',
          alias,
          agentId: req.agentId ?? null,
          grantId: req.grantId ?? null,
          toolName: 'exec',
          target: cmdBase,
          decision: 'DENY',
          reason: `Secret "${alias}" forbids environment variable injection (allowEnvInjection=false)`,
        });
        throw new PolicyViolationError(`Secret "${alias}" policy forbids environment variable injection`);
      }

      if (policy.requireGrant && !req.grantId) {
        this.#vault.appendAudit({
          action: 'EXEC_DENY',
          alias,
          agentId: req.agentId ?? null,
          toolName: 'exec',
          target: cmdBase,
          decision: 'DENY',
          reason: `Secret "${alias}" requires an active scoped grantId`,
        });
        throw new LeaseError(`Secret "${alias}" requires a scoped grantId`);
      }

      if (req.grantId) {
        try {
          this.#vault.validateGrant({
            grantId: req.grantId,
            alias,
            agentId: req.agentId,
            tool: 'exec',
          });
        } catch (err) {
          this.#vault.appendAudit({
            action: 'EXEC_DENY',
            alias,
            agentId: req.agentId ?? null,
            grantId: req.grantId,
            toolName: 'exec',
            target: cmdBase,
            decision: 'DENY',
            reason: err instanceof Error ? err.message : 'Grant validation failed',
          });
          throw err;
        }
      }

      plaintextMap.set(alias, record.plaintext);
    }

    // Phase 2: Consume validated grants only after all secrets pass policy checks
    if (req.grantId) {
      for (const alias of allAliases) {
        try {
          this.#vault.consumeGrant({
            grantId: req.grantId,
            alias,
            agentId: req.agentId,
            tool: 'exec',
          });
        } catch (err) {
          this.#vault.appendAudit({
            action: 'EXEC_DENY',
            alias,
            agentId: req.agentId ?? null,
            grantId: req.grantId,
            toolName: 'exec',
            target: cmdBase,
            decision: 'DENY',
            reason: err instanceof Error ? err.message : 'Grant consumption failed',
          });
          throw err;
        }
      }
    }

    // Construct clean-room minimal environment (never inherit ambient host secrets!)
    const sterileEnv: Record<string, string> = {};
    for (const k of SAFE_OS_ENV_KEYS) {
      const val = process.env[k];
      if (val !== undefined) sterileEnv[k] = val;
    }
    for (const [k, v] of Object.entries(req.env ?? {})) {
      sterileEnv[k] = v;
    }
    for (const [k, rawRef] of Object.entries(req.secretEnv ?? {})) {
      const extracted = extractSecretAliasesFromText(rawRef);
      if (extracted.length === 0) {
        const direct = plaintextMap.get(rawRef.trim());
        if (direct !== undefined) sterileEnv[k] = direct;
      } else {
        sterileEnv[k] = replaceHandlesInText(rawRef, plaintextMap);
      }
    }

    const resolvedArgs = args.map((a) => replaceHandlesInText(a, plaintextMap));
    const timeoutMs = req.timeoutMs ?? 10000;

    try {
      const rawExec = await new Promise<{ exitCode: number; stdout: string; stderr: string }>((resolve) => {
        execFile(
          rawCommand,
          resolvedArgs,
          {
            cwd: req.cwd,
            env: sterileEnv,
            timeout: timeoutMs,
            maxBuffer: 4 * 1024 * 1024,
            shell: false,
          },
          (error, stdout, stderr) => {
            if (!error) {
              resolve({ exitCode: 0, stdout, stderr });
              return;
            }
            const exitCode = typeof error.code === 'number' ? error.code : 1;
            const extraErr = stderr || (error.killed ? `Process killed after timeout (${timeoutMs}ms)` : error.message);
            resolve({
              exitCode,
              stdout: stdout ?? '',
              stderr: extraErr,
            });
          }
        );
      });

      // Bidirectional multi-encoding scrub across both stdout and stderr
      const activeSecrets = this.#vault.collectActiveSecretsForScrubber();
      const stdoutScrub = this.#scrubber.scrub(rawExec.stdout, activeSecrets);
      const stderrScrub = this.#scrubber.scrub(rawExec.stderr, activeSecrets);
      const totalRedactions = stdoutScrub.redactionsCount + stderrScrub.redactionsCount;
      const redactedAliases = Array.from(
        new Set([...stdoutScrub.redactedAliases, ...stderrScrub.redactedAliases])
      ).sort();

      const primaryAlias = Array.from(allAliases)[0] ?? null;
      this.#vault.appendAudit({
        action: 'EXEC_ALLOW',
        alias: primaryAlias,
        agentId: req.agentId ?? null,
        grantId: req.grantId ?? null,
        toolName: 'exec',
        target: cmdBase,
        decision: 'ALLOW',
        reason: `Executed "${cmdBase}" (exitCode=${rawExec.exitCode})`,
        redactionsCount: totalRedactions,
        metadata: {
          referencedAliases: Array.from(allAliases),
          exitCode: rawExec.exitCode,
          redactedAliases,
        },
      });

      if (totalRedactions > 0) {
        this.#vault.appendAudit({
          action: 'OUTPUT_SCRUB',
          alias: redactedAliases[0] ?? primaryAlias,
          agentId: req.agentId ?? null,
          toolName: 'exec',
          target: cmdBase,
          decision: 'SCRUB',
          reason: `Redacted ${totalRedactions} credential artifact(s) from subprocess stdout/stderr`,
          redactionsCount: totalRedactions,
          metadata: {
            redactedAliases,
            stdoutMatches: stdoutScrub.matches,
            stderrMatches: stderrScrub.matches,
          },
        });
      }

      return {
        exitCode: rawExec.exitCode,
        stdout: stdoutScrub.scrubbedText,
        stderr: stderrScrub.scrubbedText,
        redactionsCount: totalRedactions,
        redactedAliases,
        durationMs: Number((performance.now() - t0).toFixed(3)),
      };
    } finally {
      plaintextMap.clear();
      for (const k of Object.keys(req.secretEnv ?? {})) {
        delete sterileEnv[k];
      }
    }
  }

  async #resolvePinnedAddress(
    hostname: string,
    allowPrivateNetwork: boolean,
    audit: {
      action: string;
      alias: string | null;
      agentId: string | null;
      grantId: string | null;
      target: string;
    }
  ): Promise<PinnedAddress & { records: string[] }> {
    const normalized = normalizeLookupHostname(hostname);
    let records: string[] = [];
    try {
      records = await this.#collectResolutionRecords(normalized, hostname);
    } catch {
      this.#auditAddressDenial(audit, normalized, records, `DNS resolution failed for host "${normalized}"`);
      throw new PolicyViolationError(`DNS resolution failed for host "${normalized}"`);
    }
    if (records.length === 0) {
      this.#auditAddressDenial(audit, normalized, records, `DNS resolution failed for host "${normalized}"`);
      throw new PolicyViolationError(`DNS resolution failed for host "${normalized}"`);
    }
    try {
      const pinned = assertResolvedAddress(
        normalized,
        records.map((address) => ({ address })),
        allowPrivateNetwork
      );
      return { ...pinned, records };
    } catch {
      this.#auditAddressDenial(
        audit,
        normalized,
        records,
        `Resolved address for host "${normalized}" is not permitted`
      );
      throw new PolicyViolationError(`Resolved address for host "${normalized}" is not permitted`);
    }
  }

  #auditAddressDenial(
    audit: {
      action: string;
      alias: string | null;
      agentId: string | null;
      grantId: string | null;
      target: string;
    },
    hostname: string,
    records: readonly string[],
    reason: string
  ): void {
    this.#vault.appendAudit({
      action: audit.action,
      alias: audit.alias,
      agentId: audit.agentId,
      grantId: audit.grantId,
      toolName: 'http',
      target: audit.target,
      decision: 'DENY',
      reason,
      metadata: {
        hostname,
        resolvedAddresses: [...records],
      },
    });
  }

  async #collectResolutionRecords(normalizedHost: string, rawHostname: string): Promise<string[]> {
    const override =
      this.#resolveOverrides[normalizedHost] ?? this.#resolveOverrides[rawHostname.trim().toLowerCase()];
    if (override) {
      const extras = Array.isArray(override.addresses) ? override.addresses : [];
      return [override.address, ...extras].map((item) => item.trim()).filter((item) => item.length > 0);
    }

    if (addressFamily(normalizedHost) !== null) {
      let fromDns: string[] = [];
      try {
        const lookedUp = await dnsLookup(normalizedHost, { all: true, verbatim: true });
        fromDns = lookedUp.map((item) => item.address);
      } catch {
        fromDns = [];
      }
      const records = [normalizedHost];
      for (const address of fromDns) {
        if (!records.includes(address)) records.push(address);
      }
      return records;
    }

    const lookedUp = await dnsLookup(normalizedHost, { all: true, verbatim: true });
    return lookedUp.map((item) => item.address);
  }
}
