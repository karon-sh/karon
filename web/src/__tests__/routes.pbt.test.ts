import { afterEach, describe, expect, it, vi } from 'vitest';
import * as fc from 'fast-check';
import {
  buildExternalDemoUrl,
  isDemoHost,
  parseRoute,
  stripBase,
  withBase,
  type AppView,
} from '../routes';
import { readInitialAppId, readInitialTab, VALID_TABS } from '../hooks/useKaronNavigation';

const VALID_KINDS = new Set<AppView['kind']>([
  'home',
  'platform',
  'pricing',
  'insights',
  'docs',
  'app',
]);

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe('Property-Based Tests: routes.ts & navigation parsing', () => {
  it('parseRoute never throws on arbitrary Unicode, percent-encoded, or deep-slash paths and always returns a valid AppView', () => {
    const pathArb = fc.oneof(
      fc.string(),
      fc
        .array(fc.string({ maxLength: 24 }), { minLength: 0, maxLength: 8 })
        .map((segs) => '/' + segs.join('/')),
      fc
        .tuple(
          fc.constantFrom('/app', '/platform', '/pricing', '/insights', '/docs', '/'),
          fc.string({ maxLength: 40 })
        )
        .map(([prefix, tail]) => `${prefix}/${encodeURIComponent(tail)}`),
      fc.string({ unit: 'grapheme', maxLength: 50 }).map((s) => `/${s}`)
    );

    fc.assert(
      fc.property(pathArb, fc.option(fc.string({ maxLength: 60 }), { nil: undefined }), (path, host) => {
        const view = parseRoute(path, host);
        expect(VALID_KINDS.has(view.kind)).toBe(true);
        if (view.kind === 'docs') {
          expect(typeof view.slug).toBe('string');
          expect(view.slug.length).toBeGreaterThan(0);
        }
        if (view.kind === 'insights' && view.slug !== undefined) {
          expect(typeof view.slug).toBe('string');
          expect(view.slug.length).toBeGreaterThan(0);
        }
      }),
      { numRuns: 300 }
    );
  });

  it('stripBase(withBase(relPath)) round-trip normalizes relative paths under root base', () => {
    const relPathArb = fc
      .array(fc.stringMatching(/^[a-zA-Z0-9._~-]{1,16}$/), { minLength: 0, maxLength: 5 })
      .map((segs) => segs.join('/'));

    fc.assert(
      fc.property(fc.boolean(), relPathArb, (leadingSlash, rel) => {
        const input = leadingSlash ? `/${rel}` : rel;
        const expected = rel ? `/${rel}` : '/';
        expect(stripBase(withBase(input))).toBe(expected);
      }),
      { numRuns: 200 }
    );
  });

  it('stripBase(withBase(relPath)) round-trip normalizes relative paths under non-root BASE_URL', async () => {
    vi.stubEnv('BASE_URL', '/karon');
    vi.resetModules();
    const mod = await import('../routes');
    expect(mod.BASE_PATH).toBe('/karon/');
    expect(mod.stripBase('/karon')).toBe('/');
    expect(mod.stripBase('/karon/')).toBe('/');

    const relPathArb = fc
      .array(fc.stringMatching(/^[a-zA-Z0-9._~-]{1,16}$/), { minLength: 0, maxLength: 5 })
      .map((segs) => segs.join('/'));

    fc.assert(
      fc.property(fc.boolean(), relPathArb, (leadingSlash, rel) => {
        const input = leadingSlash ? `/${rel}` : rel;
        const expected = rel ? `/${rel}` : '/';
        const full = mod.withBase(input);
        expect(full.startsWith('/karon/')).toBe(true);
        expect(mod.stripBase(full)).toBe(expected);
      }),
      { numRuns: 150 }
    );
  });

  it('buildExternalDemoUrl always URI-encodes arbitrary tab strings without breaking query syntax', async () => {
    // Default (no external demo URL) always returns local /app path
    fc.assert(
      fc.property(fc.option(fc.string({ maxLength: 60 }), { nil: undefined }), (tab) => {
        expect(buildExternalDemoUrl(tab)).toBe(withBase('/app'));
      }),
      { numRuns: 100 }
    );

    // With external demo URL set
    vi.stubGlobal('__KARON_DEMO_URL__', 'https://demo.karon.sh');
    vi.resetModules();
    const mod = await import('../routes');
    expect(mod.IS_STATIC_SITE).toBe(true);

    fc.assert(
      fc.property(fc.option(fc.string({ maxLength: 80 }), { nil: undefined }), (tab) => {
        const result = mod.buildExternalDemoUrl(tab);
        const parsed = new URL(result);
        expect(parsed.origin).toBe('https://demo.karon.sh');
        expect(parsed.pathname).toBe('/');
        expect(parsed.hash).toBe('');
        if (tab && tab !== 'overview') {
          expect(parsed.searchParams.get('tab')).toBe(tab);
          expect(Array.from(parsed.searchParams.keys())).toEqual(['tab']);
        } else {
          expect(parsed.search).toBe('');
        }
      }),
      { numRuns: 200 }
    );
  });

  it('isDemoHost is case-insensitive for exact allowlist hosts and rejects spoofing lookalikes', () => {
    const allowedHosts = ['demo.karon.sh', 'karon-demo.onrender.com'];

    // Random casing of allowed hosts must always match
    fc.assert(
      fc.property(
        fc.constantFrom(...allowedHosts),
        fc.array(fc.boolean(), { minLength: 25, maxLength: 25 }),
        (host, flips) => {
          const mixed = host
            .split('')
            .map((ch, i) => (flips[i] ? ch.toUpperCase() : ch.toLowerCase()))
            .join('');
          expect(isDemoHost(mixed)).toBe(true);
        }
      ),
      { numRuns: 150 }
    );

    // Arbitrary prefix/suffix spoofing around allowed hosts must never match
    fc.assert(
      fc.property(
        fc.constantFrom(...allowedHosts),
        fc.string({ minLength: 1, maxLength: 20 }),
        (host, extra) => {
          expect(isDemoHost(`${extra}${host}`)).toBe(false);
          expect(isDemoHost(`${host}${extra}`)).toBe(false);
          expect(isDemoHost(`${extra}.${host}`)).toBe(false);
          expect(isDemoHost(`${host}.${extra}`)).toBe(false);
        }
      ),
      { numRuns: 200 }
    );

    // Explicit known spoofing vectors
    expect(isDemoHost('evil-demo.karon.sh')).toBe(false);
    expect(isDemoHost('demo.karon.sh.evil.com')).toBe(false);
    expect(isDemoHost('karon-demo.onrender.com.attacker.io')).toBe(false);
    expect(isDemoHost('karon.sh')).toBe(false);
    expect(isDemoHost('')).toBe(false);
  });

  it('readInitialTab and readInitialAppId handle arbitrary query strings safely', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (rawQuery) => {
        const tab = readInitialTab(rawQuery);
        expect(VALID_TABS.has(tab)).toBe(true);

        const appId = readInitialAppId(rawQuery);
        if (appId !== null) {
          expect(appId.length).toBeGreaterThan(0);
          expect(appId).toBe(appId.trim());
        }
      }),
      { numRuns: 250 }
    );

    fc.assert(
      fc.property(
        fc.constantFrom(...Array.from(VALID_TABS)),
        fc.string({ minLength: 1, maxLength: 40 }).filter((s) => s.trim().length > 0),
        (validTab, appId) => {
          const qs = `?tab=${encodeURIComponent(validTab)}&app=${encodeURIComponent(appId)}`;
          expect(readInitialTab(qs)).toBe(validTab);
          expect(readInitialAppId(qs)).toBe(appId.trim());
        }
      ),
      { numRuns: 150 }
    );
  });
});
