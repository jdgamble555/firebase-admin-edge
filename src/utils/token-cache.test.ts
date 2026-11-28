import { afterEach, expect, it, vi } from 'vitest';
import { TokenCache } from './token-cache.js';
import type { CacheConfig } from '../auth/cache-types.js';

afterEach(() => vi.useRealTimers());

it('supports detached callbacks and cache adapters without binding', () => {
    const cache = new TokenCache();
    const otherCache = new TokenCache();
    const { get, set } = cache;
    const adapter: CacheConfig = { getCache: get, setCache: set };

    set('token', { access_token: 'first' });
    otherCache.set('token', { access_token: 'second' });

    expect(get<{ access_token: string }>('token')).toEqual({
        access_token: 'first'
    });
    expect(adapter.getCache<{ access_token: string }>('token')).toEqual({
        access_token: 'first'
    });

    adapter.setCache('token', 'updated');

    expect(cache.get<string>('token')).toBe('updated');
    expect(otherCache.get('token')).toEqual({ access_token: 'second' });
    expect(get('missing')).toBeUndefined();
});

it('preserves default and custom expiration for detached callbacks', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1000);
    const { get, set } = new TokenCache();

    set('default', 'value');
    set('custom', 'value', 100);
    set('zero', 'value', 0);

    expect(get('zero')).toBeUndefined();

    vi.advanceTimersByTime(100);

    expect(get('custom')).toBeUndefined();
    expect(get('default')).toBe('value');

    vi.advanceTimersByTime(3600 * 1000 - 100);

    expect(get('default')).toBeUndefined();
});

it('expires at the TTL boundary, including zero TTL', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1000);
    const cache = new TokenCache();
    cache.set('token', 'value', 100);
    vi.setSystemTime(1099);
    expect(cache.get('token')).toBe('value');
    vi.setSystemTime(1100);
    expect(cache.get('token')).toBeUndefined();
    expect(cache.has('token')).toBe(false);
    cache.set('zero', 'value', 0);
    expect(cache.get('zero')).toBeUndefined();
});
