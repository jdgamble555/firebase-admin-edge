import { describe, expect, it } from 'vitest';
import { parseFirebaseConfig, parseServiceAccount } from './index.js';
import type { FirebaseConfig, ServiceAccount } from './auth/firebase-types.js';

const serviceAccount: ServiceAccount = {
    type: 'service_account',
    project_id: 'project',
    private_key_id: 'key-id',
    private_key:
        '-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n',
    client_email: 'admin@project.iam.gserviceaccount.com',
    client_id: 'client-id',
    auth_uri: 'https://accounts.google.com/o/oauth2/auth',
    token_uri: 'https://oauth2.googleapis.com/token',
    auth_provider_x509_cert_url: 'https://www.googleapis.com/oauth2/v1/certs',
    client_x509_cert_url:
        'https://www.googleapis.com/robot/v1/metadata/x509/admin'
};
const firebaseConfig: FirebaseConfig = {
    apiKey: 'api-key',
    authDomain: 'project.firebaseapp.com',
    projectId: 'project'
};

describe.each([
    {
        name: 'parseServiceAccount',
        parse: parseServiceAccount,
        config: serviceAccount,
        optionalFields: ['universe_domain']
    },
    {
        name: 'parseFirebaseConfig',
        parse: parseFirebaseConfig,
        config: firebaseConfig,
        optionalFields: [
            'storageBucket',
            'messagingSenderId',
            'appId',
            'measurementId'
        ]
    }
])('$name', ({ parse, config, optionalFields }) => {
    it('parses required fields and preserves additional fields', () => {
        const input = { ...config, additional: 'preserved' };
        expect(parse(` \n${JSON.stringify(input)}\n `)).toEqual(input);
    });

    it.each([
        undefined,
        null,
        123,
        {},
        '',
        '  ',
        '{secret',
        'null',
        '[]',
        '1',
        '"text"',
        'true'
    ])('rejects invalid input %j without exposing it', (input) => {
        expect(() => parse(input as string)).toThrow(TypeError);
        expect(() => parse(input as string)).not.toThrow(/secret/);
    });

    it.each(Object.keys(config))('validates required field %s', (field) => {
        for (const invalid of [undefined, null, '', '  ', 123, false, {}, []]) {
            const input = { ...config, [field]: invalid };
            expect(() => parse(JSON.stringify(input))).toThrow(field);
        }
    });

    it.each(optionalFields)('validates optional field %s', (field) => {
        const input = { ...config, [field]: 'optional-value' };
        expect(parse(JSON.stringify(input))).toEqual(input);
        expect(parse(JSON.stringify({ ...config, [field]: '' }))).toEqual({
            ...config,
            [field]: ''
        });

        for (const invalid of [null, 123, false, {}, []]) {
            expect(() =>
                parse(JSON.stringify({ ...config, [field]: invalid }))
            ).toThrow(field);
        }
    });
});

it('rejects other credential types', () => {
    expect(() =>
        parseServiceAccount(
            JSON.stringify({ ...serviceAccount, type: 'authorized_user' })
        )
    ).toThrow('ServiceAccount.type must be "service_account".');
});

it('decodes JSON private key newline escapes', () => {
    const account = parseServiceAccount(JSON.stringify(serviceAccount));
    expect(account.private_key).toBe(serviceAccount.private_key);
    expect(account.private_key).toContain('\n');
});
