import type { FirebaseConfig, ServiceAccount } from './auth/firebase-types.js';

function parseConfig<T>(
    json: string,
    name: string,
    requiredFields: readonly string[],
    optionalFields: readonly string[]
): T {
    if (typeof json !== 'string' || !json.trim()) {
        throw new TypeError(`${name} must be a non-empty JSON string.`);
    }

    let config: unknown;
    try {
        config = JSON.parse(json);
    } catch {
        throw new TypeError(`${name} must contain valid JSON.`);
    }

    if (!config || typeof config !== 'object' || Array.isArray(config)) {
        throw new TypeError(`${name} must be a JSON object.`);
    }

    const fields = config as Record<string, unknown>;
    for (const field of requiredFields) {
        const value = fields[field];
        if (typeof value !== 'string' || !value.trim()) {
            throw new TypeError(`${name}.${field} must be a non-empty string.`);
        }
    }

    for (const field of optionalFields) {
        if (field in fields && typeof fields[field] !== 'string') {
            throw new TypeError(`${name}.${field} must be a string.`);
        }
    }

    return config as T;
}

/** Parses and validates a Firebase Admin service account JSON string. */
export function parseServiceAccount(json: string): ServiceAccount {
    const account = parseConfig<ServiceAccount>(
        json,
        'ServiceAccount',
        [
            'type',
            'project_id',
            'private_key_id',
            'private_key',
            'client_email',
            'client_id',
            'auth_uri',
            'token_uri',
            'auth_provider_x509_cert_url',
            'client_x509_cert_url'
        ],
        ['universe_domain']
    );
    if (account.type !== 'service_account') {
        throw new TypeError('ServiceAccount.type must be "service_account".');
    }

    return account;
}

/** Parses and validates a Firebase client configuration JSON string. */
export function parseFirebaseConfig(json: string): FirebaseConfig {
    return parseConfig<FirebaseConfig>(
        json,
        'FirebaseConfig',
        ['apiKey', 'authDomain', 'projectId'],
        ['storageBucket', 'messagingSenderId', 'appId', 'measurementId']
    );
}
