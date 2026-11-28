import { describe, expect, expectTypeOf, it, vi } from 'vitest';
import { Profiles, ProfilesQuery } from './profiles.js';
import { IdentityQuery } from './auth/identity.js';
import { FieldValue } from './db/field-value.js';
import { FieldPath } from './db/field-path.js';
import { Timestamp } from './db/timestamp.js';
import { FirebaseEdgeError } from './auth/errors.js';
import type { Firestore } from './db/firestore.js';
import type { FirebaseAdminAuth } from './auth/firebase-admin-auth.js';
import type { Storage } from './storage/storage.js';

function setup(
    path = 'usernames',
    usersCollection = 'users',
    profilePhotosPath?: string,
    profilePhotoMaxBytes?: number | null,
    saveUsernameToClaims?: boolean,
    rolesCollection?: string,
    saveRoleToClaims?: boolean,
    // Existing behavior tests opt out; timestamp coverage below enables it explicitly.
    profileTimestamps = false
) {
    const documents = new Map<string, Record<string, unknown>>();
    const snapshot = (ref: { path: string }) => ({
        exists: documents.has(ref.path),
        data: () => documents.get(ref.path)
    });
    const transaction = {
        get: vi.fn(async (ref) => ({ error: null, data: snapshot(ref) })),
        set: vi.fn(
            (
                ref,
                value,
                options?: { merge?: boolean; mergeFields?: FieldPath[] }
            ) => {
                const stored =
                    options?.merge || options?.mergeFields
                        ? { ...documents.get(ref.path) }
                        : {};
                for (const [key, field] of Object.entries(value)) {
                    if (
                        field instanceof FieldValue &&
                        field.kind === 'delete'
                    ) {
                        delete stored[key];
                        continue;
                    }
                    stored[key] = field;
                }
                documents.set(ref.path, stored);
            }
        ),
        delete: vi.fn((ref) => documents.delete(ref.path))
    };
    const firestore = {
        writePhoto: vi.fn().mockResolvedValue({ error: null, data: undefined }),
        deleteProfile: vi
            .fn()
            .mockResolvedValue({ error: null, data: undefined }),
        readRoles: vi
            .fn()
            .mockResolvedValue({ error: null, data: { docs: [] } }),
        collection: vi.fn((path: string) => ({
            get: vi.fn(async () => {
                const { error } = await firestore.readRoles();
                if (error) {
                    return { error, data: null };
                }
                const docs = [...documents.entries()]
                    .filter(([key]) => key.startsWith(`${path}/`))
                    .map(([key, value]) => ({
                        id: key.slice(path.length + 1),
                        data: () => value
                    }));
                return { error: null, data: { docs } };
            })
        })),
        doc: vi.fn((path: string) => ({
            path,
            firestore: { _ignoreUndefinedProperties: false },
            delete: vi.fn(async () => {
                const { error } = await firestore.deleteProfile();
                if (error) {
                    return { error, data: null };
                }
                documents.delete(path);
                return { error: null, data: undefined };
            }),
            set: vi.fn(async (value, options) => {
                const { error } = await firestore.writePhoto(value, options);
                if (error) {
                    return { error, data: null };
                }
                transaction.set({ path }, value, options);
                return { error: null, data: undefined };
            }),
            get: vi.fn(async () => ({ error: null, data: snapshot({ path }) }))
        })),
        runTransaction: vi.fn(async (operation) => {
            try {
                const data = await operation(transaction);
                return { error: null, data };
            } catch (error) {
                return { error, data: null };
            }
        })
    };
    const adminAuth = {
        deleteUser: vi.fn().mockResolvedValue({ error: null, data: undefined }),
        listUsers: vi.fn().mockResolvedValue({
            error: null,
            data: { users: [] }
        }),
        _queryUsers: vi.fn().mockResolvedValue({ error: null, data: [] }),
        _countUsers: vi.fn().mockResolvedValue({ error: null, data: 0 }),
        updateUser: vi.fn().mockResolvedValue({ error: null, data: {} }),
        getUser: vi.fn().mockResolvedValue({
            error: null,
            data: { localId: 'user', customAttributes: '{"role":"member"}' }
        }),
        setCustomUserClaims: vi
            .fn()
            .mockResolvedValue({ error: null, data: undefined })
    };
    const storage = {
        download: vi.fn().mockResolvedValue({
            error: null,
            data: new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10])
        }),
        updateMetadata: vi.fn().mockResolvedValue({ error: null, data: {} }),
        downloadURL: vi.fn().mockResolvedValue({
            error: null,
            data: 'https://firebasestorage.googleapis.com/v0/b/photos-bucket/o/profile-photos%2Fuser%2Fnew?alt=media&token=abc'
        }),
        bucketName: 'photos-bucket',
        getMetadata: vi.fn().mockResolvedValue({
            error: null,
            data: {
                generation: '123',
                metageneration: '1',
                size: '100',
                contentType: 'image/png'
            }
        }),
        delete: vi.fn().mockResolvedValue({ error: null, data: undefined }),
        createResumableUpload: vi.fn().mockResolvedValue({
            error: null,
            data: 'https://example.com/resumable-session'
        }),
        getSignedUrl: vi.fn().mockResolvedValue({
            error: null,
            data: 'https://example.com/signed-upload'
        })
    };
    const profiles = new Profiles({
        firestore: firestore as unknown as Firestore,
        adminAuth: adminAuth as unknown as FirebaseAdminAuth,
        usernamesCollection: path,
        usersCollection,
        storage: storage as unknown as Storage,
        profilePhotosPath,
        profilePhotoMaxBytes,
        saveUsernameToClaims,
        rolesCollection,
        saveRoleToClaims,
        profileTimestamps
    });
    return { profiles, documents, firestore, transaction, adminAuth, storage };
}

describe('Profiles', () => {
    it.each([undefined, false])(
        'preserves Auth when deleteAuth is %s',
        async (deleteAuth) => {
            const { profiles, adminAuth } = setup();
            const { error } = await profiles
                .byUid('user')
                .delete({ deleteAuth });
            expect(error).toBeNull();
            expect(adminAuth.deleteUser).not.toHaveBeenCalled();
        }
    );

    it('deletes Auth before cleaning up reservations, photo and profile', async () => {
        const { profiles, documents, adminAuth, storage, transaction } =
            setup();
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        documents.set('usernames/alice', { uid: 'user' });
        documents.set('usernames/uid:user', { username: 'alice' });

        const { error, data } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });

        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user' });
        expect(adminAuth.deleteUser).toHaveBeenCalledExactlyOnceWith('user');
        expect(adminAuth.deleteUser.mock.invocationCallOrder[0]).toBeLessThan(
            transaction.delete.mock.invocationCallOrder[0]!
        );
        expect(documents.size).toBe(0);
        expect(storage.delete).toHaveBeenCalledWith('profile-photos/user/old', {
            ifGenerationMatch: '123'
        });
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    });

    it('preserves an Auth-only managed photo for cleanup retries', async () => {
        const { profiles, adminAuth, storage, documents } = setup();
        const photoURL =
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old';
        adminAuth.getUser.mockResolvedValue({
            error: null,
            data: {
                localId: 'user',
                photoUrl: photoURL
            }
        } as never);
        adminAuth.deleteUser.mockImplementationOnce(async () => {
            expect(documents.get('users/user')).toEqual({ photoURL });
            adminAuth.getUser.mockResolvedValue({
                error: null,
                data: null
            } as never);
            return { error: null, data: undefined };
        });
        storage.delete.mockResolvedValueOnce({
            error: new Error('Storage unavailable'),
            data: null
        } as never);

        const { error } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });
        expect(error).toBeInstanceOf(Error);
        expect(documents.get('users/user')).toMatchObject({ photoURL });

        const { error: retryError } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });
        expect(retryError).toBeNull();
        expect(documents.has('users/user')).toBe(false);
        expect(adminAuth.deleteUser).toHaveBeenCalledTimes(1);
        expect(storage.delete).toHaveBeenCalledWith('profile-photos/user/old', {
            ifGenerationMatch: '123'
        });
    });

    it('stops before deleting Auth if its managed photo reference cannot be saved', async () => {
        const { profiles, adminAuth, firestore, storage } = setup();
        adminAuth.getUser.mockResolvedValue({
            error: null,
            data: {
                localId: 'user',
                photoUrl:
                    'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
            }
        } as never);
        const failure = new Error('Firestore unavailable');
        firestore.writePhoto.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);

        const { error, data } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });

        expect(error).toBe(failure);
        expect(data).toBeNull();
        expect(adminAuth.deleteUser).not.toHaveBeenCalled();
        expect(storage.delete).not.toHaveBeenCalled();
    });

    it('stops cleanup when Auth deletion fails', async () => {
        const {
            profiles,
            documents,
            adminAuth,
            transaction,
            storage,
            firestore
        } = setup();
        documents.set('users/user', { displayName: 'Alice' });
        const failure = new Error('Auth unavailable');
        adminAuth.deleteUser.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);

        const { error, data } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });

        expect(error).toBe(failure);
        expect(data).toBeNull();
        expect(transaction.delete).not.toHaveBeenCalled();
        expect(storage.delete).not.toHaveBeenCalled();
        expect(firestore.deleteProfile).not.toHaveBeenCalled();
        expect(documents.get('users/user')).toEqual({ displayName: 'Alice' });
    });

    it('retries profile cleanup after Auth was deleted', async () => {
        const { profiles, documents, adminAuth, storage } = setup();
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        adminAuth.deleteUser.mockImplementationOnce(async () => {
            adminAuth.getUser.mockResolvedValue({
                error: new FirebaseEdgeError({
                    code: 'auth/admin-user-not-found',
                    message: 'Missing user'
                }),
                data: null
            } as never);
            return { error: null, data: undefined };
        });
        storage.delete.mockResolvedValueOnce({
            error: new Error('Storage unavailable'),
            data: null
        } as never);

        const { error } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });
        expect(error).toBeInstanceOf(Error);
        expect(documents.has('users/user')).toBe(true);

        const { error: retryError } = await profiles
            .byUid('user')
            .delete({ deleteAuth: true });
        expect(retryError).toBeNull();
        expect(adminAuth.deleteUser).toHaveBeenCalledTimes(1);
        expect(documents.has('users/user')).toBe(false);
    });

    it.each([null, [], true, { deleteAuth: 'true' }])(
        'rejects invalid deletion options %j before any operations',
        async (options) => {
            const { profiles, adminAuth, firestore } = setup();
            const { error, data } = await profiles
                .byUid('user')
                .delete(options as never);
            expect(error).toMatchObject({
                code: 'profiles/invalid-profile-options'
            });
            expect(data).toBeNull();
            expect(firestore.doc).not.toHaveBeenCalled();
            expect(adminAuth.getUser).not.toHaveBeenCalled();
            expect(adminAuth.deleteUser).not.toHaveBeenCalled();
        }
    );

    it.each([
        [undefined, true],
        [{ uid: 'user' }, true],
        [{ uid: 'other' }, false],
        [{}, false]
    ] as const)(
        'checks username ownership for the supplied UID: %j',
        async (reservation, expected) => {
            const { profiles, documents, adminAuth } = setup();
            if (reservation) {
                documents.set('usernames/alice', reservation);
            }
            const { error, data } = await profiles.usernames.isAvailable(
                'ALICE',
                { forUid: 'user' }
            );
            expect(error).toBeNull();
            expect(data).toBe(expected);
            expect(adminAuth.getUser).not.toHaveBeenCalled();
            expect(documents.get('usernames/alice')).toEqual(reservation);
        }
    );

    it.each([
        null,
        [],
        true,
        { forUid: '' },
        { forUid: null },
        { forUid: 1 },
        { forUid: 'x'.repeat(129) }
    ])(
        'rejects invalid availability options %j before reading Firestore',
        async (options) => {
            const { profiles, firestore } = setup();
            const { error, data } = await profiles.usernames.isAvailable(
                'alice',
                options as never
            );
            expect(error).toBeInstanceOf(Error);
            expect(data).toBeNull();
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it.each(['username', 'role'] as const)(
        'validates merged %s claims before any document writes',
        async (field) => {
            const { profiles, adminAuth, documents, transaction, firestore } =
                setup();
            documents.set('roles/editor', { name: 'Editor', description: '' });
            const claims = { padding: 'x'.repeat(975) };
            adminAuth.getUser.mockResolvedValue({
                error: null,
                data: {
                    localId: 'user',
                    customAttributes: JSON.stringify(claims)
                }
            });

            const { error, data } = await profiles
                .byUid('user')
                [field].set(field === 'username' ? 'long_username' : 'editor');

            expect(error).toMatchObject({
                code: 'auth/admin-api-invalid-argument'
            });
            expect(data).toBeNull();
            expect(transaction.set).not.toHaveBeenCalled();
            expect(firestore.writePhoto).not.toHaveBeenCalled();
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        }
    );

    it.each(['missing', 'null'])(
        'cleans up an orphaned profile when Auth returns %s',
        async (response) => {
            const { profiles, documents, adminAuth, storage } = setup();
            documents.set('users/user', {
                username: 'alice',
                _profileClaimFields: ['plan'],
                photoURL:
                    'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
            });
            documents.set('usernames/alice', { uid: 'other' });
            documents.set('usernames/uid:user', { username: 'previous' });
            documents.set('usernames/previous', { uid: 'user' });
            adminAuth.getUser.mockResolvedValue({
                error:
                    response === 'missing'
                        ? new FirebaseEdgeError({
                              code: 'auth/admin-user-not-found',
                              message: 'Missing user'
                          })
                        : null,
                data: null
            } as never);

            const { error, data } = await profiles.byUid('user').delete();

            expect(error).toBeNull();
            expect(data).toEqual({ uid: 'user' });
            expect(documents.has('users/user')).toBe(false);
            expect(documents.has('usernames/uid:user')).toBe(false);
            expect(documents.has('usernames/previous')).toBe(false);
            expect(documents.get('usernames/alice')).toEqual({ uid: 'other' });
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
            expect(storage.delete).toHaveBeenCalledWith(
                'profile-photos/user/old',
                { ifGenerationMatch: '123' }
            );

            const { error: repeatError } = await profiles
                .byUid('user')
                .delete();
            expect(repeatError).toBeNull();
        }
    );

    it('retains the orphaned profile photo for a cleanup retry', async () => {
        const { profiles, documents, adminAuth, storage } = setup();
        const photoURL =
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old';
        documents.set('users/user', { photoURL });
        adminAuth.getUser.mockResolvedValue({
            error: null,
            data: null
        } as never);
        storage.delete.mockResolvedValueOnce({
            error: new Error('Storage unavailable'),
            data: null
        } as never);

        const { error } = await profiles.byUid('user').delete();

        expect(error).toBeInstanceOf(Error);
        expect(documents.get('users/user')?.photoURL).toBe(photoURL);

        const { error: retryError } = await profiles.byUid('user').delete();
        expect(retryError).toBeNull();
        expect(documents.has('users/user')).toBe(false);
    });

    it('uses defaults when only required constructor options are provided', () => {
        const { firestore, adminAuth } = setup();
        const profiles = new Profiles({
            adminAuth: adminAuth as unknown as FirebaseAdminAuth,
            firestore: firestore as unknown as Firestore
        });

        expect(profiles).toMatchObject({
            firestore,
            adminAuth,
            usernamesCollection: 'usernames',
            usersCollection: 'users',
            storage: undefined,
            profilePhotosPath: 'profile-photos',
            profilePhotoMaxBytes: 8 * 1024 * 1024,
            saveUsernameToClaims: true,
            rolesCollection: 'roles',
            saveRoleToClaims: true,
            profileTimestamps: true
        });
    });

    it('defaults to usernames and accepts subcollections', () => {
        expect(setup().profiles.usernamesCollection).toBe('usernames');
        expect(setup().profiles.usersCollection).toBe('users');
        expect(setup('apps/main/names').profiles.usernamesCollection).toBe(
            'apps/main/names'
        );
    });

    it.each(['', '/users', 'apps/main', 'apps//users'])(
        'rejects invalid users collection path %s',
        (path) => {
            expect(() => setup('usernames', path)).toThrow();
        }
    );

    it('rejects sharing a collection with username reservations', () => {
        expect(() => setup('names', 'names')).toThrow('different collections');
    });

    it.each(['names', 'apps/main/users'])(
        'rejects roles sharing the collection %s',
        (rolesCollection) => {
            expect(() =>
                setup(
                    'names',
                    'apps/main/users',
                    undefined,
                    undefined,
                    undefined,
                    rolesCollection
                )
            ).toThrow('different collections');
        }
    );

    it('creates and merges usernames in the configured user document', async () => {
        const { profiles, documents, transaction } = setup(
            'names',
            'apps/main/users'
        );
        const { error: createError } = await profiles
            .byUid('user')
            .username.set('Alice');
        expect(createError).toBeNull();
        expect(documents.get('apps/main/users/user')).toEqual({
            username: 'alice'
        });

        documents.set('apps/main/users/user', {
            username: 'alice',
            displayName: 'Alice Smith'
        });
        const { error } = await profiles.byUid('user').username.set('Bobby');
        expect(error).toBeNull();
        expect(documents.get('apps/main/users/user')).toEqual({
            username: 'bobby',
            displayName: 'Alice Smith'
        });
        expect(transaction.set).toHaveBeenCalledWith(
            expect.objectContaining({ path: 'apps/main/users/user' }),
            { username: 'bobby' },
            { merge: true }
        );
    });

    it.each(['', '/names', 'apps/main', 'apps//names'])(
        'rejects invalid collection path %s',
        (path) => {
            expect(() => setup(path)).toThrow();
        }
    );

    it.each(['ab', 'a/b', 'hello world', '__bad__/', 'a'.repeat(31), null])(
        'rejects invalid username %s without accessing Firestore',
        async (username) => {
            const { profiles, firestore } = setup();
            const { error: checkedError } =
                await profiles.usernames.isAvailable(username as string);
            const { error: updatedError } = await profiles
                .byUid('user')
                .username.set(username as string);
            expect(checkedError).toMatchObject({
                code: 'profiles/invalid-username'
            });
            expect(updatedError).toMatchObject({
                code: 'profiles/invalid-username'
            });
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it('checks availability case-insensitively', async () => {
        const { profiles, documents } = setup();
        const available = await profiles.usernames.isAvailable('Alice');
        expect(available).toEqual({ error: null, data: true });
        documents.set('usernames/alice', { uid: 'other' });
        const taken = await profiles.usernames.isAvailable('ALICE');
        expect(taken).toEqual({ error: null, data: false });
    });

    it('claims, repeats, and renames a username atomically', async () => {
        const { profiles, documents, firestore } = setup('apps/main/names');
        const first = await profiles.byUid('user/id').username.set('Alice');
        expect(first).toEqual({
            error: null,
            data: { uid: 'user/id', username: 'alice' }
        });
        const { error: repeatedError } = await profiles
            .byUid('user/id')
            .username.set('ALICE');
        expect(repeatedError).toBeNull();
        const { error: renamedError } = await profiles
            .byUid('user/id')
            .username.set('Bobby');
        expect(renamedError).toBeNull();
        expect(documents.has('apps/main/names/alice')).toBe(false);
        expect(documents.get('apps/main/names/bobby')).toEqual({
            uid: 'user/id'
        });
        expect(documents.get('apps/main/names/uid:user%2Fid')).toEqual({
            username: 'bobby'
        });
        expect(documents.get('users/user%2Fid')).toEqual({ username: 'bobby' });
        expect(firestore.runTransaction).toHaveBeenCalledTimes(3);
    });

    it('rejects another owner without writing', async () => {
        const { profiles, documents, transaction } = setup();
        documents.set('usernames/alice', { uid: 'other' });
        const { error } = await profiles.byUid('user').username.set('Alice');
        expect(error).toMatchObject({ code: 'profiles/username-taken' });
        expect(transaction.set).not.toHaveBeenCalled();
        expect(transaction.delete).not.toHaveBeenCalled();
    });

    it.each(['', 'a'.repeat(129), null])(
        'rejects invalid uid %s',
        async (uid) => {
            const { profiles, firestore } = setup();
            const { error } = await profiles
                .byUid(uid as string)
                .username.set('Alice');
            expect(error).toBeInstanceOf(Error);
            expect(firestore.runTransaction).not.toHaveBeenCalled();
        }
    );

    it('propagates transaction read errors without writing', async () => {
        const { profiles, transaction } = setup();
        const failure = new Error('unavailable');
        transaction.get.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);
        const { error } = await profiles.byUid('user').username.set('Alice');
        expect(error).toBe(failure);
        expect(transaction.set).not.toHaveBeenCalled();
    });

    it('does not delete a previous reservation belonging to someone else', async () => {
        const { profiles, documents, transaction } = setup();
        documents.set('usernames/uid:user', { username: 'alice' });
        documents.set('usernames/alice', { uid: 'other' });
        const { error } = await profiles.byUid('user').username.set('Bobby');
        expect(error).toBeNull();
        expect(transaction.delete).not.toHaveBeenCalled();
    });
});

it('sets the canonical username claim after commit while preserving existing claims', async () => {
    const { profiles, adminAuth, firestore } = setup();
    const { error } = await profiles.byUid('user').username.set('Alice');
    expect(error).toBeNull();
    expect(adminAuth.getUser).toHaveBeenCalledWith('user');
    expect(adminAuth.setCustomUserClaims).toHaveBeenCalledWith('user', {
        role: 'member',
        username: 'alice'
    });
    expect(
        adminAuth.setCustomUserClaims.mock.invocationCallOrder[0]
    ).toBeGreaterThan(firestore.runTransaction.mock.invocationCallOrder[0]!);
});

it('does not set claims when the transaction fails', async () => {
    const { profiles, documents, adminAuth } = setup();
    documents.set('usernames/alice', { uid: 'other' });
    const { error } = await profiles.byUid('user').username.set('Alice');
    expect(error).toBeInstanceOf(Error);
    expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
});

it.each([new Error('lookup failed'), null])(
    'rejects a failed or missing Auth user before committing',
    async (failure) => {
        const { profiles, adminAuth, firestore } = setup();
        adminAuth.getUser.mockResolvedValueOnce({ error: failure, data: null });
        const { error } = await profiles.byUid('user').username.set('Alice');
        expect(error).toBeInstanceOf(Error);
        expect(firestore.runTransaction).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    }
);

it('returns claim errors and repairs the claim on a same-name retry', async () => {
    const { profiles, adminAuth, documents } = setup();
    const failure = new Error('claim failed');
    adminAuth.setCustomUserClaims.mockResolvedValueOnce({
        error: failure,
        data: null
    });
    const { error } = await profiles.byUid('user').username.set('Alice');
    expect(error).toBe(failure);
    expect(documents.get('users/user')).toEqual({ username: 'alice' });
    const { error: retryError } = await profiles
        .byUid('user')
        .username.set('Alice');
    expect(retryError).toBeNull();
    expect(adminAuth.setCustomUserClaims).toHaveBeenCalledTimes(2);
});

it('sets the claim when the user has no existing custom claims', async () => {
    const { profiles, adminAuth } = setup();
    adminAuth.getUser.mockResolvedValueOnce({
        error: null,
        data: { localId: 'user' }
    });
    const { error } = await profiles.byUid('user').username.set('Alice');
    expect(error).toBeNull();
    expect(adminAuth.setCustomUserClaims).toHaveBeenCalledWith('user', {
        username: 'alice'
    });
});

it.each(['update', 'remove'] as const)(
    'writes the %s photo to Auth and the configured user document',
    async (action) => {
        const { profiles, adminAuth, documents, firestore } = setup(
            'names',
            'apps/main/users'
        );
        documents.set('apps/main/users/user%2Fid', {
            displayName: 'Alice',
            photoURL: 'https://example.com/old.jpg'
        });
        const photoURL =
            action === 'update' ? 'https://example.com/new.jpg' : null;
        const { error, data } =
            action === 'update'
                ? await profiles.byUid('user/id').photo.update(photoURL!)
                : await profiles.byUid('user/id').photo.remove();
        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user/id', photoURL });
        expect(adminAuth.updateUser).toHaveBeenCalledWith('user/id', {
            photoURL
        });
        expect(firestore.writePhoto).toHaveBeenCalledWith(
            { photoURL },
            { merge: true }
        );
        expect(documents.get('apps/main/users/user%2Fid')).toEqual({
            displayName: 'Alice',
            photoURL
        });
    }
);

it('creates the user document when setting a photo', async () => {
    const { profiles, documents } = setup();
    const { error } = await profiles
        .byUid('user')
        .photo.update('https://example.com/photo.jpg');
    expect(error).toBeNull();
    expect(documents.get('users/user')).toEqual({
        photoURL: 'https://example.com/photo.jpg'
    });
});

it.each(['', 'invalid-url', null, 123])(
    'rejects invalid photo URL %s without writes',
    async (photoURL) => {
        const { profiles, adminAuth, firestore } = setup();
        const { error } = await profiles
            .byUid('user')
            .photo.update(photoURL as string);
        expect(error).toBeInstanceOf(Error);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    }
);

it.each(['', 'a'.repeat(129), null])(
    'rejects invalid photo uid %s in both methods',
    async (uid) => {
        const { profiles, adminAuth, firestore } = setup();
        const { error: updateError } = await profiles
            .byUid(uid as string)
            .photo.update('https://example.com/photo.jpg');
        const { error: removeError } = await profiles
            .byUid(uid as string)
            .photo.remove();
        expect(updateError).toBeInstanceOf(Error);
        expect(removeError).toBeInstanceOf(Error);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    }
);

it.each(['update', 'remove'] as const)(
    'propagates Auth errors for photo %s without writing Firestore',
    async (action) => {
        const { profiles, adminAuth, firestore } = setup();
        const failure = new Error('Auth unavailable');
        adminAuth.updateUser.mockResolvedValueOnce({
            error: failure,
            data: null
        });
        const { error } =
            action === 'update'
                ? await profiles
                      .byUid('user')
                      .photo.update('https://example.com/photo.jpg')
                : await profiles.byUid('user').photo.remove();
        expect(error).toBe(failure);
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    }
);

it.each(['update', 'remove'] as const)(
    'returns Firestore errors for photo %s and supports retry',
    async (action) => {
        const { profiles, firestore } = setup();
        const failure = new Error('Firestore unavailable');
        firestore.writePhoto.mockResolvedValueOnce({
            error: failure,
            data: null
        });
        const { error } =
            action === 'update'
                ? await profiles
                      .byUid('user')
                      .photo.update('https://example.com/photo.jpg')
                : await profiles.byUid('user').photo.remove();
        expect(error).toBe(failure);
        const { error: retryError } =
            action === 'update'
                ? await profiles
                      .byUid('user')
                      .photo.update('https://example.com/photo.jpg')
                : await profiles.byUid('user').photo.remove();
        expect(retryError).toBeNull();
    }
);

it('creates a signed photo PUT URL with defaults without modifying profiles', async () => {
    const { profiles, storage, adminAuth, firestore } = setup();
    const { error, data } = await profiles
        .byUid('user/id')
        .photo.createUploadUrl();
    expect(error).toBeNull();
    expect(data).toEqual({
        uploadUrl: 'https://example.com/signed-upload',
        path: expect.stringMatching(/^profile-photos\/user%2Fid\/[a-f0-9-]+$/),
        contentType: 'image/jpeg',
        headers: {
            'Content-Type': 'image/jpeg',
            'x-goog-content-length-range': '0,8388608'
        },
        maxBytes: 8388608
    });
    expect(storage.getSignedUrl).toHaveBeenCalledWith(data?.path, {
        action: 'write',
        contentType: 'image/jpeg',
        expiresInSeconds: 900,
        maxBytes: 8388608
    });
    expect(adminAuth.updateUser).not.toHaveBeenCalled();
    expect(firestore.doc).not.toHaveBeenCalled();
});

it('uses unique object paths and forwards upload options', async () => {
    const { profiles, storage } = setup();
    const { data: first } = await profiles.byUid('user').photo.createUploadUrl({
        contentType: 'image/webp',
        expiresInSeconds: 60
    });
    const { data: second } = await profiles
        .byUid('user')
        .photo.createUploadUrl();
    expect(first?.path).not.toBe(second?.path);
    expect(storage.getSignedUrl).toHaveBeenNthCalledWith(1, first?.path, {
        action: 'write',
        contentType: 'image/webp',
        expiresInSeconds: 60,
        maxBytes: 8388608
    });
});

it.each(['', 'a'.repeat(129), null])(
    'rejects invalid upload uid %s',
    async (uid) => {
        const { profiles, storage } = setup();
        const { error } = await profiles
            .byUid(uid as string)
            .photo.createUploadUrl();
        expect(error).toBeInstanceOf(Error);
        expect(storage.getSignedUrl).not.toHaveBeenCalled();
    }
);

it.each([null, [], 'bad'])(
    'rejects invalid upload options %s',
    async (options) => {
        const { profiles, storage } = setup();
        const { error } = await profiles
            .byUid('user')
            .photo.createUploadUrl(options as never);
        expect(error).toMatchObject({
            code: 'profiles/invalid-upload-options'
        });
        expect(storage.getSignedUrl).not.toHaveBeenCalled();
    }
);

it.each(['text/plain', 'image/svg+xml', '', 'image/png\r\nBad: value'])(
    'rejects unsupported photo type %s',
    async (contentType) => {
        const { profiles, storage } = setup();
        const { error } = await profiles.byUid('user').photo.createUploadUrl({
            contentType: contentType as never
        });
        expect(error).toMatchObject({ code: 'profiles/invalid-photo-type' });
        expect(storage.getSignedUrl).not.toHaveBeenCalled();
    }
);

it('returns an error when standalone Profiles has no Storage', async () => {
    const { firestore, adminAuth } = setup();
    const profiles = new Profiles({
        firestore: firestore as unknown as Firestore,
        adminAuth: adminAuth as unknown as FirebaseAdminAuth
    });
    const { error } = await profiles.byUid('user').photo.createUploadUrl();
    expect(error).toMatchObject({ code: 'profiles/storage-required' });
});

it('propagates signing failures', async () => {
    const { profiles, storage } = setup();
    const failure = new Error('Signing failed');
    storage.getSignedUrl.mockResolvedValueOnce({ error: failure, data: null });
    const { error } = await profiles.byUid('user').photo.createUploadUrl();
    expect(error).toBe(failure);
});

it('uses the default profile photo prefix', () => {
    expect(setup().profiles.profilePhotosPath).toBe('profile-photos');
});

it('signs photo uploads under a configured nested prefix', async () => {
    const { profiles, storage } = setup(
        'usernames',
        'users',
        'apps/main/photos'
    );
    const { error, data } = await profiles
        .byUid('user')
        .photo.createUploadUrl();
    expect(error).toBeNull();
    expect(data?.path).toMatch(/^apps\/main\/photos\/user\/[a-f0-9-]+$/);
    expect(storage.getSignedUrl).toHaveBeenCalledWith(data?.path, {
        action: 'write',
        contentType: 'image/jpeg',
        expiresInSeconds: 900,
        maxBytes: 8388608
    });
});

it.each([
    '',
    ' ',
    '/photos',
    'photos/',
    'photos//nested',
    '.',
    '..',
    'photos/../nested',
    'photos/./nested',
    'photos\\nested',
    'photos\n',
    null
])('rejects invalid profile photo prefix %s', (path) => {
    expect(() => setup('usernames', 'users', path as string)).toThrow(
        'Profile photos path'
    );
});

it.each([1, 1024, null])(
    'applies configured photo byte limit %s',
    async (maxBytes) => {
        const { profiles, storage } = setup(
            'usernames',
            'users',
            'profile-photos',
            maxBytes
        );
        const { error, data } = await profiles
            .byUid('user')
            .photo.createUploadUrl();
        expect(error).toBeNull();
        expect(data?.maxBytes).toBe(maxBytes);
        expect(data?.headers).toEqual(
            maxBytes === null
                ? { 'Content-Type': 'image/jpeg' }
                : {
                      'Content-Type': 'image/jpeg',
                      'x-goog-content-length-range': `0,${maxBytes}`
                  }
        );
        expect(storage.getSignedUrl).toHaveBeenCalledWith(data?.path, {
            action: 'write',
            contentType: 'image/jpeg',
            expiresInSeconds: 900,
            maxBytes: maxBytes ?? undefined
        });
    }
);

it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1024'])(
    'rejects invalid photo size limit %s',
    (maxBytes) => {
        expect(() =>
            setup('usernames', 'users', undefined, maxBytes as number)
        ).toThrow('positive safe integer or null');
    }
);

it.each(['Alice Smith', '', null])(
    'updates displayName %s in Auth and the configured user doc',
    async (displayName) => {
        const { profiles, adminAuth, documents, firestore } = setup(
            'names',
            'apps/main/users'
        );
        documents.set('apps/main/users/user', {
            photoURL: 'https://example.com/photo.jpg',
            username: 'alice'
        });
        const profile = profiles.byUid('user');
        const { error, data } =
            displayName === null
                ? await profile.displayName.remove()
                : await profile.displayName.set(displayName);
        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user', displayName });
        expect(adminAuth.updateUser).toHaveBeenCalledWith('user', {
            displayName
        });
        expect(firestore.writePhoto).toHaveBeenCalledWith(
            { displayName },
            { merge: true }
        );
        expect(documents.get('apps/main/users/user')).toEqual({
            displayName,
            photoURL: 'https://example.com/photo.jpg',
            username: 'alice'
        });
    }
);

it.each([
    { displayName: 'Alice', photoURL: 'https://example.com/new.jpg' },
    { displayName: 'Alice' },
    { photoURL: 'https://example.com/new.jpg' },
    { displayName: null, photoURL: null },
    { displayName: 'Alice', photoURL: undefined }
])('merges supplied profile fields in both services: %j', async (updates) => {
    const { profiles, adminAuth, documents, firestore } = setup();
    documents.set('users/user', { username: 'alice' });
    const { error, data } = await profiles.byUid('user').set(updates);
    const fields = Object.fromEntries(
        Object.entries(updates).filter(([, value]) => value !== undefined)
    );
    expect(error).toBeNull();
    expect(data).toEqual({ uid: 'user', ...fields });
    expect(adminAuth.updateUser).toHaveBeenCalledExactlyOnceWith(
        'user',
        fields
    );
    expect(firestore.writePhoto).toHaveBeenCalledExactlyOnceWith(fields, {
        merge: true
    });
    expect(documents.get('users/user')).toEqual({
        username: 'alice',
        ...fields
    });
});

it('creates a missing user document through updateProfile', async () => {
    const { profiles, documents } = setup();
    const { error } = await profiles.byUid('user').set({
        displayName: 'Alice'
    });
    expect(error).toBeNull();
    expect(documents.get('users/user')).toEqual({ displayName: 'Alice' });
});

it.each([
    null,
    [],
    {},
    { displayName: undefined },
    { unexpected: 'alice' },
    { displayName: 123 },
    { photoURL: '' },
    { photoURL: 'invalid-url' }
])('rejects invalid profile updates before writes: %j', async (updates) => {
    const { profiles, adminAuth, firestore } = setup();
    const { error } = await profiles.byUid('user').set(updates as never);
    expect(error).toBeInstanceOf(Error);
    expect(adminAuth.updateUser).not.toHaveBeenCalled();
    expect(firestore.writePhoto).not.toHaveBeenCalled();
});

it.each([123, undefined, {}])(
    'rejects invalid displayName %j without writes',
    async (displayName) => {
        const { profiles, adminAuth } = setup();
        const { error } = await profiles
            .byUid('user')
            .displayName.set(displayName as never);
        expect(error).toBeInstanceOf(Error);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
    }
);

it.each(['', 'a'.repeat(129), null])(
    'rejects invalid uid %s in new profile methods',
    async (uid) => {
        const { profiles, adminAuth } = setup();
        const { error: nameError } = await profiles
            .byUid(uid as string)
            .displayName.set('Alice');
        const { error: profileError } = await profiles
            .byUid(uid as string)
            .set({ displayName: 'Alice' });
        expect(nameError).toBeInstanceOf(Error);
        expect(profileError).toBeInstanceOf(Error);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
    }
);

it.each(['name', 'profile'] as const)(
    'propagates Auth errors for %s without Firestore writes',
    async (method) => {
        const { profiles, adminAuth, firestore } = setup();
        const failure = new Error('Auth failed');
        adminAuth.updateUser.mockResolvedValueOnce({
            error: failure,
            data: null
        });
        const { error } =
            method === 'name'
                ? await profiles.byUid('user').displayName.set('Alice')
                : await profiles.byUid('user').set({
                      displayName: 'Alice',
                      photoURL: null
                  });
        expect(error).toBe(failure);
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    }
);

it.each(['name', 'profile'] as const)(
    'returns Firestore errors and supports retry for %s',
    async (method) => {
        const { profiles, firestore } = setup();
        const failure = new Error('Firestore failed');
        firestore.writePhoto.mockResolvedValueOnce({
            error: failure,
            data: null
        });
        const { error } =
            method === 'name'
                ? await profiles.byUid('user').displayName.set('Alice')
                : await profiles.byUid('user').set({
                      displayName: 'Alice',
                      photoURL: null
                  });
        expect(error).toBe(failure);
        const { error: retryError } =
            method === 'name'
                ? await profiles.byUid('user').displayName.set('Alice')
                : await profiles.byUid('user').set({
                      displayName: 'Alice',
                      photoURL: null
                  });
        expect(retryError).toBeNull();
    }
);

it('creates a resumable photo session using configured storage and path', async () => {
    const { profiles, storage, adminAuth, firestore } = setup(
        'names',
        'users',
        'custom/photos'
    );
    const { error, data } = await profiles
        .byUid('user/id')
        .photo.createResumableUploadUrl({
            size: 1024,
            contentType: 'image/png',
            origin: 'https://app.example.com'
        });
    expect(error).toBeNull();
    expect(data).toEqual({
        uploadUrl: 'https://example.com/resumable-session',
        path: expect.stringMatching(/^custom\/photos\/user%2Fid\/[a-f0-9-]+$/),
        contentType: 'image/png',
        size: 1024,
        maxBytes: 8388608
    });
    expect(storage.createResumableUpload).toHaveBeenCalledWith(data?.path, {
        size: 1024,
        contentType: 'image/png',
        origin: 'https://app.example.com'
    });
    expect(storage.getSignedUrl).not.toHaveBeenCalled();
    expect(adminAuth.updateUser).not.toHaveBeenCalled();
    expect(firestore.doc).not.toHaveBeenCalled();
});

it('defaults resumable content type and accepts exactly the size cap', async () => {
    const { profiles, storage } = setup();
    const { error, data } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({ size: 8388608 });
    expect(error).toBeNull();
    expect(storage.createResumableUpload).toHaveBeenCalledWith(data?.path, {
        size: 8388608,
        contentType: 'image/jpeg',
        origin: undefined
    });
});

it('rejects a resumable photo larger than the custom cap before creating a session', async () => {
    const { profiles, storage } = setup('names', 'users', 'photos', 1024);
    const { error } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({
            size: 1025
        });
    expect(error).toMatchObject({ code: 'profiles/photo-too-large' });
    expect(storage.createResumableUpload).not.toHaveBeenCalled();
});

it('allows larger resumable photos when the application cap is disabled', async () => {
    const { profiles } = setup('names', 'users', 'photos', null);
    const { error, data } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({ size: 8388609 });
    expect(error).toBeNull();
    expect(data?.maxBytes).toBeNull();
});

it.each([
    undefined,
    0,
    -1,
    1.5,
    Infinity,
    NaN,
    Number.MAX_SAFE_INTEGER + 1,
    '1024'
])('rejects invalid resumable photo size %s', async (size) => {
    const { profiles, storage } = setup();
    const { error } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({
            size: size as number
        });
    expect(error).toMatchObject({ code: 'profiles/invalid-photo-size' });
    expect(storage.createResumableUpload).not.toHaveBeenCalled();
});

it.each([null, undefined, [], 'bad'])(
    'rejects invalid resumable options %j',
    async (options) => {
        const { profiles, storage } = setup();
        const { error } = await profiles
            .byUid('user')
            .photo.createResumableUploadUrl(options as never);
        expect(error).toMatchObject({
            code: 'profiles/invalid-upload-options'
        });
        expect(storage.createResumableUpload).not.toHaveBeenCalled();
    }
);

it.each(['', 'a'.repeat(129), null])(
    'rejects invalid resumable UID %s',
    async (uid) => {
        const { profiles, storage } = setup();
        const { error } = await profiles
            .byUid(uid as string)
            .photo.createResumableUploadUrl({ size: 1024 });
        expect(error).toBeInstanceOf(Error);
        expect(storage.createResumableUpload).not.toHaveBeenCalled();
    }
);

it('rejects invalid resumable photo types', async () => {
    const { profiles, storage } = setup();
    const { error } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({
            size: 1024,
            contentType: 'text/plain' as never
        });
    expect(error).toMatchObject({ code: 'profiles/invalid-photo-type' });
    expect(storage.createResumableUpload).not.toHaveBeenCalled();
});

it('requires Storage for resumable photos', async () => {
    const { firestore, adminAuth } = setup();
    const profiles = new Profiles({
        firestore: firestore as unknown as Firestore,
        adminAuth: adminAuth as unknown as FirebaseAdminAuth
    });
    const { error } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({
            size: 1024
        });
    expect(error).toMatchObject({ code: 'profiles/storage-required' });
});

it('propagates resumable session errors', async () => {
    const { profiles, storage } = setup();
    const failure = new Error('Cannot create session');
    storage.createResumableUpload.mockResolvedValueOnce({
        error: failure,
        data: null
    });
    const { error } = await profiles
        .byUid('user')
        .photo.createResumableUploadUrl({
            size: 1024
        });
    expect(error).toBe(failure);
});

it.each(['remove', 'update', 'profile'] as const)(
    'deletes old managed photos after %s succeeds',
    async (action) => {
        const { profiles, documents, adminAuth, storage, firestore } = setup();
        const oldURL =
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old';
        documents.set('users/user', { photoURL: oldURL, displayName: 'Alice' });
        adminAuth.getUser.mockResolvedValueOnce({
            error: null,
            data: { localId: 'user', photoUrl: oldURL }
        });
        const newURL =
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/new';
        const { error } =
            action === 'remove'
                ? await profiles.byUid('user').photo.remove()
                : action === 'update'
                  ? await profiles.byUid('user').photo.update(newURL)
                  : await profiles.byUid('user').set({
                        displayName: 'Bob',
                        photoURL: newURL
                    });
        expect(error).toBeNull();
        expect(storage.delete).toHaveBeenCalledExactlyOnceWith(
            'profile-photos/user/old',
            { ifGenerationMatch: '123' }
        );
        expect(storage.delete.mock.invocationCallOrder[0]!).toBeGreaterThan(
            firestore.writePhoto.mock.invocationCallOrder[0]!
        );
        expect(documents.get('users/user')?.photoURL).toBe(
            action === 'remove' ? null : newURL
        );
    }
);

it('deletes differing Auth and Firestore photos using the configured prefix', async () => {
    const { profiles, documents, adminAuth, storage } = setup(
        'names',
        'apps/main/users',
        'custom/photos'
    );
    documents.set('apps/main/users/user', {
        photoURL:
            'https://firebasestorage.googleapis.com/v0/b/photos-bucket/o/custom%2Fphotos%2Fuser%2Ffirst?alt=media'
    });
    adminAuth.getUser.mockResolvedValueOnce({
        error: null,
        data: {
            localId: 'user',
            photoUrl:
                'https://storage.googleapis.com/photos-bucket/custom/photos/user/second'
        }
    });
    const { error } = await profiles.byUid('user').photo.remove();
    expect(error).toBeNull();
    expect(storage.delete).toHaveBeenCalledTimes(2);
    expect(storage.delete).toHaveBeenCalledWith('custom/photos/user/first', {
        ifGenerationMatch: '123'
    });
    expect(storage.delete).toHaveBeenCalledWith('custom/photos/user/second', {
        ifGenerationMatch: '123'
    });
});

it.each(['update', 'profile'] as const)(
    'keeps the old photo when requested through %s',
    async (method) => {
        const { profiles, documents, storage, adminAuth } = setup();
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        const { error } =
            method === 'update'
                ? await profiles
                      .byUid('user')
                      .photo.update('https://example.com/new', {
                          keepOldPhoto: true
                      })
                : await profiles
                      .byUid('user')
                      .set(
                          { photoURL: 'https://example.com/new' },
                          { keepOldPhoto: true }
                      );
        expect(error).toBeNull();
        expect(storage.delete).not.toHaveBeenCalled();
        expect(adminAuth.getUser).not.toHaveBeenCalled();
    }
);

it('keeps the same storage object when only its URL token changes', async () => {
    const { profiles, documents, storage } = setup();
    documents.set('users/user', {
        photoURL:
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/same?token=old'
    });
    const { error } = await profiles
        .byUid('user')
        .photo.update(
            'https://firebasestorage.googleapis.com/v0/b/photos-bucket/o/profile-photos%2Fuser%2Fsame?token=new'
        );
    expect(error).toBeNull();
    expect(storage.delete).not.toHaveBeenCalled();
});

it.each([
    'https://example.com/photo',
    'https://storage.googleapis.com/other/profile-photos/user/old',
    'https://storage.googleapis.com/photos-bucket/profile-photos/other/old'
])(
    'clears unmanaged photo references without deleting %s',
    async (photoURL) => {
        const { profiles, documents, storage } = setup();
        documents.set('users/user', { photoURL });
        const { error } = await profiles.byUid('user').photo.remove();
        expect(error).toBeNull();
        expect(storage.delete).not.toHaveBeenCalled();
    }
);

it('does not delete if the profile write fails', async () => {
    const { profiles, documents, firestore, storage } = setup();
    documents.set('users/user', {
        photoURL:
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
    });
    firestore.writePhoto.mockResolvedValueOnce({
        error: new Error('write failed'),
        data: null
    });
    const { error } = await profiles.byUid('user').photo.remove();
    expect(error).toBeInstanceOf(Error);
    expect(storage.delete).not.toHaveBeenCalled();
});

it.each(['metadata', 'delete'] as const)(
    'ignores missing old objects during %s',
    async (stage) => {
        const { profiles, documents, storage } = setup();
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        const missing = Object.assign(new Error('missing'), {
            code: 'storage/object-not-found'
        });
        (stage === 'metadata'
            ? storage.getMetadata
            : storage.delete
        ).mockResolvedValueOnce({ error: missing, data: null });
        const { error } = await profiles.byUid('user').photo.remove();
        expect(error).toBeNull();
    }
);

it('returns cleanup errors with the remaining object path after the profile is updated', async () => {
    const { profiles, documents, storage } = setup();
    documents.set('users/user', {
        photoURL:
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
    });
    storage.delete.mockResolvedValueOnce({
        error: new Error('denied'),
        data: null
    });
    const { error } = await profiles.byUid('user').photo.remove();
    expect(error).toMatchObject({
        code: 'profiles/photo-cleanup-failed',
        context: { path: 'profile-photos/user/old' }
    });
    expect(documents.get('users/user')?.photoURL).toBeNull();
});

it.each([null, [], { keepOldPhoto: 'yes' }])(
    'rejects invalid cleanup options %j before writes',
    async (options) => {
        const { profiles, adminAuth } = setup();
        const { error } = await profiles
            .byUid('user')
            .photo.update('https://example.com/photo', options as never);
        expect(error).toMatchObject({ code: 'profiles/invalid-photo-options' });
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
    }
);

it('reports metadata cleanup failures with the remaining path', async () => {
    const { profiles, documents, storage } = setup();
    documents.set('users/user', {
        photoURL:
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
    });
    storage.getMetadata.mockResolvedValueOnce({
        error: new Error('metadata denied'),
        data: null
    });
    const { error } = await profiles.byUid('user').photo.remove();
    expect(error).toMatchObject({
        code: 'profiles/photo-cleanup-failed',
        context: { path: 'profile-photos/user/old' }
    });
    expect(storage.delete).not.toHaveBeenCalled();
});

it.each([new Error('lookup failed'), null])(
    'stops before writes when the old Auth profile cannot be read (%s)',
    async (failure) => {
        const { profiles, adminAuth, storage, firestore } = setup();
        adminAuth.getUser.mockResolvedValueOnce({ error: failure, data: null });
        const { error } = await profiles.byUid('user').photo.remove();
        expect(error).toBeInstanceOf(Error);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
        expect(storage.delete).not.toHaveBeenCalled();
    }
);

it('does not read or delete photos for a display-name-only update', async () => {
    const { profiles, adminAuth, storage } = setup();
    const { error } = await profiles.byUid('user').displayName.set('Alice');
    expect(error).toBeNull();
    expect(adminAuth.getUser).not.toHaveBeenCalled();
    expect(storage.getMetadata).not.toHaveBeenCalled();
    expect(storage.delete).not.toHaveBeenCalled();
});

it.each(['update', 'remove', 'set'] as const)(
    'skips cleanup lookups for photo %s without configured Storage',
    async (action) => {
        const { firestore, adminAuth, documents } = setup();
        const profiles = new Profiles({
            firestore: firestore as unknown as Firestore,
            adminAuth: adminAuth as unknown as FirebaseAdminAuth,
            profileTimestamps: false
        });
        const get = vi
            .fn()
            .mockRejectedValue(new Error('Unexpected profile read'));
        const createRef = firestore.doc.getMockImplementation()!;
        firestore.doc.mockImplementation((path) => ({
            ...createRef(path),
            get
        }));

        const { error } =
            action === 'remove'
                ? await profiles.byUid('user').photo.remove()
                : action === 'update'
                  ? await profiles
                        .byUid('user')
                        .photo.update('https://example.com/new.jpg')
                  : await profiles
                        .byUid('user')
                        .set({ photoURL: 'https://example.com/new.jpg' });

        expect(error).toBeNull();
        expect(get).not.toHaveBeenCalled();
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(adminAuth.updateUser).toHaveBeenCalledExactlyOnceWith('user', {
            photoURL: action === 'remove' ? null : 'https://example.com/new.jpg'
        });
        expect(documents.get('users/user')?.photoURL).toBe(
            action === 'remove' ? null : 'https://example.com/new.jpg'
        );
    }
);

it('reuses the initial profile read when deleting managed photos', async () => {
    const { profiles, firestore, documents, storage } = setup();
    documents.set('users/user', {
        photoURL:
            'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
    });
    const get = vi.fn().mockResolvedValue({
        error: null,
        data: { exists: true, data: () => documents.get('users/user') }
    });
    const createRef = firestore.doc.getMockImplementation()!;
    firestore.doc.mockImplementation((path) => ({ ...createRef(path), get }));

    const { error } = await profiles.byUid('user').delete();

    expect(error).toBeNull();
    expect(get).toHaveBeenCalledTimes(1);
    expect(storage.delete).toHaveBeenCalledExactlyOnceWith(
        'profile-photos/user/old',
        { ifGenerationMatch: '123' }
    );
    expect(documents.has('users/user')).toBe(false);
});

it('reads the configured profile document and returns null when missing', async () => {
    const { profiles, documents } = setup('names', 'apps/main/users');
    const { error, data: missing } = await profiles.byUid('user/id').get();
    expect(error).toBeNull();
    expect(missing).toBeNull();
    documents.set('apps/main/users/user%2Fid', {
        displayName: 'Alice',
        username: 'alice'
    });
    const { data } = await profiles.byUid('user/id').get();
    expect(data).toEqual({ displayName: 'Alice', username: 'alice' });
});

it.each(['', null, 'a'.repeat(129)])(
    'validates UID %s in all new methods',
    async (uid) => {
        const { profiles, firestore, storage, adminAuth } = setup();
        const results = [
            await profiles.byUid(uid as string).get(),
            await profiles
                .byUid(uid as string)
                .photo.completeUpload('profile-photos/user/new'),
            await profiles.byUid(uid as string).username.remove()
        ];
        for (const { error } of results) {
            expect(error).toBeInstanceOf(Error);
        }
        expect(firestore.doc).not.toHaveBeenCalled();
        expect(storage.getMetadata).not.toHaveBeenCalled();
        expect(adminAuth.getUser).not.toHaveBeenCalled();
    }
);

it('propagates profile read failures', async () => {
    const { profiles, firestore } = setup();
    const failure = new Error('read failed');
    firestore.doc.mockReturnValueOnce({
        get: vi.fn().mockResolvedValue({ error: failure, data: null })
    } as never);
    const { error } = await profiles.byUid('user').get();
    expect(error).toBe(failure);
});

it('verifies and completes an uploaded photo through existing Storage and profile APIs', async () => {
    const { profiles, storage, documents } = setup();
    const { error, data } = await profiles
        .byUid('user')
        .photo.completeUpload('profile-photos/user/new');
    expect(error).toBeNull();
    expect(storage.download).toHaveBeenCalledWith('profile-photos/user/new', {
        start: 0,
        end: 15,
        generation: '123'
    });
    expect(storage.updateMetadata).toHaveBeenCalledWith(
        'profile-photos/user/new',
        { metadata: { firebaseStorageDownloadTokens: expect.any(String) } },
        { ifGenerationMatch: '123', ifMetagenerationMatch: '1' }
    );
    expect(documents.get('users/user')?.photoURL).toBe(data?.photoURL);
    expect(data?.photoURL).toContain('token=abc');
});

it('preserves existing download tokens and metadata', async () => {
    const { profiles, storage } = setup();
    storage.getMetadata.mockResolvedValueOnce({
        error: null,
        data: {
            generation: '123',
            metageneration: '1',
            size: '100',
            contentType: 'image/png',
            metadata: {
                firebaseStorageDownloadTokens: 'existing',
                custom: 'keep'
            }
        }
    });
    const { error } = await profiles
        .byUid('user')
        .photo.completeUpload('profile-photos/user/new');
    expect(error).toBeNull();
    expect(storage.updateMetadata).toHaveBeenCalledWith(
        expect.any(String),
        {
            metadata: {
                firebaseStorageDownloadTokens: 'existing',
                custom: 'keep'
            }
        },
        expect.any(Object)
    );
});

it.each([
    'other/user/new',
    'profile-photos/other/new',
    'profile-photos/user/../new',
    '',
    null
])('rejects an unowned completion path %s', async (path) => {
    const { profiles, storage } = setup();
    const { error } = await profiles
        .byUid('user')
        .photo.completeUpload(path as string);
    expect(error).toMatchObject({ code: 'profiles/invalid-photo-path' });
    expect(storage.getMetadata).not.toHaveBeenCalled();
});

it.each([
    {
        size: '0',
        contentType: 'image/png',
        code: 'profiles/invalid-photo-size'
    },
    {
        size: 'oops',
        contentType: 'image/png',
        code: 'profiles/invalid-photo-size'
    },
    {
        size: '8388609',
        contentType: 'image/png',
        code: 'profiles/photo-too-large'
    },
    {
        size: '100',
        contentType: 'text/plain',
        code: 'profiles/invalid-photo-type'
    }
])(
    'rejects invalid stored photo metadata %j',
    async ({ size, contentType, code }) => {
        const { profiles, storage, adminAuth } = setup();
        storage.getMetadata.mockResolvedValueOnce({
            error: null,
            data: { generation: '123', size, contentType }
        });
        const { error } = await profiles
            .byUid('user')
            .photo.completeUpload('profile-photos/user/new');
        expect(error).toMatchObject({ code });
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(storage.updateMetadata).not.toHaveBeenCalled();
    }
);

it('rejects a mismatching image signature', async () => {
    const { profiles, storage } = setup();
    storage.download.mockResolvedValueOnce({
        error: null,
        data: new Uint8Array([1, 2, 3])
    });
    const { error } = await profiles
        .byUid('user')
        .photo.completeUpload('profile-photos/user/new');
    expect(error).toMatchObject({ code: 'profiles/invalid-photo-type' });
    expect(storage.updateMetadata).not.toHaveBeenCalled();
});

it.each(['getMetadata', 'download', 'updateMetadata', 'downloadURL'] as const)(
    'propagates completion %s failures',
    async (method) => {
        const { profiles, storage, adminAuth } = setup();
        const failure = new Error('Storage failed');
        storage[method].mockResolvedValueOnce({ error: failure, data: null });
        const { error } = await profiles
            .byUid('user')
            .photo.completeUpload('profile-photos/user/new');
        expect(error).toBe(failure);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
    }
);

it('supports a custom completion path and disabled size cap', async () => {
    const { profiles, storage } = setup(
        'names',
        'users',
        'custom/photos',
        null
    );
    storage.getMetadata.mockResolvedValueOnce({
        error: null,
        data: { generation: '123', size: '8388609', contentType: 'image/png' }
    });
    const { error } = await profiles
        .byUid('user')
        .photo.completeUpload('custom/photos/user/new');
    expect(error).toBeNull();
    expect(storage.getMetadata).toHaveBeenCalledWith('custom/photos/user/new');
});

it('requires Storage for completion', async () => {
    const { firestore, adminAuth } = setup();
    const profiles = new Profiles({
        firestore: firestore as unknown as Firestore,
        adminAuth: adminAuth as unknown as FirebaseAdminAuth
    });
    const { error } = await profiles
        .byUid('user')
        .photo.completeUpload('profile-photos/user/new');
    expect(error).toMatchObject({ code: 'profiles/storage-required' });
});

it('removes username reservations and claim while preserving unrelated fields and claims', async () => {
    const { profiles, documents, adminAuth, transaction } = setup(
        'apps/main/names',
        'apps/main/users'
    );
    documents.set('apps/main/names/uid:user', { username: 'alice' });
    documents.set('apps/main/names/alice', { uid: 'user' });
    documents.set('apps/main/users/user', {
        username: 'alice',
        displayName: 'Alice'
    });
    adminAuth.getUser.mockResolvedValueOnce({
        error: null,
        data: {
            localId: 'user',
            customAttributes: '{"username":"alice","role":"admin"}'
        }
    });
    const { error, data } = await profiles.byUid('user').username.remove();
    expect(error).toBeNull();
    expect(data).toEqual({ uid: 'user', username: null });
    expect(documents.has('apps/main/names/alice')).toBe(false);
    expect(documents.has('apps/main/names/uid:user')).toBe(false);
    expect(documents.get('apps/main/users/user')).toEqual({
        username: null,
        displayName: 'Alice'
    });
    expect(adminAuth.setCustomUserClaims).toHaveBeenCalledWith('user', {
        role: 'admin'
    });
    expect(transaction.get.mock.invocationCallOrder.at(-1)!).toBeLessThan(
        transaction.delete.mock.invocationCallOrder[0]!
    );
});

it('does not release another user’s username and can be repeated', async () => {
    const { profiles, documents } = setup();
    documents.set('usernames/uid:user', { username: 'alice' });
    documents.set('usernames/alice', { uid: 'other' });
    const { error } = await profiles.byUid('user').username.remove();
    const { error: repeatError } = await profiles
        .byUid('user')
        .username.remove();
    expect(error).toBeNull();
    expect(repeatError).toBeNull();
    expect(documents.get('usernames/alice')).toEqual({ uid: 'other' });
});

it('releases a reservation found only in the user document', async () => {
    const { profiles, documents } = setup();
    documents.set('users/user', { username: 'alice' });
    documents.set('usernames/alice', { uid: 'user' });
    const { error } = await profiles.byUid('user').username.remove();
    expect(error).toBeNull();
    expect(documents.has('usernames/alice')).toBe(false);
});

it.each([new Error('lookup failed'), null])(
    'rejects username removal without an Auth user %s',
    async (failure) => {
        const { profiles, adminAuth, firestore } = setup();
        adminAuth.getUser.mockResolvedValueOnce({ error: failure, data: null });
        const { error } = await profiles.byUid('user').username.remove();
        expect(error).toBeInstanceOf(Error);
        expect(firestore.runTransaction).not.toHaveBeenCalled();
    }
);

it('does not clear claims if the removal transaction fails', async () => {
    const { profiles, transaction, adminAuth } = setup();
    const failure = new Error('transaction failed');
    transaction.get.mockResolvedValueOnce({
        error: failure,
        data: null
    } as never);
    const { error } = await profiles.byUid('user').username.remove();
    expect(error).toBe(failure);
    expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
});

it('retries claim removal after a committed Firestore removal', async () => {
    const { profiles, adminAuth } = setup();
    const failure = new Error('claims failed');
    adminAuth.setCustomUserClaims.mockResolvedValueOnce({
        error: failure,
        data: null
    });
    const { error } = await profiles.byUid('user').username.remove();
    const { error: retryError } = await profiles
        .byUid('user')
        .username.remove();
    expect(error).toBe(failure);
    expect(retryError).toBeNull();
});

it.each([undefined, false])(
    'does not fetch Auth for default or disabled includeAuth %s',
    async (includeAuth) => {
        const { profiles, documents, adminAuth, firestore } = setup();
        documents.set('users/user', { displayName: 'Alice' });
        const { error, data } = await profiles.byUid('user').get({
            includeAuth
        });
        expect(error).toBeNull();
        expect(data).toEqual({ displayName: 'Alice' });
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(firestore.doc).toHaveBeenCalledTimes(1);
    }
);

it('combines selected Auth fields with the configured Firestore profile using Auth precedence', async () => {
    const { profiles, documents, adminAuth } = setup(
        'names',
        'apps/main/users'
    );
    documents.set('apps/main/users/user', {
        uid: 'stale-uid',
        displayName: 'Old name',
        photoURL: 'https://example.com/old',
        username: 'alice',
        theme: 'dark'
    });
    adminAuth.getUser.mockResolvedValueOnce({
        error: null,
        data: {
            localId: 'user',
            displayName: 'Auth name',
            photoUrl: 'https://example.com/auth',
            email: 'private@example.com',
            customAttributes: '{"admin":true}',
            providerUserInfo: [],
            validSince: '123'
        }
    });
    const { error, data } = await profiles.byUid('user').get({
        includeAuth: true
    });
    expect(error).toBeNull();
    expect(data).toEqual({
        uid: 'user',
        displayName: 'Auth name',
        photoURL: 'https://example.com/auth',
        username: 'alice',
        theme: 'dark'
    });
    expect(adminAuth.getUser).toHaveBeenCalledExactlyOnceWith('user');
});

it('returns an Auth-based profile when the Firestore document is missing', async () => {
    const { profiles } = setup();
    const { error, data } = await profiles.byUid('user').get({
        includeAuth: true
    });
    expect(error).toBeNull();
    expect(data).toEqual({ uid: 'user', displayName: null, photoURL: null });
});

it('cleared Auth fields override stale Firestore fields with null', async () => {
    const { profiles, documents } = setup();
    documents.set('users/user', {
        displayName: 'Old',
        photoURL: 'https://example.com/old'
    });
    const { data } = await profiles.byUid('user').get({ includeAuth: true });
    expect(data).toEqual({ uid: 'user', displayName: null, photoURL: null });
});

it.each([new Error('Auth failed'), null])(
    'returns an error when combined Auth lookup fails or has no user (%s)',
    async (failure) => {
        const { profiles, adminAuth } = setup();
        adminAuth.getUser.mockResolvedValueOnce({ error: failure, data: null });
        const { error, data } = await profiles.byUid('user').get({
            includeAuth: true
        });
        expect(error).toBeInstanceOf(Error);
        expect(data).toBeNull();
    }
);

it.each([null, [], 'yes', { includeAuth: 'yes' }, { includeAuth: null }])(
    'rejects invalid profile read options %j before reads',
    async (options) => {
        const { profiles, adminAuth, firestore } = setup();
        const { error } = await profiles.byUid('user').get(options as never);
        expect(error).toMatchObject({
            code: 'profiles/invalid-profile-options'
        });
        expect(firestore.doc).not.toHaveBeenCalled();
        expect(adminAuth.getUser).not.toHaveBeenCalled();
    }
);

it('propagates Firestore failures without fetching Auth for combined reads', async () => {
    const { profiles, adminAuth, firestore } = setup();
    const failure = new Error('Firestore failed');
    firestore.doc.mockReturnValueOnce({
        get: vi.fn().mockResolvedValue({ error: failure, data: null })
    } as never);
    const { error } = await profiles.byUid('user').get({ includeAuth: true });
    expect(error).toBe(failure);
    expect(adminAuth.getUser).not.toHaveBeenCalled();
});

it.each([true, false])(
    'configures username claim synchronization as %s',
    async (saveUsernameToClaims) => {
        const { profiles, adminAuth, documents } = setup(
            undefined,
            undefined,
            undefined,
            undefined,
            saveUsernameToClaims
        );
        const { error: updateError, data: updated } = await profiles
            .byUid('user')
            .username.set('Alice');
        expect(updateError).toBeNull();
        expect(updated).toEqual({ uid: 'user', username: 'alice' });
        expect(documents.get('usernames/alice')).toEqual({ uid: 'user' });
        expect(documents.get('users/user')).toEqual({ username: 'alice' });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledTimes(
            saveUsernameToClaims ? 1 : 0
        );

        const { error: removalError, data: removed } = await profiles
            .byUid('user')
            .username.remove();
        expect(removalError).toBeNull();
        expect(removed).toEqual({ uid: 'user', username: null });
        expect(documents.has('usernames/alice')).toBe(false);
        expect(documents.has('usernames/uid:user')).toBe(false);
        expect(documents.get('users/user')).toEqual({ username: null });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledTimes(
            saveUsernameToClaims ? 2 : 0
        );
        expect(adminAuth.getUser).toHaveBeenCalledTimes(2);
    }
);

it('enables username claim synchronization by default', () => {
    expect(setup().profiles.saveUsernameToClaims).toBe(true);
});

it.each([null, 'true', 0, {}])(
    'rejects invalid username claim option %s',
    (value) => {
        expect(() =>
            setup(undefined, undefined, undefined, undefined, value as boolean)
        ).toThrow('saveUsernameToClaims must be a boolean.');
    }
);

describe('Profiles.setRole', () => {
    it('defaults to synchronizing role claims', () => {
        expect(setup().profiles.saveRoleToClaims).toBe(true);
    });

    it.each([null, 'false', 0, {}])(
        'rejects invalid saveRoleToClaims %j',
        (value) => {
            expect(() =>
                setup(
                    'usernames',
                    'users',
                    undefined,
                    undefined,
                    undefined,
                    undefined,
                    value as boolean
                )
            ).toThrow('saveRoleToClaims must be a boolean.');
        }
    );

    it.each([true, false])(
        'supports saveUsernameToClaims=%s with role claims disabled',
        async (saveUsernameToClaims) => {
            const { profiles, documents, adminAuth } = setup(
                'usernames',
                'users',
                undefined,
                undefined,
                saveUsernameToClaims,
                undefined,
                false
            );
            documents.set('roles/admin', {
                name: 'Administrator',
                description: 'Full Access'
            });
            documents.set('users/user', { displayName: 'Alice' });

            const { error, data } = await profiles
                .byUid('user')
                .role.set('admin');

            expect(error).toBeNull();
            expect(data).toEqual({ uid: 'user', role: 'admin' });
            expect(documents.get('users/user')).toEqual({
                displayName: 'Alice',
                role: 'admin'
            });
            expect(adminAuth.getUser).toHaveBeenCalledExactlyOnceWith('user');
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        }
    );

    it.each(['unavailable', 'lookup', 'missing', 'write'])(
        'still rejects %s failures with role claims disabled',
        async (stage) => {
            const { profiles, documents, firestore, adminAuth } = setup(
                'usernames',
                'users',
                undefined,
                undefined,
                undefined,
                undefined,
                false
            );
            const failure = new Error(stage);
            if (stage !== 'unavailable') {
                documents.set('roles/admin', {
                    name: 'Administrator',
                    description: 'Full Access'
                });
            }
            if (stage === 'lookup' || stage === 'missing') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: stage === 'lookup' ? failure : null,
                    data: null
                } as never);
            }
            if (stage === 'write') {
                firestore.writePhoto.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }

            const { error, data } = await profiles
                .byUid('user')
                .role.set('admin');

            expect(data).toBeNull();
            if (stage === 'unavailable' || stage === 'missing') {
                expect(error).toMatchObject({
                    code:
                        stage === 'unavailable'
                            ? 'profiles/invalid-role'
                            : 'profiles/user-not-found'
                });
            } else {
                expect(error).toBe(failure);
            }
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        }
    );

    it('defaults to roles and merges the role while preserving claims', async () => {
        const { profiles, documents, adminAuth } = setup();
        expect(profiles.rolesCollection).toBe('roles');
        documents.set(profiles.rolesCollection + '/admin', {
            name: 'Administrator',
            description: 'Full Access'
        });
        documents.set('users/user', { displayName: 'Alice' });
        adminAuth.getUser.mockResolvedValueOnce({
            error: null,
            data: {
                localId: 'user',
                customAttributes: '{"username":"alice","other":true}'
            }
        });

        const { error, data } = await profiles.byUid('user').role.set('admin');

        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user', role: 'admin' });
        expect(documents.get('users/user')).toEqual({
            displayName: 'Alice',
            role: 'admin'
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
            'user',
            {
                username: 'alice',
                other: true,
                role: 'admin'
            }
        );
    });

    it('uses configured paths and encodes the user ID', async () => {
        const { profiles, documents } = setup(
            'names',
            'apps/main/users',
            undefined,
            undefined,
            false,
            'apps/main/roles'
        );
        documents.set(profiles.rolesCollection + '/editor', {
            name: 'Editor',
            description: ''
        });

        const { error } = await profiles.byUid('user/id').role.set('editor');

        expect(error).toBeNull();
        expect(documents.get('apps/main/users/user%2Fid')).toEqual({
            role: 'editor'
        });
    });

    it.each(['', 'apps/main', '/roles', 'apps//roles'])(
        'rejects invalid roles collection paths %s',
        (path) => {
            expect(() =>
                setup('names', 'users', undefined, undefined, undefined, path)
            ).toThrow();
        }
    );

    it.each(['', ' admin', 'admin ', 'admin/editor', '.', '..', null, 42])(
        'rejects invalid role %j before I/O',
        async (role) => {
            const { profiles, firestore, adminAuth } = setup();
            const { error } = await profiles
                .byUid('user')
                .role.set(role as string);
            expect(error).toMatchObject({ code: 'profiles/invalid-role' });
            expect(firestore.doc).not.toHaveBeenCalled();
            expect(adminAuth.getUser).not.toHaveBeenCalled();
        }
    );

    it('rejects an invalid UID before I/O', async () => {
        const { profiles, firestore } = setup();
        const { error } = await profiles.byUid('').role.set('admin');
        expect(error).toBeInstanceOf(Error);
        expect(firestore.doc).not.toHaveBeenCalled();
    });

    it.each([
        {},
        { description: 'Full Access' },
        { name: ' ', description: 'Full Access' },
        { name: 42, description: 'Full Access' },
        { name: 'Administrator' },
        { name: 'Administrator', description: 42 }
    ])('rejects malformed role metadata %j', async (metadata) => {
        const { profiles, documents, adminAuth, firestore } = setup();
        documents.set('roles/admin', metadata);

        const { error } = await profiles.byUid('user').role.set('admin');

        expect(error).toMatchObject({ code: 'profiles/invalid-roles-config' });
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    });

    it.each(['admin', 'toString', 'constructor', '__proto__'])(
        'rejects missing role document %s',
        async (role) => {
            const { profiles, adminAuth, firestore } = setup();
            const { error } = await profiles.byUid('user').role.set(role);
            expect(error).toMatchObject({ code: 'profiles/invalid-role' });
            expect(firestore.doc).toHaveBeenCalledExactlyOnceWith(
                'roles/' + role
            );
            expect(adminAuth.getUser).not.toHaveBeenCalled();
        }
    );
    it('propagates role read failures before writing', async () => {
        const { profiles, firestore, adminAuth } = setup();
        const failure = new Error('read failed');
        firestore.doc.mockImplementationOnce((path) => ({
            path,
            firestore: { _ignoreUndefinedProperties: false },
            delete: vi.fn(),
            set: vi.fn(),
            get: vi.fn().mockResolvedValue({ error: failure, data: null })
        }));

        const { error } = await profiles.byUid('user').role.set('admin');

        expect(error).toBe(failure);
        expect(adminAuth.getUser).not.toHaveBeenCalled();
    });

    it.each(['lookup', 'missing', 'write', 'claims'])(
        'returns %s failures',
        async (stage) => {
            const { profiles, documents, firestore, adminAuth } = setup();
            documents.set(profiles.rolesCollection + '/admin', {
                name: 'Administrator',
                description: 'Full Access'
            });
            const failure = new Error(stage);
            if (stage === 'lookup' || stage === 'missing') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: stage === 'lookup' ? failure : null,
                    data: null
                } as never);
            }
            if (stage === 'write') {
                firestore.writePhoto.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'claims') {
                adminAuth.setCustomUserClaims.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }

            const { error, data } = await profiles
                .byUid('user')
                .role.set('admin');

            expect(data).toBeNull();
            if (stage === 'missing') {
                expect(error).toMatchObject({
                    code: 'profiles/user-not-found'
                });
            } else {
                expect(error).toBe(failure);
            }
            if (stage !== 'claims') {
                expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
            }
            if (stage === 'lookup' || stage === 'missing') {
                expect(firestore.writePhoto).not.toHaveBeenCalled();
            }
        }
    );
});

describe('role definitions', () => {
    it('creates, replaces, reads, and deletes roles in the configured collection', async () => {
        const { profiles, documents, adminAuth } = setup(
            'usernames',
            'users',
            undefined,
            undefined,
            undefined,
            'apps/main/roles'
        );
        const definition = { slug: 'editor', name: 'Editor', description: '' };
        const { set } = profiles.roles.bySlug('editor');
        const metadata = { name: 'Editor', description: '' };
        const { error, data } = await set(metadata);
        expect(error).toBeNull();
        expect(data).toEqual(definition);
        expect(documents.get('apps/main/roles/editor')).toEqual({
            name: 'Editor',
            description: ''
        });

        documents.set('apps/main/roles/editor', {
            name: 'Old',
            description: 'Old',
            extra: true
        });
        const { error: replaceError } = await set(metadata);
        expect(replaceError).toBeNull();
        expect(documents.get('apps/main/roles/editor')).toEqual({
            name: 'Editor',
            description: ''
        });

        const editor = profiles.roles.bySlug('editor');
        const { get, delete: deleteRole } = editor;
        const other = profiles.roles.bySlug('admin');
        const { error: readError, data: role } = await get();
        expect(readError).toBeNull();
        expect(role).toEqual(definition);
        const { error: missingError, data: missing } = await other.get();
        expect(missingError).toBeNull();
        expect(missing).toBeNull();

        documents.set('users/user', { role: 'editor' });
        const { error: deleteError, data: deleted } = await deleteRole();
        expect(deleteError).toBeNull();
        expect(deleted).toBeUndefined();
        expect(documents.has('apps/main/roles/editor')).toBe(false);
        expect(documents.get('users/user')).toEqual({ role: 'editor' });
        const { error: deleteMissingError } = await deleteRole();
        expect(deleteMissingError).toBeNull();
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    });

    it.each(['', ' editor', 'editor ', 'a/b', '.', '..', null, undefined, 42])(
        'rejects invalid definition slugs %j before I/O',
        async (slug) => {
            const { profiles, firestore } = setup();
            const definition = {
                name: 'Editor',
                description: ''
            };
            const results = [
                await profiles.roles.bySlug(slug as string).set(definition),
                await profiles.roles.bySlug(slug as string).get(),
                await profiles.roles.bySlug(slug as string).delete()
            ];
            for (const { error, data } of results) {
                expect(error).toMatchObject({ code: 'profiles/invalid-role' });
                expect(data).toBeNull();
            }
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it.each([
        null,
        undefined,
        {},
        { name: '', description: '' },
        { name: ' ', description: '' },
        { name: 42, description: '' },
        { name: 'Editor' },
        { name: 'Editor', description: 42 }
    ])(
        'rejects invalid definition inputs %j before writing',
        async (metadata) => {
            const { profiles, firestore } = setup();
            const { error, data } = await profiles.roles
                .bySlug('editor')
                .set(metadata as never);
            expect(error).toMatchObject({
                code: 'profiles/invalid-roles-config'
            });
            expect(data).toBeNull();
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it('uses the bound slug and stores only role metadata', async () => {
        const { profiles, documents } = setup();
        const metadata = {
            slug: 'wrong',
            name: 'Editor',
            description: '',
            extra: true
        };
        const { error, data } = await profiles.roles
            .bySlug('editor')
            .set(metadata);
        expect(error).toBeNull();
        expect(data).toEqual({
            slug: 'editor',
            name: 'Editor',
            description: ''
        });
        expect(documents.get('roles/editor')).toEqual({
            name: 'Editor',
            description: ''
        });
        expect(documents.has('roles/wrong')).toBe(false);
        expectTypeOf(profiles.roles).not.toHaveProperty('set');
        expectTypeOf(profiles.roles.bySlug('editor').set)
            .parameter(0)
            .toEqualTypeOf<{ name: string; description: string }>();
    });

    it('validates stored metadata and uses the document ID as the slug', async () => {
        const { profiles, documents } = setup();
        documents.set('roles/editor', {
            slug: 'wrong',
            name: 'Editor',
            description: '',
            extra: true
        });
        const { data } = await profiles.roles.bySlug('editor').get();
        expect(data).toEqual({
            slug: 'editor',
            name: 'Editor',
            description: ''
        });
        documents.set('roles/editor', { name: 'Editor' });
        const { error, data: invalid } = await profiles.roles
            .bySlug('editor')
            .get();
        expect(error).toMatchObject({ code: 'profiles/invalid-roles-config' });
        expect(invalid).toBeNull();
    });

    it.each(['set', 'get', 'delete'] as const)(
        'propagates definition %s failures',
        async (operation) => {
            const { profiles, firestore } = setup();
            const failure = new Error('operation failed');
            firestore.doc.mockImplementationOnce((path) => ({
                path,
                firestore: { _ignoreUndefinedProperties: false },
                get: vi.fn().mockResolvedValue({ error: failure, data: null }),
                set: vi.fn().mockResolvedValue({ error: failure, data: null }),
                delete: vi
                    .fn()
                    .mockResolvedValue({ error: failure, data: null })
            }));
            const result =
                operation === 'set'
                    ? await profiles.roles.bySlug('editor').set({
                          name: 'Editor',
                          description: ''
                      })
                    : await profiles.roles.bySlug('editor')[operation]();
            const { error, data } = result;
            expect(error).toBe(failure);
            expect(data).toBeNull();
        }
    );
});

describe('grouped profile operations', () => {
    it('keeps bound UIDs independent and supports detached operations', async () => {
        const { profiles, documents } = setup();
        const { set } = profiles.byUid('first').displayName;
        const second = profiles.byUid('second');
        const { error: firstError } = await set('First');
        const { error: secondError } = await second.displayName.set('Second');
        expect(firstError).toBeNull();
        expect(secondError).toBeNull();
        expect(documents.get('users/first')).toEqual({ displayName: 'First' });
        expect(documents.get('users/second')).toEqual({
            displayName: 'Second'
        });
    });

    it('lists role slugs and validated metadata from the configured collection', async () => {
        const { profiles, documents, firestore } = setup(
            'usernames',
            'users',
            undefined,
            undefined,
            undefined,
            'apps/main/roles'
        );
        const { data: empty } = await profiles.roles.getAll();
        expect(empty).toEqual([]);
        documents.set('apps/main/roles/editor', {
            name: 'Editor',
            description: '',
            slug: 'wrong',
            extra: true
        });
        documents.set('roles/admin', {
            name: 'Admin',
            description: 'Other collection'
        });
        const { error, data } = await profiles.roles.getAll();
        expect(error).toBeNull();
        expect(data).toEqual([
            { slug: 'editor', name: 'Editor', description: '' }
        ]);
        expect(firestore.collection).toHaveBeenCalledWith('apps/main/roles');
    });

    it.each([
        { name: '', description: '' },
        { name: 'Editor' },
        { name: 1, description: '' }
    ])('rejects malformed role listings %j', async (metadata) => {
        const { profiles, documents } = setup();
        documents.set('roles/editor', metadata);
        const { error, data } = await profiles.roles.getAll();
        expect(error).toMatchObject({ code: 'profiles/invalid-roles-config' });
        expect(data).toBeNull();
    });

    it('returns role listing failures', async () => {
        const { profiles, firestore } = setup();
        const failure = new Error('read failed');
        firestore.readRoles.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);
        const { error, data } = await profiles.roles.getAll();
        expect(error).toBe(failure);
        expect(data).toBeNull();
    });

    it.each([true, false])(
        'removes a role with claim synchronization %s',
        async (saveRoleToClaims) => {
            const { profiles, documents, adminAuth } = setup(
                'usernames',
                'users',
                undefined,
                undefined,
                undefined,
                undefined,
                saveRoleToClaims
            );
            documents.set('users/user', {
                role: 'editor',
                displayName: 'Alice'
            });
            adminAuth.getUser.mockResolvedValue({
                error: null,
                data: {
                    localId: 'user',
                    customAttributes: '{"role":"editor","other":true}'
                }
            });
            const { error, data } = await profiles.byUid('user').role.remove();
            expect(error).toBeNull();
            expect(data).toEqual({ uid: 'user', role: null });
            expect(documents.get('users/user')).toEqual({
                role: null,
                displayName: 'Alice'
            });
            if (saveRoleToClaims) {
                expect(adminAuth.setCustomUserClaims).toHaveBeenCalledWith(
                    'user',
                    { other: true }
                );
            } else {
                expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
            }
            const { error: repeatError } = await profiles
                .byUid('user')
                .role.remove();
            expect(repeatError).toBeNull();
        }
    );

    it.each(['lookup', 'missing', 'write', 'claims'])(
        'returns role removal errors at %s',
        async (stage) => {
            const { profiles, firestore, adminAuth } = setup();
            const failure = new Error(stage);
            if (stage === 'lookup' || stage === 'missing') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: stage === 'lookup' ? failure : null,
                    data: null
                } as never);
            }
            if (stage === 'write') {
                firestore.writePhoto.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'claims') {
                adminAuth.setCustomUserClaims.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            const { error, data } = await profiles.byUid('user').role.remove();
            expect(data).toBeNull();
            if (stage === 'missing') {
                expect(error).toMatchObject({
                    code: 'profiles/user-not-found'
                });
            } else {
                expect(error).toBe(failure);
            }
        }
    );

    it.each(['', null, 1])(
        'validates UIDs for new removal operations: %s',
        async (uid) => {
            const { profiles, firestore, adminAuth } = setup();
            const profile = profiles.byUid(uid as string);
            const results = [
                await profile.role.remove(),
                await profile.displayName.remove(),
                await profile.delete()
            ];
            for (const { error, data } of results) {
                expect(error).toMatchObject({ code: 'auth/admin-invalid-uid' });
                expect(data).toBeNull();
            }
            expect(firestore.doc).not.toHaveBeenCalled();
            expect(adminAuth.getUser).not.toHaveBeenCalled();
        }
    );

    it('retains a managed photo when removing with keepOldPhoto', async () => {
        const { profiles, documents, storage } = setup();
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        const { error, data } = await profiles
            .byUid('user')
            .photo.remove({ keepOldPhoto: true });
        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user', photoURL: null });
        expect(documents.get('users/user')).toEqual({ photoURL: null });
        expect(storage.delete).not.toHaveBeenCalled();
    });

    it.each([null, [], { keepOldPhoto: 'yes' }])(
        'validates photo removal options %j',
        async (options) => {
            const { profiles, adminAuth } = setup();
            const { error } = await profiles
                .byUid('user')
                .photo.remove(options as never);
            expect(error).toMatchObject({
                code: 'profiles/invalid-photo-options'
            });
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
        }
    );

    it('deletes a profile and its managed fields while preserving the Auth account and other claims', async () => {
        const { profiles, documents, adminAuth, storage } = setup(
            'names',
            'apps/main/users'
        );
        documents.set('apps/main/users/user%2Fid', {
            username: 'alice',
            role: 'editor',
            displayName: 'Alice',
            photoURL:
                'https://firebasestorage.googleapis.com/v0/b/photos-bucket/o/profile-photos%2Fuser%252Fid%2Fold?alt=media&token=old'
        });
        documents.set('names/alice', { uid: 'user/id' });
        documents.set('names/uid:user%2Fid', { username: 'alice' });
        let claims = {
            username: 'alice',
            role: 'editor',
            other: true
        } as Record<string, unknown>;
        adminAuth.getUser.mockImplementation(async () => ({
            error: null,
            data: {
                localId: 'user/id',
                customAttributes: JSON.stringify(claims)
            }
        }));
        adminAuth.setCustomUserClaims.mockImplementation(
            async (_uid, value) => {
                claims = value;
                return { error: null, data: undefined };
            }
        );
        const { error, data } = await profiles.byUid('user/id').delete();
        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user/id' });
        expect(documents.has('apps/main/users/user%2Fid')).toBe(false);
        expect(documents.has('names/alice')).toBe(false);
        expect(documents.has('names/uid:user%2Fid')).toBe(false);
        expect(claims).toEqual({ other: true });
        expect(adminAuth.updateUser).toHaveBeenCalledWith('user/id', {
            displayName: null,
            photoURL: null
        });
        expect(storage.delete).toHaveBeenCalledWith(
            'profile-photos/user%2Fid/old',
            { ifGenerationMatch: '123' }
        );
        const { error: repeatError } = await profiles.byUid('user/id').delete();
        expect(repeatError).toBeNull();
    });

    it.each(['username', 'role', 'profile', 'cleanup', 'delete'])(
        'stops profile deletion and returns errors at %s',
        async (stage) => {
            const { profiles, documents, adminAuth, firestore, storage } =
                setup();
            documents.set('users/user', {
                photoURL:
                    'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
            });
            const failure = new Error(stage);
            if (stage === 'username') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'role') {
                firestore.writePhoto.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'profile') {
                adminAuth.updateUser.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'cleanup') {
                storage.delete.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'delete') {
                firestore.deleteProfile.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            const { error, data } = await profiles.byUid('user').delete();
            expect(data).toBeNull();
            if (stage === 'cleanup') {
                expect(error).toMatchObject({
                    code: 'profiles/photo-cleanup-failed'
                });
            } else {
                expect(error).toBe(failure);
            }
            expect(documents.has('users/user')).toBe(true);
            expect(firestore.deleteProfile).toHaveBeenCalledTimes(
                stage === 'delete' ? 1 : 0
            );
        }
    );
});

describe('profile lookup by username', () => {
    it('normalizes names and reads the configured profile using its encoded UID', async () => {
        const { profiles, documents, firestore, adminAuth } = setup(
            'names',
            'apps/main/users'
        );
        documents.set('names/alice', { uid: 'user/id' });
        documents.set('apps/main/users/user%2Fid', {
            username: 'alice',
            displayName: 'Alice'
        });
        const { get } = profiles.byUsername('ALICE');
        const { error, data } = await get();
        expect(error).toBeNull();
        expect(data).toEqual({ username: 'alice', displayName: 'Alice' });
        expect(firestore.doc.mock.calls).toEqual([
            ['names/alice'],
            ['apps/main/users/user%2Fid']
        ]);
        expect(adminAuth.getUser).not.toHaveBeenCalled();
    });

    it('returns null for an unreserved name without looking up Auth', async () => {
        const { profiles, firestore, adminAuth } = setup();
        const { error, data } = await profiles
            .byUsername('alice')
            .get({ includeAuth: true });
        expect(error).toBeNull();
        expect(data).toBeNull();
        expect(firestore.doc).toHaveBeenCalledExactlyOnceWith(
            'usernames/alice'
        );
        expect(adminAuth.getUser).not.toHaveBeenCalled();
    });

    it.each([false, true])(
        'handles missing profiles with includeAuth %s',
        async (includeAuth) => {
            const { profiles, documents, adminAuth } = setup();
            documents.set('usernames/alice', { uid: 'user' });
            const { error, data } = await profiles
                .byUsername('alice')
                .get({ includeAuth });
            expect(error).toBeNull();
            expect(data).toEqual(
                includeAuth
                    ? { uid: 'user', displayName: null, photoURL: null }
                    : null
            );
            expect(adminAuth.getUser).toHaveBeenCalledTimes(
                includeAuth ? 1 : 0
            );
        }
    );

    it('merges selected Auth fields through the shared profile reader', async () => {
        const { profiles, documents, adminAuth } = setup();
        documents.set('usernames/alice', { uid: 'user' });
        documents.set('users/user', {
            username: 'alice',
            displayName: 'Old',
            bio: 'Hello'
        });
        adminAuth.getUser.mockResolvedValueOnce({
            error: null,
            data: {
                localId: 'user',
                displayName: 'Current',
                photoUrl: 'https://example.com/photo.jpg'
            }
        } as never);
        const { error, data } = await profiles
            .byUsername('Alice')
            .get({ includeAuth: true });
        expect(error).toBeNull();
        expect(data).toEqual({
            username: 'alice',
            bio: 'Hello',
            uid: 'user',
            displayName: 'Current',
            photoURL: 'https://example.com/photo.jpg'
        });
    });

    it.each(['ab', 'bad/name', ' alice', null, 42])(
        'rejects invalid username %s before reads',
        async (username) => {
            const { profiles, firestore } = setup();
            const { error, data } = await profiles
                .byUsername(username as string)
                .get();
            expect(error).toMatchObject({ code: 'profiles/invalid-username' });
            expect(data).toBeNull();
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it.each([null, [], { includeAuth: 'yes' }])(
        'rejects invalid lookup options %j before reads',
        async (options) => {
            const { profiles, firestore } = setup();
            const { error, data } = await profiles
                .byUsername('alice')
                .get(options as never);
            expect(error).toMatchObject({
                code: 'profiles/invalid-profile-options'
            });
            expect(data).toBeNull();
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it.each([{}, { uid: '' }, { uid: 42 }])(
        'rejects malformed reservation %j',
        async (reservation) => {
            const { profiles, documents, firestore } = setup();
            documents.set('usernames/alice', reservation);
            const { error, data } = await profiles.byUsername('alice').get();
            expect(error).toMatchObject({
                code: 'profiles/invalid-username-reservation'
            });
            expect(data).toBeNull();
            expect(firestore.doc).toHaveBeenCalledTimes(1);
        }
    );

    it.each(['reservation', 'profile', 'auth'])(
        'returns %s lookup errors',
        async (stage) => {
            const { profiles, documents, firestore, adminAuth } = setup();
            documents.set('usernames/alice', { uid: 'user' });
            const failure = new Error(stage);
            if (stage === 'auth') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            } else {
                const originalDoc = firestore.doc.getMockImplementation()!;
                const failedPath =
                    stage === 'reservation' ? 'usernames/alice' : 'users/user';
                firestore.doc.mockImplementation((path) => {
                    const ref = originalDoc(path);
                    if (path === failedPath) {
                        ref.get.mockResolvedValueOnce({
                            error: failure,
                            data: null
                        } as never);
                    }
                    return ref;
                });
            }
            const { error, data } = await profiles
                .byUsername('alice')
                .get({ includeAuth: true });
            expect(error).toBe(failure);
            expect(data).toBeNull();
        }
    );

    it('resolves reservations anew after a username changes or is removed', async () => {
        const { profiles } = setup();
        const alice = profiles.byUsername('alice');
        const { error: setError } = await profiles
            .byUid('user')
            .username.set('alice');
        expect(setError).toBeNull();
        const { data: assigned } = await alice.get();
        expect(assigned).toEqual({ username: 'alice' });
        const { error: renameError } = await profiles
            .byUid('user')
            .username.set('bobby');
        expect(renameError).toBeNull();
        const { data: released } = await alice.get();
        expect(released).toBeNull();
        const { data: renamed } = await profiles.byUsername('bobby').get();
        expect(renamed).toEqual({ username: 'bobby' });
        const { error: removeError } = await profiles
            .byUid('user')
            .username.remove();
        expect(removeError).toBeNull();
        const { data: removed } = await profiles.byUsername('bobby').get();
        expect(removed).toBeNull();
    });
});

describe('photo completion options', () => {
    it.each([undefined, { keepOldPhoto: false }, { keepOldPhoto: true }])(
        'applies completion cleanup options %j to old Auth and Firestore photos',
        async (options) => {
            const { profiles, documents, storage, adminAuth } = setup();
            documents.set('users/user', {
                photoURL:
                    'https://storage.googleapis.com/photos-bucket/profile-photos/user/old-firestore'
            });
            adminAuth.getUser.mockResolvedValue({
                error: null,
                data: {
                    localId: 'user',
                    photoUrl:
                        'https://storage.googleapis.com/photos-bucket/profile-photos/user/old-auth'
                }
            } as never);
            const { error, data } = await profiles
                .byUid('user')
                .photo.completeUpload('profile-photos/user/new', options);
            expect(error).toBeNull();
            expect(data).toEqual({
                uid: 'user',
                photoURL: expect.stringContaining('token=abc')
            });
            expect(documents.get('users/user')?.photoURL).toBe(data?.photoURL);
            expect(adminAuth.updateUser).toHaveBeenCalledWith('user', {
                photoURL: data?.photoURL
            });
            if (options?.keepOldPhoto) {
                expect(storage.delete).not.toHaveBeenCalled();
                return;
            }
            expect(storage.delete).toHaveBeenCalledTimes(2);
            expect(storage.delete).toHaveBeenCalledWith(
                'profile-photos/user/old-firestore',
                { ifGenerationMatch: '123' }
            );
            expect(storage.delete).toHaveBeenCalledWith(
                'profile-photos/user/old-auth',
                { ifGenerationMatch: '123' }
            );
        }
    );

    it.each([null, [], 'invalid', { keepOldPhoto: 'yes' }])(
        'rejects invalid completion options %j before Storage or profile changes',
        async (options) => {
            const { profiles, storage, adminAuth, firestore } = setup();
            const { error, data } = await profiles
                .byUid('user')
                .photo.completeUpload(
                    'profile-photos/user/new',
                    options as never
                );
            expect(error).toMatchObject({
                code: 'profiles/invalid-photo-options'
            });
            expect(data).toBeNull();
            expect(storage.getMetadata).not.toHaveBeenCalled();
            expect(storage.updateMetadata).not.toHaveBeenCalled();
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
            expect(firestore.writePhoto).not.toHaveBeenCalled();
        }
    );
});

describe('automatic profile timestamps', () => {
    type BoundProfile = ReturnType<Profiles['byUid']>;
    const mutations = [
        [
            'profile.set',
            (profile: BoundProfile) => profile.set({ displayName: 'Alice' })
        ],
        [
            'displayName.set',
            (profile: BoundProfile) => profile.displayName.set('Alice')
        ],
        [
            'displayName.remove',
            (profile: BoundProfile) => profile.displayName.remove()
        ],
        [
            'photo.update',
            (profile: BoundProfile) =>
                profile.photo.update('https://example.com/photo.jpg')
        ],
        ['photo.remove', (profile: BoundProfile) => profile.photo.remove()],
        [
            'photo.completeUpload',
            (profile: BoundProfile) =>
                profile.photo.completeUpload('profile-photos/user/new')
        ],
        [
            'username.set',
            (profile: BoundProfile) => profile.username.set('alice')
        ],
        [
            'username.remove',
            (profile: BoundProfile) => profile.username.remove()
        ],
        ['role.set', (profile: BoundProfile) => profile.role.set('editor')],
        ['role.remove', (profile: BoundProfile) => profile.role.remove()]
    ] as const;

    function setupTimestamps(enabled = true) {
        const context = setup(
            'names',
            'apps/main/users',
            undefined,
            undefined,
            undefined,
            'roles',
            undefined,
            enabled
        );
        context.documents.set('roles/editor', {
            name: 'Editor',
            description: 'Edit content'
        });
        return context;
    }

    it('enables timestamps by default for standalone construction', async () => {
        const { firestore, adminAuth, documents } = setup();
        const profiles = new Profiles({
            firestore: firestore as unknown as Firestore,
            adminAuth: adminAuth as unknown as FirebaseAdminAuth
        });
        expect(profiles.profileTimestamps).toBe(true);
        const { error } = await profiles.byUid('user').displayName.set('Alice');
        expect(error).toBeNull();
        expect(documents.get('users/user')).toEqual({
            displayName: 'Alice',
            createdAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp()
        });
    });

    it.each([null, 'true', 1, {}])(
        'rejects invalid timestamp configuration %j',
        (value) => {
            expect(() =>
                setup(
                    'names',
                    'users',
                    undefined,
                    undefined,
                    undefined,
                    undefined,
                    undefined,
                    value as boolean
                )
            ).toThrow('profileTimestamps must be a boolean');
        }
    );

    it.each(mutations)(
        'adds server timestamps when %s creates a profile',
        async (_name, mutate) => {
            const { profiles, documents, transaction, adminAuth } =
                setupTimestamps();
            const { error } = await mutate(profiles.byUid('user'));
            expect(error).toBeNull();
            expect(documents.get('apps/main/users/user')).toMatchObject({
                createdAt: FieldValue.serverTimestamp(),
                updatedAt: FieldValue.serverTimestamp()
            });
            expect(transaction.set).toHaveBeenCalledWith(
                expect.objectContaining({ path: 'apps/main/users/user' }),
                expect.objectContaining({
                    createdAt: FieldValue.serverTimestamp(),
                    updatedAt: FieldValue.serverTimestamp()
                }),
                { merge: true }
            );
            for (const [path, value] of documents) {
                if (path === 'apps/main/users/user') {
                    continue;
                }
                expect(value).not.toHaveProperty('createdAt');
                expect(value).not.toHaveProperty('updatedAt');
            }
            for (const [, claims] of adminAuth.setCustomUserClaims.mock.calls) {
                expect(claims).not.toHaveProperty('createdAt');
                expect(claims).not.toHaveProperty('updatedAt');
            }
        }
    );

    it.each(mutations)(
        'preserves createdAt and refreshes updatedAt for %s',
        async (_name, mutate) => {
            const { profiles, documents, transaction } = setupTimestamps();
            const createdAt = Timestamp.fromMillis(1000);
            documents.set('apps/main/users/user', {
                createdAt,
                updatedAt: Timestamp.fromMillis(2000),
                bio: 'Hello'
            });
            const { error } = await mutate(profiles.byUid('user'));
            expect(error).toBeNull();
            expect(documents.get('apps/main/users/user')).toMatchObject({
                createdAt,
                updatedAt: FieldValue.serverTimestamp(),
                bio: 'Hello'
            });
            const write = transaction.set.mock.calls.find(
                ([ref]) => ref.path === 'apps/main/users/user'
            );
            expect(write?.[1]).not.toHaveProperty('createdAt');
        }
    );

    it.each(mutations)(
        'leaves existing timestamps unchanged when disabled for %s',
        async (_name, mutate) => {
            const { profiles, documents, transaction, firestore } =
                setupTimestamps(false);
            const createdAt = Timestamp.fromMillis(1000);
            const updatedAt = Timestamp.fromMillis(2000);
            documents.set('apps/main/users/user', { createdAt, updatedAt });
            const { error } = await mutate(profiles.byUid('user'));
            expect(error).toBeNull();
            expect(documents.get('apps/main/users/user')).toMatchObject({
                createdAt,
                updatedAt
            });
            const writes = [
                ...transaction.set.mock.calls.map(([, fields]) => fields),
                ...firestore.writePhoto.mock.calls.map(([fields]) => fields)
            ];
            for (const fields of writes) {
                expect(fields).not.toHaveProperty('createdAt');
                expect(fields).not.toHaveProperty('updatedAt');
            }
        }
    );

    it('backfills missing createdAt on the first tracked mutation of a legacy profile', async () => {
        const { profiles, documents } = setupTimestamps();
        documents.set('apps/main/users/user', {
            displayName: 'Old',
            updatedAt: Timestamp.fromMillis(1000)
        });
        const { error } = await profiles.byUid('user').displayName.set('New');
        expect(error).toBeNull();
        expect(documents.get('apps/main/users/user')).toEqual({
            displayName: 'New',
            createdAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp()
        });
    });

    it('preserves an explicitly stored createdAt value', async () => {
        const { profiles, documents } = setupTimestamps();
        documents.set('apps/main/users/user', { createdAt: null });
        const { error } = await profiles.byUid('user').displayName.set('Alice');
        expect(error).toBeNull();
        expect(documents.get('apps/main/users/user')?.createdAt).toBeNull();
    });

    it('keeps username reservations and timestamps in one transaction with all reads before writes', async () => {
        const { profiles, documents, firestore, transaction } =
            setupTimestamps();
        documents.set('names/uid:user', { username: 'bobby' });
        documents.set('names/bobby', { uid: 'user' });
        const { error } = await profiles.byUid('user').username.set('alice');
        expect(error).toBeNull();
        expect(firestore.runTransaction).toHaveBeenCalledTimes(1);
        expect(documents.get('names/alice')).toEqual({ uid: 'user' });
        expect(documents.has('names/bobby')).toBe(false);
        const lastRead = Math.max(...transaction.get.mock.invocationCallOrder);
        const firstWrite = Math.min(
            ...transaction.set.mock.invocationCallOrder,
            ...transaction.delete.mock.invocationCallOrder
        );
        expect(lastRead).toBeLessThan(firstWrite);
    });

    it('returns profile timestamp read failures before changing username reservations', async () => {
        const { profiles, documents, transaction, adminAuth } =
            setupTimestamps();
        documents.set('names/uid:user', { username: 'bobby' });
        documents.set('names/bobby', { uid: 'user' });
        const failure = new Error('profile read failed');
        const originalGet = transaction.get.getMockImplementation()!;
        transaction.get.mockImplementation(async (ref) => {
            if (ref.path === 'apps/main/users/user') {
                return { error: failure, data: null } as never;
            }
            return originalGet(ref);
        });
        const { error, data } = await profiles
            .byUid('user')
            .username.set('alice');
        expect(error).toBe(failure);
        expect(data).toBeNull();
        expect(transaction.set).not.toHaveBeenCalled();
        expect(transaction.delete).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    });

    it.each(['read', 'commit'])(
        'returns %s errors from timestamped profile writes',
        async (stage) => {
            const { profiles, documents, transaction, firestore } =
                setupTimestamps();
            const failure = new Error(stage);
            if (stage === 'read') {
                transaction.get.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            } else {
                firestore.runTransaction.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            const { error, data } = await profiles
                .byUid('user')
                .displayName.set('Alice');
            expect(error).toBe(failure);
            expect(data).toBeNull();
            expect(documents.has('apps/main/users/user')).toBe(false);
            expect(transaction.set).not.toHaveBeenCalled();
        }
    );

    it('does not add timestamps during reads or upload URL creation', async () => {
        const { profiles, documents, transaction, firestore } =
            setupTimestamps();
        documents.set('apps/main/users/user', { username: 'alice' });
        documents.set('names/alice', { uid: 'user' });
        const results = [
            await profiles.byUid('user').get(),
            await profiles.byUsername('alice').get(),
            await profiles.usernames.isAvailable('alice'),
            await profiles.roles.getAll(),
            await profiles.byUid('user').photo.createUploadUrl(),
            await profiles
                .byUid('user')
                .photo.createResumableUploadUrl({ size: 100 })
        ];
        for (const { error } of results) {
            expect(error).toBeNull();
        }
        expect(documents.get('apps/main/users/user')).toEqual({
            username: 'alice'
        });
        expect(transaction.set).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    });

    it.each(['createdAt', 'updatedAt'])(
        'rejects caller-supplied %s',
        async (field) => {
            const { profiles, adminAuth, transaction } = setupTimestamps();
            const { error } = await profiles
                .byUid('user')
                .set({ displayName: 'Alice', [field]: Timestamp.now() });
            expect(error).toMatchObject({ code: 'profiles/invalid-profile' });
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
            expect(transaction.set).not.toHaveBeenCalled();
        }
    );
});

describe('Auth-backed profile listings', () => {
    it.each([0, 1234])(
        'counts all %s Auth users without fetching records',
        async (total) => {
            const { profiles, adminAuth, firestore } = setup();
            adminAuth._countUsers.mockResolvedValue({
                error: null,
                data: total
            });

            const { error, data } = await profiles.count().get();

            expect(error).toBeNull();
            expect(data).toEqual({ count: total });
            expect(adminAuth._countUsers).toHaveBeenCalledExactlyOnceWith(
                undefined
            );
            expect(adminAuth.listUsers).not.toHaveBeenCalled();
            expect(adminAuth._queryUsers).not.toHaveBeenCalled();
            expect(firestore.doc).not.toHaveBeenCalled();
            expect(firestore.collection).not.toHaveBeenCalled();
        }
    );

    it.each(['uid', 'email', 'phoneNumber'] as const)(
        'counts all matching %s users independently of profile pagination',
        async (field) => {
            const { profiles, adminAuth, firestore } = setup();
            const value =
                field === 'email'
                    ? 'alice@example.com'
                    : field === 'phoneNumber'
                      ? '+15555550100'
                      : 'alice';
            adminAuth._countUsers.mockResolvedValue({
                error: null,
                data: 1234
            });
            const query = profiles
                .where(field, '==', value)
                .orderBy('email')
                .perPage(5)
                .page(300);

            const { error, data } = await query.count().get();
            await query.get();

            expect(error).toBeNull();
            expect(data).toEqual({ count: 1234 });
            expect(adminAuth._countUsers).toHaveBeenCalledExactlyOnceWith({
                field,
                value
            });
            expect(adminAuth._queryUsers).toHaveBeenCalledExactlyOnceWith({
                filter: { field, value },
                orderBy: { field: 'email', direction: 'asc' },
                offset: 1495,
                limit: 5
            });
            expect(firestore.doc).not.toHaveBeenCalled();
            expect(firestore.collection).not.toHaveBeenCalled();
        }
    );

    it('counts all users on an unfiltered later page', async () => {
        const { profiles, adminAuth } = setup();
        adminAuth._countUsers.mockResolvedValue({ error: null, data: 1234 });

        const { error, data } = await profiles
            .page(300)
            .perPage(5)
            .count()
            .get();

        expect(error).toBeNull();
        expect(data).toEqual({ count: 1234 });
        expect(adminAuth._countUsers).toHaveBeenCalledExactlyOnceWith(
            undefined
        );
    });

    it('returns Identity count failures without fetching users or profiles', async () => {
        const { profiles, adminAuth, firestore } = setup();
        const failure = new Error('count failed');
        adminAuth._countUsers.mockResolvedValue({ error: failure, data: null });

        const { error, data } = await profiles.perPage(5).page(2).count().get();

        expect(error).toBe(failure);
        expect(data).toBeNull();
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
        expect(firestore.doc).not.toHaveBeenCalled();
        expect(firestore.collection).not.toHaveBeenCalled();
    });

    it.each(['uid', 'email', 'phoneNumber'] as const)(
        'preserves %s filters, sorting and pagination in either chaining order',
        async (field) => {
            const { profiles, adminAuth, firestore } = setup();
            const value =
                field === 'email'
                    ? 'alice@example.com'
                    : field === 'phoneNumber'
                      ? '+15555550100'
                      : 'alice';
            const base = profiles.where(field, '==', value);
            await base.orderBy('email').perPage(5).page(2).get();
            await profiles
                .orderBy('email')
                .page(2)
                .perPage(5)
                .where(field, '==', value)
                .get();
            await base.get();
            expect(adminAuth._queryUsers.mock.calls).toEqual([
                [
                    {
                        filter: { field, value },
                        orderBy: { field: 'email', direction: 'asc' },
                        offset: 5,
                        limit: 5
                    }
                ],
                [
                    {
                        filter: { field, value },
                        orderBy: { field: 'email', direction: 'asc' },
                        offset: 5,
                        limit: 5
                    }
                ],
                [
                    {
                        filter: { field, value },
                        orderBy: { field: 'uid', direction: 'asc' },
                        offset: 0,
                        limit: 10
                    }
                ]
            ]);
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it('delegates batch, initial-email and OR filters to Identity lookups', async () => {
        const { profiles, adminAuth, firestore } = setup();
        const getUsers = vi.fn().mockResolvedValue({
            error: null,
            data: { users: [{ uid: 'alice' }] }
        });
        Object.assign(adminAuth, { getUsers });
        const queries = [
            profiles.where('uid', 'in', ['alice', 'bob']),
            profiles.where('email', 'in', ['alice@example.com']),
            profiles.where('phoneNumber', 'in', ['+15555550100']),
            profiles.where('initialEmail', '==', 'alice@example.com'),
            profiles.where('provider', 'in', [
                { providerId: 'google.com', providerUid: 'alice' }
            ]),
            profiles
                .or('uid', '==', 'alice')
                .or('email', 'in', ['bob@example.com']),
            profiles.or('provider', '==', {
                providerId: 'google.com',
                providerUid: 'alice'
            })
        ];
        for (const query of queries) {
            const { error, data } = await query.get();
            expect(error).toBeNull();
            expect(data).toEqual({
                users: [{ uid: 'alice' }],
                nextOffset: null,
                nextPageToken: null
            });
        }
        expect(getUsers.mock.calls).toEqual([
            [[{ uid: 'alice' }, { uid: 'bob' }]],
            [[{ email: 'alice@example.com' }]],
            [[{ phoneNumber: '+15555550100' }]],
            [[{ initialEmail: 'alice@example.com' }]],
            [[{ providerId: 'google.com', providerUid: 'alice' }]],
            [[{ uid: 'alice' }, { email: 'bob@example.com' }]],
            [[{ providerId: 'google.com', providerUid: 'alice' }]]
        ]);
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
        expect(firestore.doc).not.toHaveBeenCalled();
    });

    it('uses Identity validation for invalid filters and combinations', () => {
        const { profiles, adminAuth } = setup();
        expect(() => profiles.where('role' as never, '==', 'admin')).toThrow();
        expect(() => profiles.where('email', '==', '')).toThrow();
        expect(() => profiles.where('uid', 'in', [])).toThrow();
        expect(() =>
            profiles.where('provider', 'in', ['google.com'] as never)
        ).toThrow();
        expect(() =>
            profiles
                .where('uid', '==', 'alice')
                .where('email', '==', 'alice@example.com')
        ).toThrow('Only one where');
        expect(() =>
            profiles
                .perPage(5)
                .where('initialEmail' as never, '==', 'alice@example.com')
        ).toThrow();
        expect(() => profiles.orderBy('email').orderBy('uid')).toThrow();
        expect(() => profiles.or('email', '==', '')).toThrow();
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
    });

    it('preserves lookup failures', async () => {
        const { profiles, adminAuth } = setup();
        const failure = new Error('lookup failed');
        Object.assign(adminAuth, {
            getUsers: vi.fn().mockResolvedValue({ error: failure, data: null })
        });
        const { error, data } = await profiles
            .where('uid', 'in', ['alice'])
            .get();
        expect(error).toBe(failure);
        expect(data).toBeNull();
    });

    it('lists ten users by default through Identity with no Firestore reads', async () => {
        const { profiles, adminAuth, firestore } = setup();
        const users = [
            {
                uid: 'user',
                displayName: 'Alice',
                customClaims: { username: 'alice', role: 'editor' }
            }
        ];
        adminAuth.listUsers.mockResolvedValueOnce({
            error: null,
            data: { users, pageToken: 'next' }
        });
        const { error, data } = await profiles.get();
        expect(error).toBeNull();
        expect(data).toEqual({
            users,
            nextOffset: null,
            nextPageToken: 'next'
        });
        expect(adminAuth.listUsers).toHaveBeenCalledExactlyOnceWith(
            10,
            undefined
        );
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(firestore.doc).not.toHaveBeenCalled();
        expect(firestore.collection).not.toHaveBeenCalled();
        expect(firestore.runTransaction).not.toHaveBeenCalled();
    });

    it('maps a sorted five-user second page to one Identity offset query', async () => {
        const { profiles, adminAuth, firestore } = setup();
        const users = Array.from({ length: 5 }, (_, index) => ({
            uid: String(index + 5)
        }));
        adminAuth._queryUsers.mockResolvedValueOnce({
            error: null,
            data: users
        });
        const { error, data } = await profiles
            .orderBy('displayName', 'desc')
            .perPage(5)
            .page(2)
            .get();
        expect(error).toBeNull();
        expect(data).toEqual({ users, nextOffset: 10, nextPageToken: null });
        expect(adminAuth._queryUsers).toHaveBeenCalledExactlyOnceWith({
            orderBy: { field: 'displayName', direction: 'desc' },
            offset: 5,
            limit: 5
        });
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
        expect(firestore.doc).not.toHaveBeenCalled();
    });

    it.each([
        'uid',
        'displayName',
        'createdAt',
        'lastLoginAt',
        'email'
    ] as const)(
        'supports Identity sort field %s and defaults to ascending order',
        async (field) => {
            const { profiles, adminAuth } = setup();
            const { error } = await profiles.orderBy(field).page(2).get();
            expect(error).toBeNull();
            expect(adminAuth._queryUsers).toHaveBeenCalledExactlyOnceWith({
                orderBy: { field, direction: 'asc' },
                offset: 10,
                limit: 10
            });
        }
    );

    it('supports starting with perPage or page and replacing pagination settings', async () => {
        const { profiles, adminAuth } = setup();
        const { error: sizeError } = await profiles
            .perPage(5)
            .page(3)
            .perPage(8)
            .get();
        const { error: pageError } = await profiles
            .page(3)
            .perPage(8)
            .page(2)
            .get();
        expect(sizeError).toBeNull();
        expect(pageError).toBeNull();
        expect(adminAuth._queryUsers.mock.calls).toEqual([
            [
                {
                    orderBy: { field: 'uid', direction: 'asc' },
                    offset: 16,
                    limit: 8
                }
            ],
            [
                {
                    orderBy: { field: 'uid', direction: 'asc' },
                    offset: 8,
                    limit: 8
                }
            ]
        ]);
    });

    it('keeps page builders independent and recomputes offsets with the final page size', async () => {
        const { profiles, adminAuth } = setup();
        const base = profiles.orderBy('email').perPage(5);
        const second = base.page(2);
        const resized = second.perPage(20);
        const results = [
            await second.get(),
            await resized.get(),
            await base.get(),
            await profiles.get()
        ];
        for (const { error } of results) {
            expect(error).toBeNull();
        }
        expect(adminAuth._queryUsers.mock.calls).toEqual([
            [
                {
                    orderBy: { field: 'email', direction: 'asc' },
                    offset: 5,
                    limit: 5
                }
            ],
            [
                {
                    orderBy: { field: 'email', direction: 'asc' },
                    offset: 20,
                    limit: 20
                }
            ],
            [
                {
                    orderBy: { field: 'email', direction: 'asc' },
                    offset: 0,
                    limit: 5
                }
            ]
        ]);
        expect(adminAuth.listUsers).toHaveBeenCalledExactlyOnceWith(
            10,
            undefined
        );
    });

    it('returns an empty page when Identity returns no users', async () => {
        const { profiles } = setup();
        const { error, data } = await profiles.page(9).get();
        expect(error).toBeNull();
        expect(data).toEqual({
            users: [],
            nextOffset: null,
            nextPageToken: null
        });
    });

    it.each(['list', 'query'])(
        'returns %s errors through the Identity result convention',
        async (stage) => {
            const { profiles, adminAuth, firestore } = setup();
            const failure = new Error('listing failed');
            const operation =
                stage === 'list' ? adminAuth.listUsers : adminAuth._queryUsers;
            operation.mockResolvedValueOnce({ error: failure, data: null });
            const query = stage === 'list' ? profiles : profiles.page(2);
            const { error, data } = await query.get();
            expect(error).toBe(failure);
            expect(data).toBeNull();
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it.each([
        0,
        -1,
        1.5,
        501,
        NaN,
        Infinity,
        Number.MAX_SAFE_INTEGER,
        '5',
        null
    ])('rejects invalid perPage %s before making a request', (value) => {
        const { profiles, adminAuth } = setup();
        expect(() => profiles.perPage(value as number)).toThrow('perPage');
        expect(() =>
            profiles.orderBy('email').perPage(value as number)
        ).toThrow('perPage');
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
    });

    it.each([
        0,
        -1,
        1.5,
        NaN,
        Infinity,
        Number.MAX_SAFE_INTEGER + 1,
        '2',
        null
    ])('rejects invalid page %s before making a request', (value) => {
        const { profiles, adminAuth } = setup();
        expect(() => profiles.page(value as number)).toThrow('page');
        expect(() => profiles.perPage(5).page(value as number)).toThrow('page');
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
    });

    it('checks offset overflow when either page or page size changes', () => {
        const { profiles, adminAuth } = setup();
        expect(() => profiles.page(Number.MAX_SAFE_INTEGER)).toThrow('offset');
        const largest = profiles.perPage(1).page(Number.MAX_SAFE_INTEGER);
        expect(() => largest.perPage(2)).toThrow('offset');
        expect(adminAuth.listUsers).not.toHaveBeenCalled();
        expect(adminAuth._queryUsers).not.toHaveBeenCalled();
    });

    it('accepts page sizes at both supported boundaries', async () => {
        const { profiles, adminAuth } = setup();
        const { error: firstError } = await profiles.perPage(1).page(2).get();
        const { error: lastError } = await profiles.perPage(500).page(2).get();
        expect(firstError).toBeNull();
        expect(lastError).toBeNull();
        expect(adminAuth._queryUsers.mock.calls).toEqual([
            [
                {
                    orderBy: { field: 'uid', direction: 'asc' },
                    offset: 1,
                    limit: 1
                }
            ],
            [
                {
                    orderBy: { field: 'uid', direction: 'asc' },
                    offset: 500,
                    limit: 500
                }
            ]
        ]);
    });

    it.each([
        ['username', 'asc'],
        ['role', 'asc'],
        ['updatedAt', 'asc'],
        ['email', 'invalid'],
        [null, 'asc']
    ])(
        'delegates invalid sort %s %s to Identity validation',
        (field, direction) => {
            const { profiles, adminAuth } = setup();
            expect(() =>
                profiles.orderBy(field as never, direction as never)
            ).toThrow('supported sort');
            expect(adminAuth.listUsers).not.toHaveBeenCalled();
            expect(adminAuth._queryUsers).not.toHaveBeenCalled();
        }
    );

    it('supports the exported query class with the same Identity-backed defaults', async () => {
        const { adminAuth } = setup();
        const query = new ProfilesQuery(
            new IdentityQuery(adminAuth as unknown as FirebaseAdminAuth)
        );
        const { error } = await query.get();
        expect(error).toBeNull();
        expect(adminAuth.listUsers).toHaveBeenCalledExactlyOnceWith(
            10,
            undefined
        );
    });
});

describe('grouped profile set fields and claimFields', () => {
    it.each([
        { remove: false, sync: true },
        { remove: true, sync: true },
        { remove: false, sync: false },
        { remove: true, sync: false }
    ])(
        'shares one Auth lookup for mixed updates with remove=$remove and sync=$sync',
        async ({ remove, sync }) => {
            const { profiles, documents, adminAuth, storage } = setup(
                undefined,
                undefined,
                undefined,
                undefined,
                sync,
                undefined,
                sync,
                true
            );
            documents.set('roles/editor', { name: 'Editor', description: '' });
            documents.set('users/user', {
                username: 'previous',
                photoURL:
                    'https://storage.googleapis.com/photos-bucket/profile-photos/user/document-photo'
            });
            documents.set('usernames/previous', { uid: 'user' });
            documents.set('usernames/uid:user', { username: 'previous' });
            adminAuth.getUser.mockResolvedValue({
                error: null,
                data: {
                    localId: 'user',
                    photoUrl:
                        'https://storage.googleapis.com/photos-bucket/profile-photos/user/auth-photo',
                    customAttributes: JSON.stringify({
                        unrelated: true,
                        username: 'previous',
                        role: 'member'
                    })
                }
            });

            const { error, data } = await profiles
                .byUid('user')
                .set({
                    username: remove ? null : 'Alice',
                    role: remove ? null : 'editor',
                    displayName: 'Alice',
                    photoURL: 'https://example.com/new.jpg'
                })
                .fields({ bio: 'Developer' })
                .claimFields({ plan: 'pro' });

            expect(error).toBeNull();
            expect(data).toMatchObject({
                username: remove ? null : 'alice',
                role: remove ? null : 'editor',
                bio: 'Developer',
                plan: 'pro'
            });
            expect(adminAuth.getUser).toHaveBeenCalledExactlyOnceWith('user');
            expect(
                adminAuth.setCustomUserClaims
            ).toHaveBeenCalledExactlyOnceWith('user', {
                unrelated: true,
                plan: 'pro',
                ...(!sync
                    ? { username: 'previous', role: 'member' }
                    : remove
                      ? {}
                      : { username: 'alice', role: 'editor' })
            });
            expect(documents.get('users/user')).toMatchObject({
                username: remove ? null : 'alice',
                role: remove ? null : 'editor',
                displayName: 'Alice',
                photoURL: 'https://example.com/new.jpg',
                bio: 'Developer',
                plan: 'pro',
                _profileClaimFields: ['plan'],
                createdAt: FieldValue.serverTimestamp(),
                updatedAt: FieldValue.serverTimestamp()
            });
            expect(documents.has('usernames/previous')).toBe(false);
            expect(documents.has('usernames/alice')).toBe(!remove);
            expect(storage.delete).toHaveBeenCalledTimes(2);
            expect(storage.delete).toHaveBeenCalledWith(
                'profile-photos/user/document-photo',
                { ifGenerationMatch: '123' }
            );
            expect(storage.delete).toHaveBeenCalledWith(
                'profile-photos/user/auth-photo',
                { ifGenerationMatch: '123' }
            );
        }
    );

    it('fetches fresh Auth claims for each separate update', async () => {
        const { profiles, adminAuth } = setup();
        const bound = profiles.byUid('user');
        const { error } = await bound
            .set({ username: 'alice' })
            .claimFields({ plan: 'pro' });
        expect(error).toBeNull();

        adminAuth.getUser.mockResolvedValueOnce({
            error: null,
            data: {
                localId: 'user',
                customAttributes:
                    '{"username":"alice","plan":"pro","other":true}'
            }
        });
        const { error: nextError } = await bound
            .set({ username: 'bob' })
            .claimFields({ plan: 'plus' });

        expect(nextError).toBeNull();
        expect(adminAuth.getUser).toHaveBeenCalledTimes(2);
        expect(adminAuth.setCustomUserClaims).toHaveBeenLastCalledWith('user', {
            username: 'bob',
            plan: 'plus',
            other: true
        });
    });

    it('coordinates all built-ins and grouped fields, preserving unrelated data and claims', async () => {
        const { profiles, documents, adminAuth, firestore } = setup(
            'names',
            'apps/main/users',
            undefined,
            undefined,
            undefined,
            'roles',
            undefined,
            true
        );
        documents.set('roles/editor', {
            name: 'Editor',
            description: 'Edit content'
        });
        documents.set('apps/main/users/user', {
            existing: true,
            createdAt: Timestamp.fromMillis(1000)
        });
        adminAuth.getUser.mockResolvedValue({
            error: null,
            data: {
                localId: 'user',
                customAttributes: '{"other":true,"role":"old","username":"old"}'
            }
        });
        const { error, data } = await profiles
            .byUid('user')
            .set({
                displayName: 'Alice',
                photoURL: 'https://example.com/alice.jpg',
                username: 'Alice',
                role: 'editor'
            })
            .fields({ bio: 'Developer', theme: 'dark' })
            .claimFields({ plan: 'pro', beta: true });
        expect(error).toBeNull();
        expect(data).toEqual({
            uid: 'user',
            displayName: 'Alice',
            photoURL: 'https://example.com/alice.jpg',
            username: 'alice',
            role: 'editor',
            bio: 'Developer',
            theme: 'dark',
            plan: 'pro',
            beta: true
        });
        expect(documents.get('apps/main/users/user')).toEqual({
            _profileClaimFields: ['plan', 'beta'],
            existing: true,
            createdAt: Timestamp.fromMillis(1000),
            updatedAt: FieldValue.serverTimestamp(),
            displayName: 'Alice',
            photoURL: 'https://example.com/alice.jpg',
            username: 'alice',
            role: 'editor',
            bio: 'Developer',
            theme: 'dark',
            plan: 'pro',
            beta: true
        });
        expect(documents.get('names/alice')).toEqual({ uid: 'user' });
        expect(documents.get('names/uid:user')).toEqual({ username: 'alice' });
        expect(adminAuth.updateUser).toHaveBeenCalledExactlyOnceWith('user', {
            displayName: 'Alice',
            photoURL: 'https://example.com/alice.jpg'
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
            'user',
            {
                other: true,
                username: 'alice',
                role: 'editor',
                plan: 'pro',
                beta: true
            }
        );
        expect(
            adminAuth.setCustomUserClaims.mock.invocationCallOrder[0]
        ).toBeGreaterThan(
            firestore.runTransaction.mock.invocationCallOrder.at(-1)!
        );
    });

    it('writes fields only to the flat document and leaves claims unchanged', async () => {
        const { profiles, documents, adminAuth } = setup();
        documents.set('users/user', { other: true });
        const { error, data } = await profiles
            .byUid('user')
            .set()
            .fields({ bio: 'Developer', preferences: { theme: 'dark' } });
        expect(error).toBeNull();
        expect(data).toEqual({
            uid: 'user',
            bio: 'Developer',
            preferences: { theme: 'dark' }
        });
        expect(documents.get('users/user')).toEqual({
            other: true,
            bio: 'Developer',
            preferences: { theme: 'dark' }
        });
        expect(adminAuth.getUser).toHaveBeenCalledExactlyOnceWith('user');
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    });

    it('merges claimFields into both stores and leaves omitted claims unchanged', async () => {
        const { profiles, documents, adminAuth } = setup();
        adminAuth.getUser.mockResolvedValueOnce({
            error: null,
            data: {
                localId: 'user',
                customAttributes: '{"role":"member","other":true,"plan":"free"}'
            }
        });
        const { error, data } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro', beta: null, flags: ['one', 'two'] });
        expect(error).toBeNull();
        expect(data).toEqual({
            uid: 'user',
            plan: 'pro',
            beta: null,
            flags: ['one', 'two']
        });
        expect(documents.get('users/user')).toEqual({
            _profileClaimFields: ['plan', 'beta', 'flags'],
            plan: 'pro',
            beta: null,
            flags: ['one', 'two']
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
            'user',
            {
                role: 'member',
                other: true,
                plan: 'pro',
                beta: null,
                flags: ['one', 'two']
            }
        );
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
    });

    it.each([true, false])(
        'respects built-in claim sync options %s while saving explicit claimFields',
        async (enabled) => {
            const { profiles, documents, adminAuth } = setup(
                'names',
                'users',
                undefined,
                undefined,
                enabled,
                'roles',
                enabled
            );
            documents.set('roles/editor', {
                name: 'Editor',
                description: 'Edit'
            });
            adminAuth.getUser.mockResolvedValue({
                error: null,
                data: {
                    localId: 'user',
                    customAttributes:
                        '{"role":"old","username":"old","other":true}'
                }
            });
            const { error } = await profiles
                .byUid('user')
                .set({ username: 'alice', role: 'editor' })
                .claimFields({ plan: 'pro' });
            expect(error).toBeNull();
            expect(documents.get('users/user')).toEqual({
                _profileClaimFields: ['plan'],
                username: 'alice',
                role: 'editor',
                plan: 'pro'
            });
            expect(
                adminAuth.setCustomUserClaims
            ).toHaveBeenCalledExactlyOnceWith('user', {
                username: enabled ? 'alice' : 'old',
                role: enabled ? 'editor' : 'old',
                other: true,
                plan: 'pro'
            });
        }
    );

    it('clears built-in role and username through set without clearing other claims', async () => {
        const { profiles, documents, adminAuth } = setup();
        documents.set('usernames/alice', { uid: 'user' });
        documents.set('usernames/uid:user', { username: 'alice' });
        documents.set('users/user', { username: 'alice', role: 'editor' });
        adminAuth.getUser.mockResolvedValue({
            error: null,
            data: {
                localId: 'user',
                customAttributes:
                    '{"role":"editor","username":"alice","other":true}'
            }
        });
        const { error, data } = await profiles
            .byUid('user')
            .set({ username: null, role: null, displayName: null })
            .fields({ bio: null })
            .claimFields({ beta: false });
        expect(error).toBeNull();
        expect(data).toEqual({
            uid: 'user',
            username: null,
            role: null,
            displayName: null,
            bio: null,
            beta: false
        });
        expect(documents.has('usernames/alice')).toBe(false);
        expect(documents.has('usernames/uid:user')).toBe(false);
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
            'user',
            { other: true, beta: false }
        );
    });

    it('allows role-only and username-only set calls', async () => {
        const { profiles, documents, adminAuth } = setup();
        documents.set('roles/editor', { name: 'Editor', description: '' });
        const { error: roleError } = await profiles
            .byUid('user')
            .set({ role: 'editor' });
        const { error: usernameError } = await profiles
            .byUid('user')
            .set({ username: 'Alice' });
        expect(roleError).toBeNull();
        expect(usernameError).toBeNull();
        expect(documents.get('users/user')).toEqual({
            username: 'alice',
            role: 'editor'
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledTimes(2);
    });

    it('saves custom fields with photo options and automatic timestamps', async () => {
        const { profiles, documents, storage } = setup(
            'names',
            'users',
            undefined,
            undefined,
            undefined,
            undefined,
            undefined,
            true
        );
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        const { error } = await profiles
            .byUid('user')
            .set(
                { photoURL: 'https://example.com/new.jpg' },
                { keepOldPhoto: true }
            )
            .claimFields({ plan: 'pro' });
        expect(error).toBeNull();
        expect(documents.get('users/user')).toEqual({
            _profileClaimFields: ['plan'],
            photoURL: 'https://example.com/new.jpg',
            plan: 'pro',
            createdAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp()
        });
        expect(storage.delete).not.toHaveBeenCalled();
    });

    it.each(['fields', 'claimFields'] as const)(
        'rejects malformed %s groups before any writes',
        async (group) => {
            for (const value of [null, [], 'bad', 42, new Date()]) {
                const { profiles, adminAuth, transaction, firestore } = setup();
                const { error } = await profiles
                    .byUid('user')
                    .set({ displayName: 'Alice', [group]: value } as never);
                expect(error).toMatchObject({
                    code: 'profiles/invalid-profile'
                });
                expect(adminAuth.updateUser).not.toHaveBeenCalled();
                expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
                expect(transaction.set).not.toHaveBeenCalled();
                expect(firestore.writePhoto).not.toHaveBeenCalled();
            }
        }
    );

    it.each(['fields', 'claimFields'] as const)(
        'protects managed fields and dangerous keys in %s',
        async (group) => {
            for (const key of [
                'uid',
                'displayName',
                'photoURL',
                'username',
                'role',
                'createdAt',
                'updatedAt',
                'fields',
                'claimFields',
                '__proto__',
                'constructor',
                'prototype',
                ''
            ]) {
                const { profiles, adminAuth, firestore } = setup();
                const { error } = await profiles
                    .byUid('user')
                    .set({ displayName: 'Alice' })
                    [group]({ [key]: 'bad' });
                expect(error).toMatchObject({
                    code: 'profiles/invalid-profile'
                });
                expect(adminAuth.updateUser).not.toHaveBeenCalled();
                expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
                expect(firestore.writePhoto).not.toHaveBeenCalled();
            }
        }
    );

    it.each([
        { fields: {} },
        { claimFields: {} },
        { fields: {}, claimFields: {} },
        { fields: { plan: 'free' }, claimFields: { plan: 'pro' } },
        { claimsFields: { plan: 'pro' } },
        { displayName: 42, claimFields: { plan: 'pro' } },
        { username: 'bad/name', claimFields: { plan: 'pro' } },
        { role: 42, fields: { bio: 'Hello' } },
        { fields: { bio: undefined }, displayName: 'Alice' },
        { claimFields: { value: undefined } },
        { claimFields: { value: () => 'no' } },
        { claimFields: { value: Symbol('no') } },
        { claimFields: { value: BigInt(1) } },
        { claimFields: { iss: 'no' } },
        { claimFields: { large: 'x'.repeat(1001) } }
    ])('validates grouped payload %o before any writes', async (updates) => {
        const { profiles, adminAuth, transaction, firestore } = setup();
        const { fields, claimFields, ...builtins } = updates as Record<
            string,
            unknown
        >;
        let pending = profiles.byUid('user').set(builtins as never);
        if (Object.hasOwn(updates, 'fields')) {
            pending = pending.fields(fields as never);
        }
        if (Object.hasOwn(updates, 'claimFields')) {
            pending = pending.claimFields(claimFields as never);
        }
        const { error, data } = await pending;
        expect(error).toBeInstanceOf(Error);
        expect(data).toBeNull();
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        expect(transaction.set).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    });

    it('validates the merged claims size before changing either store', async () => {
        const { profiles, adminAuth, firestore } = setup();
        adminAuth.getUser.mockResolvedValueOnce({
            error: null,
            data: {
                localId: 'user',
                customAttributes: JSON.stringify({ existing: 'x'.repeat(970) })
            }
        });
        const { error } = await profiles
            .byUid('user')
            .set({ displayName: 'Alice' })
            .claimFields({ plan: 'x'.repeat(40) });
        expect(error).toBeInstanceOf(Error);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    });

    it('snapshots claimFields before asynchronous Auth lookup', async () => {
        const { profiles, documents, adminAuth } = setup();
        const claimFields = { plan: 'pro' };
        const operation = profiles.byUid('user').set().claimFields(claimFields);
        claimFields.plan = 'changed';
        const { error } = await operation;
        expect(error).toBeNull();
        expect(documents.get('users/user')).toEqual({
            _profileClaimFields: ['plan'],
            plan: 'pro'
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
            'user',
            { role: 'member', plan: 'pro' }
        );
    });

    it.each(['lookup', 'missing', 'write', 'claims'])(
        'returns grouped set errors at %s',
        async (stage) => {
            const { profiles, adminAuth, documents, firestore } = setup();
            const failure = new Error(stage);
            if (stage === 'lookup' || stage === 'missing') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: stage === 'lookup' ? failure : null,
                    data: null
                } as never);
            }
            if (stage === 'write') {
                firestore.runTransaction.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'claims') {
                adminAuth.setCustomUserClaims.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            const { error, data } = await profiles
                .byUid('user')
                .set()
                .fields({ bio: 'Hello' })
                .claimFields({ plan: 'pro' });
            expect(data).toBeNull();
            if (stage === 'missing') {
                expect(error).toMatchObject({
                    code: 'profiles/user-not-found'
                });
            } else {
                expect(error).toBe(failure);
            }
            expect(documents.get('users/user')).toEqual(
                stage === 'claims'
                    ? {
                          bio: 'Hello',
                          plan: 'pro',
                          _profileClaimFields: ['plan']
                      }
                    : undefined
            );
            if (stage !== 'claims') {
                expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
            }
        }
    );

    it('rejects missing role definitions before changing profile fields', async () => {
        const { profiles, adminAuth, firestore } = setup();
        const { error } = await profiles
            .byUid('user')
            .set({ role: 'missing', displayName: 'Alice' })
            .fields({ bio: 'Hello' });
        expect(error).toMatchObject({ code: 'profiles/invalid-role' });
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    });

    it('does not apply other fields when a username is already reserved', async () => {
        const { profiles, documents, adminAuth, firestore } = setup();
        documents.set('usernames/alice', { uid: 'someone-else' });
        const { error } = await profiles
            .byUid('user')
            .set({ username: 'alice', displayName: 'Alice' })
            .claimFields({ plan: 'pro' });
        expect(error).toMatchObject({ code: 'profiles/username-taken' });
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        expect(firestore.writePhoto).not.toHaveBeenCalled();
    });

    it('keeps custom fields readable by UID and username', async () => {
        const { profiles } = setup();
        const { error: writeError } = await profiles
            .byUid('user')
            .set({ username: 'alice' })
            .fields({ bio: 'Hello' })
            .claimFields({ plan: 'pro' });
        expect(writeError).toBeNull();
        const { data: byUid } = await profiles.byUid('user').get();
        const { data: byUsername } = await profiles.byUsername('Alice').get();
        expect(byUid).toEqual({ username: 'alice', bio: 'Hello', plan: 'pro' });
        expect(byUsername).toEqual(byUid);
    });
});

it('replaces supplied custom map fields at the top level in both stores', async () => {
    const { profiles, documents, adminAuth, transaction } = setup();
    documents.set('users/user', {
        other: true,
        permissions: { read: true, write: true },
        preferences: { theme: 'dark', old: true }
    });
    adminAuth.getUser.mockResolvedValueOnce({
        error: null,
        data: {
            localId: 'user',
            customAttributes:
                '{"other":true,"permissions":{"read":true,"write":true}}'
        }
    });
    const { error, data } = await profiles
        .byUid('user')
        .set()
        .fields({ preferences: { theme: 'light' } })
        .claimFields({ permissions: { read: false }, 'app.plan': 'pro' });
    expect(error).toBeNull();
    expect(data?.['app.plan']).toBe('pro');
    expect(documents.get('users/user')).toEqual({
        _profileClaimFields: ['permissions', 'app.plan'],
        other: true,
        preferences: { theme: 'light' },
        permissions: { read: false },
        'app.plan': 'pro'
    });
    expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
        'user',
        { other: true, permissions: { read: false }, 'app.plan': 'pro' }
    );
    expect(transaction.set).toHaveBeenCalledWith(
        expect.any(Object),
        expect.any(Object),
        {
            mergeFields: [
                new FieldPath('preferences'),
                new FieldPath('permissions'),
                new FieldPath('app.plan'),
                new FieldPath('_profileClaimFields')
            ]
        }
    );
});

it.each(['fields', 'claimFields'] as const)(
    'timestamps %s-only mutations and preserves createdAt',
    async (group) => {
        const { profiles, documents } = setup(
            'names',
            'users',
            undefined,
            undefined,
            undefined,
            undefined,
            undefined,
            true
        );
        const createdAt = Timestamp.fromMillis(1000);
        documents.set('users/user', { createdAt, other: true });
        const { error } = await profiles
            .byUid('user')
            .set()
            [group]({ plan: 'pro' });
        expect(error).toBeNull();
        expect(documents.get('users/user')).toEqual({
            ...(group === 'claimFields'
                ? { _profileClaimFields: ['plan'] }
                : {}),
            other: true,
            createdAt,
            updatedAt: FieldValue.serverTimestamp(),
            plan: 'pro'
        });
    }
);

it('stores normalized JSON claim values identically in the document and claims', async () => {
    const { profiles, documents, adminAuth } = setup();
    const expires = new Date('2026-01-01T00:00:00Z');
    const { error } = await profiles
        .byUid('user')
        .set()
        .claimFields({ expires });
    expect(error).toBeNull();
    expect(documents.get('users/user')).toEqual({
        _profileClaimFields: ['expires'],
        expires: expires.toISOString()
    });
    expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
        'user',
        { role: 'member', expires: expires.toISOString() }
    );
});

it('rejects cyclic claimFields before Auth or document writes', async () => {
    const { profiles, adminAuth, firestore } = setup();
    const cycle: Record<string, unknown> = {};
    cycle.self = cycle;
    const { error } = await profiles
        .byUid('user')
        .set({ displayName: 'Alice' })
        .claimFields({ cycle });
    expect(error).toBeInstanceOf(Error);
    expect(adminAuth.updateUser).not.toHaveBeenCalled();
    expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    expect(firestore.writePhoto).not.toHaveBeenCalled();
});

it('keeps grouped fields unchanged when the Auth profile write fails', async () => {
    const { profiles, documents, adminAuth, firestore } = setup();
    const failure = new Error('Auth update failed');
    adminAuth.updateUser.mockResolvedValueOnce({
        error: failure,
        data: null
    } as never);
    const { error, data } = await profiles
        .byUid('user')
        .set({ displayName: 'Alice' })
        .fields({ bio: 'Hello' })
        .claimFields({ plan: 'pro' });
    expect(error).toBe(failure);
    expect(data).toBeNull();
    expect(documents.has('users/user')).toBe(false);
    expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    expect(firestore.writePhoto).not.toHaveBeenCalled();
});

it('can retry claim synchronization after a grouped document write has committed', async () => {
    const { profiles, documents, adminAuth } = setup();
    const failure = new Error('claims failed');
    adminAuth.setCustomUserClaims.mockResolvedValueOnce({
        error: failure,
        data: null
    } as never);
    const updates = { displayName: 'Alice', claimFields: { plan: 'pro' } };
    const { error } = await profiles
        .byUid('user')
        .set({ displayName: updates.displayName })
        .claimFields(updates.claimFields);
    expect(error).toBe(failure);
    expect(documents.get('users/user')).toEqual({
        _profileClaimFields: ['plan'],
        displayName: 'Alice',
        plan: 'pro'
    });
    const { error: retryError } = await profiles
        .byUid('user')
        .set({ displayName: updates.displayName })
        .claimFields(updates.claimFields);
    expect(retryError).toBeNull();
    expect(adminAuth.setCustomUserClaims).toHaveBeenLastCalledWith('user', {
        role: 'member',
        plan: 'pro'
    });
});

describe('custom profile field removal and ownership', () => {
    function ownedSetup(
        timestamps = false,
        initialClaims: Record<string, unknown> = {}
    ) {
        const context = setup(
            'names',
            'users',
            undefined,
            undefined,
            undefined,
            'roles',
            undefined,
            timestamps
        );
        let claims: Record<string, unknown> = {
            role: 'member',
            unrelated: true,
            ...initialClaims
        };
        context.adminAuth.getUser.mockImplementation(async () => ({
            error: null,
            data: {
                localId: 'user',
                customAttributes: JSON.stringify(claims)
            }
        }));
        context.adminAuth.setCustomUserClaims.mockImplementation(
            async (_uid, value) => {
                claims = value;
                return { error: null, data: undefined };
            }
        );
        return { ...context, readClaims: () => claims };
    }

    it('removes document-only and shared fields and releases only the removed claim ownership', async () => {
        const { profiles, documents, readClaims } = ownedSetup();
        const profile = profiles.byUid('user');
        const { error: setError } = await profile
            .set()
            .fields({ bio: 'Hello', theme: 'dark' })
            .claimFields({ plan: 'pro', beta: true });
        expect(setError).toBeNull();
        const { error: fieldError } = await profile.removeField('bio');
        expect(fieldError).toBeNull();
        const { error, data } = await profile.removeClaimField('plan');
        expect(error).toBeNull();
        expect(data).toEqual({ uid: 'user', field: 'plan' });
        expect(documents.get('users/user')).toEqual({
            theme: 'dark',
            beta: true,
            _profileClaimFields: ['beta']
        });
        expect(readClaims()).toEqual({
            role: 'member',
            unrelated: true,
            beta: true
        });
        const { data: stored } = await profile.get();
        expect(stored).toEqual({ theme: 'dark', beta: true });
    });

    it('keeps a shared claim and ownership when its document field alone is removed', async () => {
        const { profiles, documents, readClaims } = ownedSetup();
        const { error: setError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro' });
        expect(setError).toBeNull();
        const { error } = await profiles.byUid('user').removeField('plan');
        expect(error).toBeNull();
        expect(documents.get('users/user')).toEqual({
            _profileClaimFields: ['plan']
        });
        expect(readClaims().plan).toBe('pro');
        const { error: deleteError } = await profiles.byUid('user').delete();
        expect(deleteError).toBeNull();
        expect(readClaims()).toEqual({ unrelated: true });
    });

    it('treats field names as literal top-level keys', async () => {
        const { profiles, documents } = ownedSetup();
        documents.set('users/user', {
            'app.plan': 'pro',
            app: { plan: 'keep' },
            preferences: { theme: 'dark' }
        });
        const { error } = await profiles.byUid('user').removeField('app.plan');
        const { error: preferencesError } = await profiles
            .byUid('user')
            .removeField('preferences');
        expect(error).toBeNull();
        expect(preferencesError).toBeNull();
        expect(documents.get('users/user')).toEqual({ app: { plan: 'keep' } });
    });

    it('supports repeated single-field removal without creating a missing profile', async () => {
        const { profiles, documents } = ownedSetup();
        const profile = profiles.byUid('user');
        const results = [
            await profile.removeField('bio'),
            await profile.removeField('bio'),
            await profile.removeClaimField('plan'),
            await profile.removeClaimField('plan')
        ];
        for (const { error } of results) {
            expect(error).toBeNull();
        }
        expect(results.at(-1)).toEqual({
            error: null,
            data: { uid: 'user', field: 'plan' }
        });
        expect(documents.has('users/user')).toBe(false);
    });

    it.each([true, false])(
        'respects automatic timestamps %s without stamping ownership release',
        async (enabled) => {
            const { profiles, documents, transaction } = ownedSetup(enabled);
            const createdAt = Timestamp.fromMillis(1000);
            const updatedAt = Timestamp.fromMillis(2000);
            documents.set('users/user', {
                createdAt,
                updatedAt,
                plan: 'pro',
                _profileClaimFields: ['plan']
            });
            const { error } = await profiles
                .byUid('user')
                .removeClaimField('plan');
            expect(error).toBeNull();
            expect(documents.get('users/user')).toEqual({
                createdAt,
                updatedAt: enabled ? FieldValue.serverTimestamp() : updatedAt
            });
            expect(transaction.set.mock.calls).toHaveLength(2);
            expect(transaction.set.mock.calls[1]?.[1]).not.toHaveProperty(
                'updatedAt'
            );
        }
    );

    it('tracks the union of profile-owned claims without exposing metadata', async () => {
        const { profiles, documents, readClaims } = ownedSetup();
        const profile = profiles.byUid('user');
        const results = [
            await profile
                .set({ username: 'alice' })
                .claimFields({ plan: 'free' }),
            await profile.set().claimFields({ beta: true }),
            await profile.set().claimFields({ plan: 'pro' })
        ];
        for (const { error, data } of results) {
            expect(error).toBeNull();
            expect(data).not.toHaveProperty('_profileClaimFields');
        }
        expect(documents.get('users/user')?._profileClaimFields).toEqual([
            'plan',
            'beta'
        ]);
        const { data: byUid } = await profile.get({ includeAuth: true });
        const { data: byUsername } = await profiles.byUsername('alice').get();
        expect(byUid).not.toHaveProperty('_profileClaimFields');
        expect(byUsername).not.toHaveProperty('_profileClaimFields');
        expect(readClaims()).not.toHaveProperty('_profileClaimFields');
    });

    it('deletes owned custom claims and preserves unrelated claims', async () => {
        const { profiles, documents, readClaims, adminAuth } = ownedSetup();
        const { error: setError } = await profiles
            .byUid('user')
            .set({ username: 'alice' })
            .claimFields({ plan: 'pro', beta: true });
        expect(setError).toBeNull();
        const { error } = await profiles.byUid('user').delete();
        expect(error).toBeNull();
        expect(documents.has('users/user')).toBe(false);
        expect(documents.has('names/alice')).toBe(false);
        expect(readClaims()).toEqual({ unrelated: true });
        expect(adminAuth.setCustomUserClaims).toHaveBeenLastCalledWith('user', {
            unrelated: true
        });
    });

    it('preserves untracked legacy claims when deleting a profile', async () => {
        const { profiles, documents, readClaims } = ownedSetup(false, {
            plan: 'legacy'
        });
        documents.set('users/user', { plan: 'legacy' });
        const { error: legacyError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ beta: true });
        expect(legacyError).toBeNull();
        const { error: deleteError } = await profiles.byUid('user').delete();
        expect(deleteError).toBeNull();
        expect(readClaims()).toEqual({ unrelated: true, plan: 'legacy' });
    });

    it('retains ownership after Auth removal fails so profile deletion can finish cleanup', async () => {
        const { profiles, documents, adminAuth, readClaims } = ownedSetup();
        const { error: setError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro' });
        expect(setError).toBeNull();
        const failure = new Error('claims unavailable');
        adminAuth.setCustomUserClaims.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);
        const { error } = await profiles.byUid('user').removeClaimField('plan');
        expect(error).toBe(failure);
        expect(documents.get('users/user')).toEqual({
            _profileClaimFields: ['plan']
        });
        expect(readClaims().plan).toBe('pro');
        const { error: deleteError } = await profiles.byUid('user').delete();
        expect(deleteError).toBeNull();
        expect(readClaims()).toEqual({ unrelated: true });
    });

    it('can retry removal after ownership release fails', async () => {
        const { profiles, documents, firestore, readClaims } = ownedSetup();
        const { error: setError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro' });
        expect(setError).toBeNull();
        const originalRun = firestore.runTransaction.getMockImplementation()!;
        const failure = new Error('metadata release failed');
        firestore.runTransaction
            .mockImplementationOnce(originalRun)
            .mockResolvedValueOnce({ error: failure, data: null } as never);
        const { error } = await profiles.byUid('user').removeClaimField('plan');
        expect(error).toBe(failure);
        expect(readClaims()).not.toHaveProperty('plan');
        expect(documents.get('users/user')).toEqual({
            _profileClaimFields: ['plan']
        });
        const { error: retryError } = await profiles
            .byUid('user')
            .removeClaimField('plan');
        expect(retryError).toBeNull();
        expect(documents.get('users/user')).toEqual({});
    });

    it('keeps ownership after a claimed set fails, allowing deletion to clean up safely', async () => {
        const { profiles, documents, adminAuth, readClaims } = ownedSetup();
        const failure = new Error('set claims failed');
        adminAuth.setCustomUserClaims.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);
        const { error } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro' });
        expect(error).toBe(failure);
        expect(documents.get('users/user')).toEqual({
            plan: 'pro',
            _profileClaimFields: ['plan']
        });
        const { error: deleteError } = await profiles.byUid('user').delete();
        expect(deleteError).toBeNull();
        expect(readClaims()).toEqual({ unrelated: true });
    });

    it('retains the profile and ownership when deletion cannot clear custom claims', async () => {
        const { profiles, documents, adminAuth, readClaims } = ownedSetup();
        const { error: setError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro' });
        expect(setError).toBeNull();
        const failure = new Error('cleanup failed');
        const original = adminAuth.setCustomUserClaims.getMockImplementation()!;
        adminAuth.setCustomUserClaims.mockImplementation(
            async (uid, claims) => {
                if (!Object.hasOwn(claims, 'plan')) {
                    return { error: failure, data: null } as never;
                }
                return original(uid, claims);
            }
        );
        const { error } = await profiles.byUid('user').delete();
        expect(error).toBe(failure);
        expect(documents.get('users/user')?._profileClaimFields).toEqual([
            'plan'
        ]);
        expect(readClaims().plan).toBe('pro');
        adminAuth.setCustomUserClaims.mockImplementation(original);
        const { error: retryError } = await profiles.byUid('user').delete();
        expect(retryError).toBeNull();
        expect(readClaims()).toEqual({ unrelated: true });
    });

    it('can retry final document deletion after owned claims have been cleared', async () => {
        const { profiles, documents, firestore, readClaims } = ownedSetup();
        const { error: setError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'pro' });
        expect(setError).toBeNull();
        const failure = new Error('document deletion failed');
        firestore.deleteProfile.mockResolvedValueOnce({
            error: failure,
            data: null
        } as never);
        const { error } = await profiles.byUid('user').delete();
        expect(error).toBe(failure);
        expect(readClaims()).toEqual({ unrelated: true });
        expect(documents.get('users/user')?._profileClaimFields).toEqual([
            'plan'
        ]);
        const { error: retryError } = await profiles.byUid('user').delete();
        expect(retryError).toBeNull();
        expect(documents.has('users/user')).toBe(false);
    });

    it('registers legacy shared fields when they are explicitly saved again', async () => {
        const { profiles, documents, readClaims } = ownedSetup(false, {
            plan: 'legacy'
        });
        documents.set('users/user', { plan: 'legacy' });
        const { error: setError } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'legacy' });
        expect(setError).toBeNull();
        expect(documents.get('users/user')?._profileClaimFields).toEqual([
            'plan'
        ]);
        const { error: deleteError } = await profiles.byUid('user').delete();
        expect(deleteError).toBeNull();
        expect(readClaims()).toEqual({ unrelated: true });
    });

    it.each([null, 'plan', [42], ['role'], ['_profileClaimFields']])(
        'rejects malformed ownership metadata %j before deletion mutates anything',
        async (metadata) => {
            const { profiles, documents, adminAuth, firestore, transaction } =
                ownedSetup();
            documents.set('users/user', {
                _profileClaimFields: metadata,
                bio: 'keep'
            });
            const { error } = await profiles.byUid('user').delete();
            expect(error).toMatchObject({
                code: 'profiles/invalid-claim-metadata'
            });
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
            expect(firestore.deleteProfile).not.toHaveBeenCalled();
            expect(transaction.set).not.toHaveBeenCalled();
        }
    );

    it.each([
        null,
        undefined,
        [],
        {},
        42,
        '',
        'uid',
        'username',
        'role',
        'displayName',
        'photoURL',
        'createdAt',
        'updatedAt',
        '_profileClaimFields',
        '__proto__'
    ])('rejects invalid field name %j before writes', async (field) => {
        const { profiles, adminAuth, firestore, transaction } = ownedSetup();
        const profile = profiles.byUid('user');
        const results = [
            await profile.removeField(field as string),
            await profile.removeClaimField(field as string)
        ];
        for (const { error, data } of results) {
            expect(error).toMatchObject({ code: 'profiles/invalid-profile' });
            expect(data).toBeNull();
        }
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        expect(firestore.runTransaction).not.toHaveBeenCalled();
        expect(transaction.set).not.toHaveBeenCalled();
    });

    it.each(['', null, 'a'.repeat(129)])(
        'validates removal UID %s before reads',
        async (uid) => {
            const { profiles, adminAuth, firestore } = ownedSetup();
            const { error } = await profiles
                .byUid(uid as string)
                .removeField('bio');
            expect(error).toBeInstanceOf(Error);
            expect(adminAuth.getUser).not.toHaveBeenCalled();
            expect(firestore.doc).not.toHaveBeenCalled();
        }
    );

    it.each(['lookup', 'missing', 'read', 'commit'])(
        'returns removal errors at %s without deleting claims',
        async (stage) => {
            const { profiles, documents, adminAuth, firestore, transaction } =
                ownedSetup();
            documents.set('users/user', {
                plan: 'pro',
                _profileClaimFields: ['plan']
            });
            const failure = new Error(stage);
            if (stage === 'lookup' || stage === 'missing') {
                adminAuth.getUser.mockResolvedValueOnce({
                    error: stage === 'lookup' ? failure : null,
                    data: null
                } as never);
            }
            if (stage === 'read') {
                transaction.get.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            if (stage === 'commit') {
                firestore.runTransaction.mockResolvedValueOnce({
                    error: failure,
                    data: null
                } as never);
            }
            const { error } = await profiles
                .byUid('user')
                .removeClaimField('plan');
            if (stage === 'missing') {
                expect(error).toMatchObject({
                    code: 'profiles/user-not-found'
                });
            } else {
                expect(error).toBe(failure);
            }
            expect(documents.get('users/user')).toEqual({
                plan: 'pro',
                _profileClaimFields: ['plan']
            });
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        }
    );
});

it('types custom profile schemas across writes, reads, removal, and listing', async () => {
    interface Fields {
        bio: string;
        preferences: { theme: 'light' | 'dark' };
    }
    interface Claims {
        plan: 'free' | 'pro';
        beta: boolean;
    }
    const { firestore, adminAuth } = setup();
    const profiles = new Profiles<Fields, Claims>({
        firestore: firestore as unknown as Firestore,
        adminAuth: adminAuth as unknown as FirebaseAdminAuth
    });
    const profile = profiles.byUid('user');
    const { error, data } = await profile
        .set()
        .fields({ bio: 'Hello', preferences: { theme: 'dark' } })
        .claimFields({ plan: 'pro', beta: true });
    expect(error).toBeNull();
    expectTypeOf(data?.bio).toEqualTypeOf<string | undefined>();
    expectTypeOf(data?.plan).toEqualTypeOf<'free' | 'pro' | undefined>();
    const { data: stored } = await profile.get();
    expectTypeOf(stored?.preferences?.theme).toEqualTypeOf<
        'light' | 'dark' | undefined
    >();
    expectTypeOf(stored?.createdAt).toEqualTypeOf<Timestamp | undefined>();
    const { data: byName } = await profiles.byUsername('alice').get();
    expectTypeOf(byName?.bio).toEqualTypeOf<string | undefined>();
    const { data: page } = await profiles
        .orderBy('email')
        .perPage(5)
        .page(2)
        .get();
    expectTypeOf(page?.users[0]?.customClaims?.plan).toEqualTypeOf<
        'free' | 'pro' | undefined
    >();
    expectTypeOf(page?.users[0]?.customClaims?.username).toEqualTypeOf<
        string | undefined
    >();
    const { error: removeError } = await profile.removeField('bio');
    const { error: claimRemoveError } = await profile.removeClaimField('beta');
    expect(removeError).toBeNull();
    expect(claimRemoveError).toBeNull();

    if (false) {
        // @ts-expect-error Unknown document field.
        profile.set().fields({ biography: 'Hello' });
        // @ts-expect-error Wrong document field value.
        profile.set().fields({ bio: 42 });
        // @ts-expect-error Nested schema values are checked.
        profile.set().fields({ preferences: { theme: 'neon' } });
        // @ts-expect-error Unknown claim field.
        profile.set().claimFields({ premium: true });
        // @ts-expect-error Claim field values follow the schema.
        profile.set().claimFields({ plan: 'enterprise' });
        // @ts-expect-error A document-only field is not part of the claim schema.
        profile.set().claimFields({ bio: 'Hello' });
        // @ts-expect-error Removal keys follow the document schema.
        profile.removeField('biography');
        // @ts-expect-error Removal keys follow the claim schema.
        profile.removeClaimField('bio');
        // @ts-expect-error Managed fields are not custom fields.
        profile.removeClaimField('role');
        // @ts-expect-error Typed reads do not expose unknown fields.
        stored?.biography;
        // @ts-expect-error Internal ownership is not part of the public profile.
        stored?._profileClaimFields;
        // @ts-expect-error Document-only fields are absent from typed Auth listings.
        page?.users[0]?.customClaims?.bio;
        const empty = new Profiles<{}, {}>({
            firestore: firestore as unknown as Firestore,
            adminAuth: adminAuth as unknown as FirebaseAdminAuth
        });
        // @ts-expect-error An empty schema does not allow arbitrary document fields.
        empty.byUid('user').set().fields({ bio: 'Hello' });
        // @ts-expect-error An empty schema does not allow arbitrary claim fields.
        empty.byUid('user').set().claimFields({ plan: 'pro' });
    }
});

describe('fluent profile set builder', () => {
    it('defers the whole update until awaited and commits mixed fields together', async () => {
        const { profiles, adminAuth, documents, firestore } = setup();
        const pending = profiles
            .byUid('user')
            .set({ displayName: 'Alice' })
            .fields({ bio: 'Hello' })
            .claimFields({ plan: 'pro' });
        expect(adminAuth.getUser).not.toHaveBeenCalled();
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(firestore.runTransaction).not.toHaveBeenCalled();
        expect(documents.size).toBe(0);
        const { error, data } = await pending;
        expect(error).toBeNull();
        expect(data).toEqual({
            uid: 'user',
            displayName: 'Alice',
            bio: 'Hello',
            plan: 'pro'
        });
        expect(documents.get('users/user')).toEqual({
            displayName: 'Alice',
            bio: 'Hello',
            plan: 'pro',
            _profileClaimFields: ['plan']
        });
        expect(adminAuth.updateUser).toHaveBeenCalledExactlyOnceWith('user', {
            displayName: 'Alice'
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledExactlyOnceWith(
            'user',
            { role: 'member', plan: 'pro' }
        );
        expect(firestore.runTransaction).toHaveBeenCalledTimes(1);
    });

    it('executes the same builder once across concurrent and repeated awaits', async () => {
        const { profiles, adminAuth, firestore } = setup();
        const pending = profiles
            .byUid('user')
            .set()
            .claimFields({ beta: true });
        const [first, second] = await Promise.all([pending, pending]);
        const third = await pending;
        expect(first).toBe(second);
        expect(second).toBe(third);
        const { error } = first;
        expect(error).toBeNull();
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledTimes(1);
        expect(firestore.runTransaction).toHaveBeenCalledTimes(1);
    });

    it('keeps branched updates independent', async () => {
        const { profiles, adminAuth, documents } = setup();
        const base = profiles.byUid('user').set({ displayName: 'Alice' });
        const bio = base.fields({ bio: 'Hello' });
        const plan = base.claimFields({ plan: 'pro' });
        const { error: bioError, data: bioData } = await bio;
        const { error: planError, data: planData } = await plan;
        expect(bioError).toBeNull();
        expect(planError).toBeNull();
        expect(bioData).toEqual({
            uid: 'user',
            displayName: 'Alice',
            bio: 'Hello'
        });
        expect(planData).toEqual({
            uid: 'user',
            displayName: 'Alice',
            plan: 'pro'
        });
        expect(documents.get('users/user')).toEqual({
            displayName: 'Alice',
            bio: 'Hello',
            plan: 'pro',
            _profileClaimFields: ['plan']
        });
        expect(adminAuth.updateUser).toHaveBeenCalledTimes(2);
    });

    it('merges repeated calls within a group and supports either chaining order', async () => {
        const { profiles, documents, adminAuth } = setup();
        const { error } = await profiles
            .byUid('user')
            .set()
            .claimFields({ plan: 'free' })
            .fields({ bio: 'First', theme: 'dark' })
            .claimFields({ plan: 'pro', beta: true })
            .fields({ bio: 'Second' });
        expect(error).toBeNull();
        expect(documents.get('users/user')).toEqual({
            bio: 'Second',
            theme: 'dark',
            plan: 'pro',
            beta: true,
            _profileClaimFields: ['plan', 'beta']
        });
        expect(adminAuth.setCustomUserClaims).toHaveBeenCalledTimes(1);
    });

    it('captures top-level field values and deeply serialized claim values when added', async () => {
        const { profiles, documents } = setup();
        const fields = { bio: 'Original' };
        const claimFields = { access: { enabled: true } };
        const pending = profiles
            .byUid('user')
            .set()
            .fields(fields)
            .claimFields(claimFields);
        fields.bio = 'Changed';
        claimFields.access.enabled = false;
        const { error } = await pending;
        expect(error).toBeNull();
        expect(documents.get('users/user')).toMatchObject({
            bio: 'Original',
            access: { enabled: true }
        });
    });

    it('captures photo options for the pending update', async () => {
        const { profiles, documents, storage } = setup();
        documents.set('users/user', {
            photoURL:
                'https://storage.googleapis.com/photos-bucket/profile-photos/user/old'
        });
        const options = { keepOldPhoto: true };
        const pending = profiles
            .byUid('user')
            .set({ photoURL: 'https://example.com/new.jpg' }, options)
            .fields({ bio: 'Hello' });
        options.keepOldPhoto = false;
        const { error } = await pending;
        expect(error).toBeNull();
        expect(storage.delete).not.toHaveBeenCalled();
    });

    it.each(['fields', 'claimFields'] as const)(
        'returns invalid %s input as a result and does not repair it with later calls',
        async (group) => {
            const { profiles, adminAuth, firestore } = setup();
            const pending = profiles
                .byUid('user')
                .set({ displayName: 'Alice' })
                [group](null as never)
                [group]({ plan: 'pro' });
            const { error, data } = await pending;
            expect(error).toMatchObject({ code: 'profiles/invalid-profile' });
            expect(data).toBeNull();
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
            expect(firestore.runTransaction).not.toHaveBeenCalled();
        }
    );

    it.each(['fields', 'claimFields'] as const)(
        'rejects the former %s payload inside set',
        async (group) => {
            const { profiles, adminAuth } = setup();
            const { error } = await profiles
                .byUid('user')
                .set({ [group]: { plan: 'pro' } } as never);
            expect(error).toMatchObject({ code: 'profiles/invalid-profile' });
            expect(adminAuth.updateUser).not.toHaveBeenCalled();
            expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
        }
    );

    it('supports PromiseLike.then and reuses the result for later awaits', async () => {
        const { profiles, adminAuth } = setup();
        const pending = profiles.byUid('user').set({ displayName: 'Alice' });
        const name = await pending.then(({ error, data }) => {
            if (error) {
                throw error;
            }
            return data.displayName;
        });
        expect(name).toBe('Alice');
        const { error } = await pending;
        expect(error).toBeNull();
        expect(adminAuth.updateUser).toHaveBeenCalledTimes(1);
    });

    it('returns capture errors through the mutation result boundary', async () => {
        const { profiles, adminAuth } = setup();
        const failure = new Error('option getter failed');
        const options = {
            get keepOldPhoto(): boolean {
                throw failure;
            }
        };
        const pending = profiles
            .byUid('user')
            .set({ displayName: 'Alice' }, options);
        const { error } = await pending;
        expect(error).toBe(failure);
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
    });
});

it.each(['fields', 'claimFields'] as const)(
    'rejects a missing %s argument before writes',
    async (group) => {
        const { profiles, adminAuth } = setup();
        const { error } = await profiles
            .byUid('user')
            .set({ displayName: 'Alice' })
            [group](undefined as never);
        expect(error).toMatchObject({ code: 'profiles/invalid-profile' });
        expect(adminAuth.updateUser).not.toHaveBeenCalled();
        expect(adminAuth.setCustomUserClaims).not.toHaveBeenCalled();
    }
);
