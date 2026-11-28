import { FirebaseEdgeError, ensureError } from './auth/errors.js';
import type { FirebaseAdminAuth } from './auth/firebase-admin-auth.js';
import type { UserInfo } from './auth/firebase-types.js';
import {
    IdentityQuery,
    type IdentityDirection,
    type IdentityOrderField,
    type IdentityFilterField,
    type IdentityStringFilterField,
    type IdentityNativeFilterField
} from './auth/identity.js';
import type { ProviderIdentifier } from './auth/user-request.js';
import { createUserRecord } from './auth/user-record.js';
import {
    buildCustomClaimsRequest,
    buildUserRequest,
    validateUserUid
} from './auth/user-request.js';
import type { Firestore } from './db/firestore.js';
import { FieldValue } from './db/field-value.js';
import { FieldPath } from './db/field-path.js';
import type { Timestamp } from './db/timestamp.js';
import { prepareWrite, type SetOptions } from './db/write-request.js';
import { validatePath } from './db/firestore-path.js';
import {
    firestoreData,
    firestoreResult,
    type FirestoreResult
} from './db/firestore-results.js';
import type { Storage } from './storage/storage.js';
import {
    profilePhotoPath,
    PROFILE_PHOTO_CONTENT_TYPES,
    hasPhotoSignature,
    isProfilePhotoPath
} from './profiles-photo.js';

export interface ProfilePhotoUpdateOptions {
    /** Preserve the old stored image. Defaults to false. */
    keepOldPhoto?: boolean;
}

export interface PhotoUploadOptions {
    /** Defaults to image/jpeg. */
    contentType?:
        | 'image/jpeg'
        | 'image/png'
        | 'image/webp'
        | 'image/gif'
        | 'image/avif';
    /** Signed URL lifetime in seconds; defaults to 900. */
    expiresInSeconds?: number;
}

const PROFILE_CLAIM_FIELDS = '_profileClaimFields';
const PROFILE_MANAGED_FIELDS = [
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
    PROFILE_CLAIM_FIELDS
] as const;

type ManagedProfileField = (typeof PROFILE_MANAGED_FIELDS)[number];
export type ProfileFields<Schema extends object> = Omit<
    Schema,
    ManagedProfileField
>;

type ProfileFieldValues<Schema extends object> =
    keyof ProfileFields<Schema> extends never
        ? Record<string, never>
        : Partial<ProfileFields<Schema>>;

export interface ProfileUpdate {
    displayName?: string | null;
    photoURL?: string | null;
    username?: string | null;
    role?: string | null;
}

interface ProfileSetInput extends ProfileUpdate {
    fields?: Record<string, unknown>;
    claimFields?: Record<string, unknown>;
}

export type ProfileRecord<
    Fields extends object = Record<string, unknown>,
    ClaimFields extends object = Record<string, unknown>
> = Partial<ProfileFields<Fields> & ProfileFields<ClaimFields>> &
    Pick<ProfileUpdate, 'displayName' | 'photoURL' | 'username' | 'role'> & {
        uid?: string;
        createdAt?: Timestamp;
        updatedAt?: Timestamp;
    };

export type ProfileSetResult<
    Fields extends object = Record<string, unknown>,
    ClaimFields extends object = Record<string, unknown>
> = Omit<ProfileRecord<Fields, ClaimFields>, 'createdAt' | 'updatedAt'> & {
    uid: string;
};

export type ProfileAuthClaims<
    ClaimFields extends object = Record<string, unknown>
> = ProfileFields<ClaimFields> & { username?: string; role?: string };

interface ProfileWriteOptions {
    replaceFields?: boolean;
    trackClaimFields?: readonly string[];
    releaseClaimFields?: readonly string[];
    timestamps?: boolean;
    skipMissing?: boolean;
}

interface ProfileUpdateContext {
    fields?: Record<string, unknown>;
    trackClaimFields?: readonly string[];
    authUser?: UserInfo;
    profile?: Record<string, unknown>;
}

export interface ProfileRole {
    slug: string;
    name: string;
    description: string;
}

export interface GetProfileOptions {
    /** Include selected Auth fields, requiring an additional Auth lookup. Defaults to false. */
    includeAuth?: boolean;
}

export interface UsernameAvailabilityOptions {
    /** Also allow a username already reserved by this UID. */
    forUid?: string;
}

export interface DeleteProfileOptions {
    /** Delete the Auth account before profile cleanup. Defaults to false. */
    deleteAuth?: boolean;
}

export interface ResumablePhotoUploadOptions
    extends Pick<PhotoUploadOptions, 'contentType'> {
    /** Total file size in bytes, declared when creating the session. */
    size: number;
    /** Browser origin to forward when initiating the upload session. */
    origin?: string;
}

export interface ProfilesOptions {
    firestore: Firestore;
    adminAuth: FirebaseAdminAuth;
    usernamesCollection?: string;
    usersCollection?: string;
    storage?: Storage;
    profilePhotosPath?: string;
    /** Maximum photo size in bytes; defaults to 8 MiB. Use null for no limit. */
    profilePhotoMaxBytes?: number | null;
    /** Synchronize the username custom claim. Defaults to true. */
    saveUsernameToClaims?: boolean;
    /** Firestore collection containing role definitions keyed by role ID. */
    rolesCollection?: string;
    /** Synchronize the role custom claim. Defaults to true. */
    saveRoleToClaims?: boolean;
    /** Maintain createdAt and updatedAt on profile documents. Defaults to true. */
    profileTimestamps?: boolean;
}

/** Server-side profiles and unique username reservations. */
export class Profiles<
    Fields extends object = Record<string, unknown>,
    ClaimFields extends object = Record<string, unknown>
> {
    readonly usernames = {
        isAvailable: (
            username: string,
            options?: UsernameAvailabilityOptions
        ) => this.checkUsername(username, options)
    };

    readonly roles = {
        getAll: () => this.getRoles(),

        bySlug: (slug: string) => ({
            set: (role: Omit<ProfileRole, 'slug'>) =>
                this.setRoleDefinition(slug, role),

            get: () => this.getRoleDefinition(slug),

            delete: () => this.deleteRoleDefinition(slug)
        })
    };

    where(
        field: 'provider',
        operator: 'in',
        value: readonly ProviderIdentifier[]
    ): Pick<IdentityQuery<ProfileAuthClaims<ClaimFields>>, 'get'>;
    where(
        field: IdentityStringFilterField,
        operator: 'in',
        value: readonly string[]
    ): Pick<IdentityQuery<ProfileAuthClaims<ClaimFields>>, 'get'>;
    where(
        field: 'initialEmail',
        operator: '==',
        value: string
    ): Pick<IdentityQuery<ProfileAuthClaims<ClaimFields>>, 'get'>;
    where(
        field: IdentityNativeFilterField,
        operator: '==',
        value: string
    ): ProfilesQuery<ClaimFields>;
    where(
        field: IdentityFilterField,
        operator: '==' | 'in',
        value: string | readonly string[] | readonly ProviderIdentifier[]
    ) {
        const query = new IdentityQuery<ProfileAuthClaims<ClaimFields>>(
            this.adminAuth
        ).where(
            field as IdentityStringFilterField,
            operator as '==',
            value as string
        );
        if (operator === 'in' || field === 'initialEmail') {
            return query;
        }

        return new ProfilesQuery<ClaimFields>(
            query as IdentityQuery<ProfileAuthClaims<ClaimFields>>
        );
    }

    /** Combine exact-match alternatives using Identity's lookup builder. */
    get or(): IdentityQuery<ProfileAuthClaims<ClaimFields>>['or'] {
        const query = new IdentityQuery<ProfileAuthClaims<ClaimFields>>(
            this.adminAuth
        );
        return query.or.bind(query);
    }

    /** Start a sorted Auth-backed listing without reading Firestore. */
    orderBy(field: IdentityOrderField, direction: IdentityDirection = 'asc') {
        return this.listing().orderBy(field, direction);
    }

    /** Start a listing with a custom page size. */
    perPage(value: number) {
        return this.listing().perPage(value);
    }

    /** Start a listing at a one-based page number. */
    page(value: number) {
        return this.listing().page(value);
    }

    /** Read the first ten Auth users in UID-ascending order. */
    get() {
        return this.listing().get();
    }

    /** Count all Auth users without reading Firestore. */
    count() {
        return this.listing().count();
    }

    private listing() {
        return new ProfilesQuery<ClaimFields>(
            new IdentityQuery<ProfileAuthClaims<ClaimFields>>(this.adminAuth)
        );
    }

    /** Bind profile operations to a UID; each operation validates its inputs. */
    byUid(uid: string) {
        return {
            get: (options?: GetProfileOptions) => this.getProfile(uid, options),

            set: (
                updates: ProfileUpdate = {},
                options?: ProfilePhotoUpdateOptions
            ) => this.setBuilder(uid, updates, options),

            removeField: (field: keyof ProfileFields<Fields> & string) =>
                this.removeProfileField(uid, field, false),

            removeClaimField: (
                field: keyof ProfileFields<ClaimFields> & string
            ) => this.removeProfileField(uid, field, true),

            delete: (options?: DeleteProfileOptions) =>
                this.deleteProfile(uid, options),

            username: {
                set: (username: string) => this.updateUsername(uid, username),

                remove: () => this.removeUsername(uid)
            },

            photo: {
                update: (
                    photoURL: string,
                    options?: ProfilePhotoUpdateOptions
                ) => this.updatePhoto(uid, photoURL, options),

                remove: (options?: ProfilePhotoUpdateOptions) =>
                    this.updateProfile(uid, { photoURL: null }, options),

                createUploadUrl: (options?: PhotoUploadOptions) =>
                    this.createPhotoUploadUrl(uid, options),

                createResumableUploadUrl: (
                    options: ResumablePhotoUploadOptions
                ) => this.createResumablePhotoUploadUrl(uid, options),

                completeUpload: (
                    path: string,
                    options?: ProfilePhotoUpdateOptions
                ) => this.completePhotoUpload(uid, path, options)
            },

            role: {
                set: (slug: string) => this.setRole(uid, slug),

                remove: () => this.writeRole(uid, null)
            },

            displayName: {
                set: (displayName: string) =>
                    this.updateProfile(uid, { displayName }),

                remove: () => this.updateProfile(uid, { displayName: null })
            }
        };
    }

    /** Resolve a username reservation before reading its owner's profile. */
    byUsername(username: string) {
        return {
            get: (options?: GetProfileOptions) =>
                this.getProfileByUsername(username, options)
        };
    }

    readonly firestore: Firestore;
    readonly adminAuth: FirebaseAdminAuth;
    readonly usernamesCollection: string;
    readonly usersCollection: string;
    readonly storage: Storage | undefined;
    readonly profilePhotosPath: string;
    readonly profilePhotoMaxBytes: number | null;
    readonly saveUsernameToClaims: boolean;
    readonly rolesCollection: string;
    readonly saveRoleToClaims: boolean;
    readonly profileTimestamps: boolean;

    constructor({
        firestore,
        adminAuth,
        usernamesCollection = 'usernames',
        usersCollection = 'users',
        storage,
        profilePhotosPath = 'profile-photos',
        profilePhotoMaxBytes = 8 * 1024 * 1024,
        saveUsernameToClaims = true,
        rolesCollection = 'roles',
        saveRoleToClaims = true,
        profileTimestamps = true
    }: ProfilesOptions) {
        if (typeof profileTimestamps !== 'boolean') {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-timestamp-options',
                message: 'profileTimestamps must be a boolean.'
            });
        }
        if (typeof saveRoleToClaims !== 'boolean') {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-role-options',
                message: 'saveRoleToClaims must be a boolean.'
            });
        }
        if (typeof saveUsernameToClaims !== 'boolean') {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-username-options',
                message: 'saveUsernameToClaims must be a boolean.'
            });
        }
        validatePath(usernamesCollection, false);
        validatePath(usersCollection, false);
        validatePath(rolesCollection, false);
        if (
            profilePhotoMaxBytes !== null &&
            (!Number.isSafeInteger(profilePhotoMaxBytes) ||
                profilePhotoMaxBytes < 1)
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-photo-size',
                message:
                    'Profile photo maximum must be a positive safe integer or null.'
            });
        }
        if (
            typeof profilePhotosPath !== 'string' ||
            /[\\\u0000-\u001f\u007f]/.test(profilePhotosPath) ||
            profilePhotosPath
                .split('/')
                .some(
                    (segment) =>
                        !segment.trim() || segment === '.' || segment === '..'
                )
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-photo-path',
                message:
                    'Profile photos path must contain non-empty segments without dot segments or control characters.'
            });
        }
        if (
            usersCollection === usernamesCollection ||
            rolesCollection === usersCollection ||
            rolesCollection === usernamesCollection
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-collection',
                message:
                    'Profiles, username reservations, and roles must use different collections.'
            });
        }

        this.firestore = firestore;
        this.adminAuth = adminAuth;
        this.usernamesCollection = usernamesCollection;
        this.usersCollection = usersCollection;
        this.storage = storage;
        this.profilePhotosPath = profilePhotosPath;
        this.profilePhotoMaxBytes = profilePhotoMaxBytes;
        this.saveUsernameToClaims = saveUsernameToClaims;
        this.rolesCollection = rolesCollection;
        this.saveRoleToClaims = saveRoleToClaims;
        this.profileTimestamps = profileTimestamps;
    }

    /** Return the canonical username or reject invalid names. */
    private normalizeUsername(username: string): string {
        if (
            typeof username !== 'string' ||
            !/^[a-zA-Z0-9_]{3,30}$/.test(username)
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-username',
                message:
                    'Usernames must contain 3–30 letters, numbers, or underscores.'
            });
        }

        return username.toLowerCase();
    }

    /** Check availability; only username.set reserves a name. */
    private checkUsername(
        username: string,
        options: UsernameAvailabilityOptions = {}
    ) {
        return firestoreResult(async () => {
            const normalized = this.normalizeUsername(username);
            if (
                !options ||
                typeof options !== 'object' ||
                Array.isArray(options)
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-username-options',
                    message:
                        'Supply username availability options as an object.'
                });
            }
            if (options.forUid !== undefined) {
                const uidError = validateUserUid(options.forUid);
                if (uidError) {
                    throw uidError;
                }
            }

            const ref = this.firestore.doc(
                `${this.usernamesCollection}/${normalized}`
            );
            const result = await ref.get();
            const snapshot = firestoreData(result);
            return (
                !snapshot.exists ||
                (options.forUid !== undefined &&
                    snapshot.data()?.uid === options.forUid)
            );
        });
    }

    private validateGetProfileOptions(options: GetProfileOptions) {
        if (
            !options ||
            typeof options !== 'object' ||
            Array.isArray(options) ||
            (options.includeAuth !== undefined &&
                typeof options.includeAuth !== 'boolean')
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-profile-options',
                message: 'includeAuth must be a boolean.'
            });
        }
    }

    private getProfileByUsername(
        username: string,
        options: GetProfileOptions = {}
    ) {
        return firestoreResult(async () => {
            const normalized = this.normalizeUsername(username);
            this.validateGetProfileOptions(options);

            const reservationResult = await this.firestore
                .doc(`${this.usernamesCollection}/${normalized}`)
                .get();
            const reservation = firestoreData(reservationResult);
            if (!reservation.exists) {
                return null;
            }

            const uid = reservation.data()?.uid;
            if (typeof uid !== 'string' || validateUserUid(uid)) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-username-reservation',
                    message:
                        'The username reservation must contain a valid user UID.'
                });
            }

            const result = await this.getProfile(uid, options);
            return firestoreData(result);
        });
    }

    /** Read the Firestore profile, optionally merging authoritative Auth fields. */
    private getProfile(uid: string, options: GetProfileOptions = {}) {
        return firestoreResult(async () => {
            const error = validateUserUid(uid);
            if (error) {
                throw error;
            }
            this.validateGetProfileOptions(options);

            const ref = this.firestore.doc(
                `${this.usersCollection}/${encodeURIComponent(uid)}`
            );
            const result = await ref.get();
            const snapshot = firestoreData(result);
            const profile = this.profileData(snapshot.data());
            if (!options.includeAuth) {
                return profile;
            }

            const user = await this.getAuthUser(uid);

            return {
                ...profile,
                uid: user.localId,
                displayName: user.displayName ?? null,
                photoURL: user.photoUrl ?? null
            } as ProfileRecord<Fields, ClaimFields>;
        });
    }

    /** Assign a configured role to the profile and Auth custom claims. */
    private setRole(uid: string, role: string) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }
            await this.validateRole(role);

            const result = await this.writeRole(uid, role);
            return firestoreData(result);
        });
    }

    private validateRoleSlug(role: string) {
        if (
            typeof role !== 'string' ||
            !role.trim() ||
            role !== role.trim() ||
            role.includes('/') ||
            role === '.' ||
            role === '..'
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-role',
                message:
                    'Role must be a non-empty document ID without slashes, dot segments, or surrounding whitespace.'
            });
        }
    }

    private async validateRole(role: string) {
        this.validateRoleSlug(role);

        const roleRef = this.firestore.doc(`${this.rolesCollection}/${role}`);
        const roleResult = await roleRef.get();
        const roleSnapshot = firestoreData(roleResult);
        if (!roleSnapshot.exists) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-role',
                message: 'Role must exist in the configured roles collection.'
            });
        }
        this.readRole(role, roleSnapshot.data());
    }

    private writeRole(
        uid: string,
        role: string | null,
        saveClaims = this.saveRoleToClaims,
        authUser?: UserInfo
    ) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }

            const user = authUser ?? (await this.getAuthUser(uid));
            const claims = this.prepareProfileClaims(
                user,
                { role },
                saveClaims
            );

            const writeResult = await this.writeProfile(uid, { role });
            firestoreData(writeResult);
            if (!saveClaims) {
                return { uid, role };
            }

            const { error: claimsError } =
                await this.adminAuth.setCustomUserClaims(uid, claims);
            if (claimsError) {
                throw claimsError;
            }

            return { uid, role };
        });
    }

    private readRole(
        slug: string,
        metadata: Record<string, unknown> | undefined
    ): ProfileRole {
        if (
            !metadata ||
            typeof metadata.name !== 'string' ||
            !metadata.name.trim() ||
            typeof metadata.description !== 'string'
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-roles-config',
                message:
                    'The role document must contain a non-empty name and a string description.'
            });
        }

        return { slug, name: metadata.name, description: metadata.description };
    }

    private getRoles() {
        return firestoreResult(async () => {
            const result = await this.firestore
                .collection(this.rolesCollection)
                .get();
            const snapshot = firestoreData(result);
            return snapshot.docs.map((doc) =>
                this.readRole(doc.id, doc.data())
            );
        });
    }

    private setRoleDefinition(slug: string, role: Omit<ProfileRole, 'slug'>) {
        return firestoreResult(async () => {
            this.validateRoleSlug(slug);
            const definition = this.readRole(slug, { ...role });
            const { name, description } = definition;
            const result = await this.firestore
                .doc(`${this.rolesCollection}/${slug}`)
                .set({ name, description });
            firestoreData(result);

            return definition;
        });
    }

    private getRoleDefinition(slug: string) {
        return firestoreResult(async () => {
            this.validateRoleSlug(slug);

            const result = await this.firestore
                .doc(`${this.rolesCollection}/${slug}`)
                .get();
            const snapshot = firestoreData(result);
            if (!snapshot.exists) {
                return null;
            }

            return this.readRole(slug, snapshot.data());
        });
    }

    private deleteRoleDefinition(slug: string) {
        return firestoreResult(async () => {
            this.validateRoleSlug(slug);

            const result = await this.firestore
                .doc(`${this.rolesCollection}/${slug}`)
                .delete();
            return firestoreData(result);
        });
    }

    private deleteProfile(uid: string, options: DeleteProfileOptions = {}) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }
            if (
                !options ||
                typeof options !== 'object' ||
                Array.isArray(options) ||
                (options.deleteAuth !== undefined &&
                    typeof options.deleteAuth !== 'boolean')
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-profile-options',
                    message: 'deleteAuth must be a boolean.'
                });
            }

            const ref = this.firestore.doc(
                `${this.usersCollection}/${encodeURIComponent(uid)}`
            );
            const storedResult = await ref.get();
            const stored = firestoreData(storedResult);
            const profile = stored.data() ?? {};
            const ownedClaims = this.ownedProfileClaims(profile);

            const { error: userError, data: authUser } =
                await this.adminAuth.getUser(uid);
            if (userError && userError.code !== 'auth/admin-user-not-found') {
                throw userError;
            }

            if (options.deleteAuth && authUser) {
                const authPhotoPath = profilePhotoPath(
                    authUser.photoUrl,
                    this.storage?.bucketName,
                    this.profilePhotosPath,
                    uid
                );
                // Keep the cleanup reference available if a retry follows Auth deletion.
                if (!profile.photoURL && authPhotoPath) {
                    const photoResult = await this.writeProfile(
                        uid,
                        { photoURL: authUser.photoUrl },
                        { timestamps: false }
                    );
                    firestoreData(photoResult);
                    profile.photoURL = authUser.photoUrl;
                }

                const { error } = await this.adminAuth.deleteUser(uid);
                if (error) {
                    throw error;
                }
            }

            const user = options.deleteAuth ? null : authUser;
            const usernameResult = await this.removeUsername(
                uid,
                user ? this.saveUsernameToClaims : false,
                user ?? null
            );
            firestoreData(usernameResult);

            if (!user) {
                const path = profilePhotoPath(
                    profile.photoURL,
                    this.storage?.bucketName,
                    this.profilePhotosPath,
                    uid
                );
                if (path) {
                    const cleanupResult = await this.deleteStoredPhoto(path);
                    firestoreData(cleanupResult);
                }
            } else {
                const roleResult = await this.writeRole(uid, null);
                firestoreData(roleResult);
                const profileResult = await this.updateProfile(
                    uid,
                    { displayName: null, photoURL: null },
                    {},
                    { authUser: user, profile }
                );
                firestoreData(profileResult);

                await this.clearProfileClaims(uid, ownedClaims);
            }

            const result = await ref.delete();
            firestoreData(result);
            return { uid };
        });
    }

    private preparePhotoUpload(
        uid: string,
        options: Pick<PhotoUploadOptions, 'contentType'>
    ) {
        const uidError = validateUserUid(uid);
        if (uidError) {
            throw uidError;
        }
        if (!options || typeof options !== 'object' || Array.isArray(options)) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-upload-options',
                message: 'Photo upload options must be an object.'
            });
        }

        const { contentType = 'image/jpeg' } = options;
        if (!PROFILE_PHOTO_CONTENT_TYPES.includes(contentType)) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-photo-type',
                message:
                    'Photo content type must be JPEG, PNG, WebP, GIF, or AVIF.'
            });
        }
        if (!this.storage) {
            throw new FirebaseEdgeError({
                code: 'profiles/storage-required',
                message: 'Storage is required to create photo upload URLs.'
            });
        }

        const path = `${this.profilePhotosPath}/${encodeURIComponent(uid)}/${crypto.randomUUID()}`;
        return { path, contentType, storage: this.storage };
    }

    /** Create a resumable session without changing the user's current profile. */
    private createResumablePhotoUploadUrl(
        uid: string,
        options: ResumablePhotoUploadOptions
    ) {
        return firestoreResult(async () => {
            const { path, contentType, storage } = this.preparePhotoUpload(
                uid,
                options
            );
            const { size, origin } = options;
            if (!Number.isSafeInteger(size) || size < 1) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-photo-size',
                    message: 'Photo size must be a positive safe integer.'
                });
            }
            if (
                this.profilePhotoMaxBytes !== null &&
                size > this.profilePhotoMaxBytes
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/photo-too-large',
                    message: 'Photo exceeds the configured maximum size.'
                });
            }

            const { error, data: uploadUrl } =
                await storage.createResumableUpload(path, {
                    contentType,
                    size,
                    origin
                });
            if (error) {
                throw error;
            }

            return {
                uploadUrl,
                path,
                contentType,
                size,
                maxBytes: this.profilePhotoMaxBytes
            };
        });
    }

    /** Create a signed PUT URL for a new profile photo in the configured bucket. */
    private createPhotoUploadUrl(
        uid: string,
        options: PhotoUploadOptions = {}
    ) {
        return firestoreResult(async () => {
            const { path, contentType, storage } = this.preparePhotoUpload(
                uid,
                options
            );
            const { expiresInSeconds = 900 } = options;
            const { error, data: uploadUrl } = await storage.getSignedUrl(
                path,
                {
                    action: 'write',
                    contentType,
                    expiresInSeconds,
                    maxBytes: this.profilePhotoMaxBytes ?? undefined
                }
            );
            if (error) {
                throw error;
            }

            const headers: Record<string, string> = {
                'Content-Type': contentType
            };
            if (this.profilePhotoMaxBytes !== null) {
                headers['x-goog-content-length-range'] =
                    `0,${this.profilePhotoMaxBytes}`;
            }

            return {
                uploadUrl,
                path,
                contentType,
                headers,
                maxBytes: this.profilePhotoMaxBytes
            };
        });
    }

    /** Verify an uploaded object and publish its Firebase download URL. */
    private completePhotoUpload(
        uid: string,
        path: string,
        options: ProfilePhotoUpdateOptions = {}
    ) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }
            if (!isProfilePhotoPath(path, this.profilePhotosPath, uid)) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-photo-path',
                    message:
                        'Upload path must belong to this user’s configured photo directory.'
                });
            }
            this.validatePhotoOptions(options);

            if (!this.storage) {
                throw new FirebaseEdgeError({
                    code: 'profiles/storage-required',
                    message: 'Storage is required to complete a photo upload.'
                });
            }

            const { error: metadataError, data: metadata } =
                await this.storage.getMetadata(path);
            if (metadataError) {
                throw metadataError;
            }

            const size = Number(metadata.size);
            if (!Number.isSafeInteger(size) || size < 1) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-photo-size',
                    message:
                        'Uploaded photo must have a positive safe integer size.'
                });
            }
            if (
                this.profilePhotoMaxBytes !== null &&
                size > this.profilePhotoMaxBytes
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/photo-too-large',
                    message:
                        'Uploaded photo exceeds the configured maximum size.'
                });
            }
            if (
                !metadata.contentType ||
                !PROFILE_PHOTO_CONTENT_TYPES.includes(metadata.contentType)
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-photo-type',
                    message: 'Uploaded photo has an unsupported content type.'
                });
            }

            const { error: downloadError, data: bytes } =
                await this.storage.download(path, {
                    start: 0,
                    end: 15,
                    generation: metadata.generation
                });
            if (downloadError) {
                throw downloadError;
            }
            if (!hasPhotoSignature(bytes, metadata.contentType)) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-photo-type',
                    message:
                        'Uploaded photo signature does not match its content type.'
                });
            }

            const token =
                metadata.metadata?.firebaseStorageDownloadTokens?.trim() ||
                crypto.randomUUID();
            const { error: tokenError } = await this.storage.updateMetadata(
                path,
                {
                    metadata: {
                        ...metadata.metadata,
                        firebaseStorageDownloadTokens: token
                    }
                },
                {
                    ifGenerationMatch: metadata.generation,
                    ifMetagenerationMatch: metadata.metageneration
                }
            );
            if (tokenError) {
                throw tokenError;
            }

            const { error: urlError, data: photoURL } =
                await this.storage.downloadURL(path);
            if (urlError) {
                throw urlError;
            }

            const result = await this.updatePhoto(uid, photoURL, options);
            return firestoreData(result);
        });
    }

    /** Set the photoURL field in Firebase Auth and the Firestore user document. */
    private updatePhoto(
        uid: string,
        photoURL: string,
        options: ProfilePhotoUpdateOptions = {}
    ) {
        return firestoreResult(async () => {
            if (typeof photoURL !== 'string' || !photoURL) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-photo-url',
                    message: 'A non-empty photo URL is required.'
                });
            }

            const result = await this.updateProfile(uid, { photoURL }, options);
            return firestoreData(result);
        });
    }

    private customProfileFields(
        value: unknown,
        group: 'fields' | 'claimFields'
    ) {
        if (value === undefined) {
            return {};
        }
        if (!value || Object.getPrototypeOf(value) !== Object.prototype) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-profile',
                message: `${group} must be a plain object.`
            });
        }

        if (
            Object.keys(value).some(
                (key) =>
                    !key ||
                    (PROFILE_MANAGED_FIELDS as readonly string[]).includes(key)
            )
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-profile',
                message: `${group} cannot contain empty keys or managed profile fields.`
            });
        }

        return { ...value } as Record<string, unknown>;
    }

    private prepareClaimFields(value: unknown) {
        const claimInput = this.customProfileFields(value, 'claimFields');
        const { error, data } = buildCustomClaimsRequest(claimInput);
        if (error) {
            throw error;
        }

        const claimFields = JSON.parse(data.customAttributes) as Record<
            string,
            unknown
        >;
        if (
            Object.keys(claimInput).some(
                (key) => !Object.hasOwn(claimFields, key)
            )
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-profile',
                message: 'claimFields values must survive JSON serialization.'
            });
        }

        return claimFields;
    }

    private setBuilder(
        uid: string,
        updates: ProfileUpdate,
        options?: ProfilePhotoUpdateOptions
    ) {
        let input: ProfileSetInput = {};
        let failure: Error | undefined;
        let capturedOptions = options;
        try {
            if (
                !updates ||
                Object.getPrototypeOf(updates) !== Object.prototype ||
                Object.keys(updates).some(
                    (key) =>
                        ![
                            'displayName',
                            'photoURL',
                            'username',
                            'role'
                        ].includes(key)
                )
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-profile',
                    message:
                        'set accepts built-in fields; chain fields() and claimFields() for custom data.'
                });
            }
            input = { ...updates };
            if (
                options &&
                Object.getPrototypeOf(options) === Object.prototype
            ) {
                capturedOptions = { ...options };
            }
        } catch (cause) {
            failure = ensureError(cause);
        }
        return new ProfileSetBuilder<Fields, ClaimFields>(
            (pending) => this.setProfile(uid, pending, capturedOptions),
            input,
            (value, group) => {
                if (value === undefined) {
                    throw new FirebaseEdgeError({
                        code: 'profiles/invalid-profile',
                        message: `${group} must be a plain object.`
                    });
                }
                return group === 'claimFields'
                    ? this.prepareClaimFields(value)
                    : this.customProfileFields(value, group);
            },
            failure
        );
    }

    private prepareProfileUpdate(updates: ProfileSetInput) {
        const authFields: Pick<ProfileUpdate, 'displayName' | 'photoURL'> = {};
        if (updates.displayName !== undefined) {
            authFields.displayName = updates.displayName;
        }
        if (updates.photoURL !== undefined) {
            authFields.photoURL = updates.photoURL;
        }
        if (Object.keys(authFields).length) {
            this.validateAuthProfileFields(authFields);
        }

        const fields = this.customProfileFields(updates.fields, 'fields');
        const claimFields = this.prepareClaimFields(updates.claimFields);
        if (
            Object.keys(fields).some((key) => Object.hasOwn(claimFields, key))
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-profile',
                message: 'A field cannot appear in both fields and claimFields.'
            });
        }

        const username =
            updates.username === undefined || updates.username === null
                ? updates.username
                : this.normalizeUsername(updates.username);
        const role = updates.role;
        if (role !== undefined && role !== null && typeof role !== 'string') {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-role',
                message: 'Role must be a role slug or null.'
            });
        }

        const extraFields = { ...fields, ...claimFields };
        if (
            !Object.keys(authFields).length &&
            !Object.keys(extraFields).length &&
            username === undefined &&
            role === undefined
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-profile',
                message: 'Supply at least one profile field to update.'
            });
        }

        return { authFields, extraFields, claimFields, username, role };
    }

    private async getAuthUser(uid: string) {
        const { error, data: user } = await this.adminAuth.getUser(uid);
        if (error) {
            throw error;
        }
        if (!user) {
            throw new FirebaseEdgeError({
                code: 'profiles/user-not-found',
                message: 'The user does not exist.'
            });
        }

        return user;
    }

    private prepareProfileClaims(
        user: UserInfo,
        {
            claimFields,
            username,
            role
        }: Pick<ProfileSetInput, 'claimFields' | 'username' | 'role'>,
        validateClaims: boolean
    ) {
        const { customClaims } = createUserRecord(user);
        const claims: Record<string, unknown> = {
            ...customClaims,
            ...claimFields
        };
        for (const [key, value, enabled] of [
            ['username', username, this.saveUsernameToClaims],
            ['role', role, this.saveRoleToClaims]
        ] as const) {
            if (!enabled || value === undefined) {
                continue;
            }
            if (value === null) {
                delete claims[key];
                continue;
            }
            claims[key] = value;
        }
        if (validateClaims) {
            const { error: claimsError } = buildCustomClaimsRequest(claims);
            if (claimsError) {
                throw claimsError;
            }
        }

        return claims;
    }

    private setProfile(
        uid: string,
        updates: ProfileSetInput,
        options: ProfilePhotoUpdateOptions = {}
    ) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }
            this.validatePhotoOptions(options);
            const { authFields, extraFields, claimFields, username, role } =
                this.prepareProfileUpdate(updates);
            const hasAuthFields = Object.keys(authFields).length > 0;
            const hasExtraFields = Object.keys(extraFields).length > 0;
            const claimFieldNames = Object.keys(claimFields);
            if (role !== undefined && role !== null) {
                await this.validateRole(role);
            }

            if (hasExtraFields) {
                const ref = this.firestore.doc(
                    `${this.usersCollection}/${encodeURIComponent(uid)}`
                );
                prepareWrite(ref, 'set', extraFields, { merge: true });
            }

            const syncClaims =
                claimFieldNames.length > 0 ||
                (username !== undefined && this.saveUsernameToClaims) ||
                (role !== undefined && this.saveRoleToClaims);
            let claims: Record<string, unknown> = {};
            let authUser: UserInfo | undefined;
            if (
                hasExtraFields ||
                username !== undefined ||
                role !== undefined
            ) {
                authUser = await this.getAuthUser(uid);
                claims = this.prepareProfileClaims(
                    authUser,
                    { claimFields, username, role },
                    syncClaims
                );
            }

            if (username !== undefined) {
                const result =
                    username === null
                        ? await this.removeUsername(uid, false, authUser)
                        : await this.updateUsername(
                              uid,
                              username,
                              false,
                              authUser
                          );
                firestoreData<{ uid: string; username: string | null }>(result);
            }
            if (role !== undefined) {
                const result = await this.writeRole(uid, role, false, authUser);
                firestoreData(result);
            }
            if (hasAuthFields) {
                const result = await this.updateProfile(
                    uid,
                    authFields,
                    options,
                    {
                        fields: extraFields,
                        trackClaimFields: claimFieldNames,
                        authUser
                    }
                );
                firestoreData(result);
            } else if (hasExtraFields) {
                const result = await this.writeProfile(uid, extraFields, {
                    replaceFields: true,
                    trackClaimFields: claimFieldNames
                });
                firestoreData(result);
            }
            if (syncClaims) {
                const { error } = await this.adminAuth.setCustomUserClaims(
                    uid,
                    claims
                );
                if (error) {
                    throw error;
                }
            }

            const profile = {
                uid,
                ...extraFields,
                ...authFields,
                ...(username !== undefined ? { username } : {}),
                ...(role !== undefined ? { role } : {})
            } as ProfileSetResult<Fields, ClaimFields>;
            return profile;
        });
    }

    private validatePhotoOptions(options: ProfilePhotoUpdateOptions) {
        if (
            !options ||
            typeof options !== 'object' ||
            Array.isArray(options) ||
            (options.keepOldPhoto !== undefined &&
                typeof options.keepOldPhoto !== 'boolean')
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-photo-options',
                message: 'keepOldPhoto must be a boolean.'
            });
        }
    }

    private validateAuthProfileFields(
        fields: Pick<ProfileUpdate, 'displayName' | 'photoURL'>
    ) {
        if (fields.photoURL === '') {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-photo-url',
                message: 'Use null to clear the photo URL.'
            });
        }

        const { error: validationError } = buildUserRequest(fields, 'update');
        if (validationError) {
            throw validationError;
        }
    }

    /** Merge supplied displayName and photoURL fields into Auth and Firestore. */
    private updateProfile(
        uid: string,
        updates: Pick<ProfileUpdate, 'displayName' | 'photoURL'>,
        options: ProfilePhotoUpdateOptions = {},
        {
            fields: extraFields = {},
            trackClaimFields = [],
            authUser,
            profile
        }: ProfileUpdateContext = {}
    ) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }
            this.validatePhotoOptions(options);

            if (
                !updates ||
                typeof updates !== 'object' ||
                Array.isArray(updates) ||
                Object.keys(updates).some(
                    (key) => key !== 'displayName' && key !== 'photoURL'
                )
            ) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-profile',
                    message:
                        'Profile updates may contain only displayName and photoURL.'
                });
            }

            const fields: Pick<ProfileUpdate, 'displayName' | 'photoURL'> = {};
            if (updates.displayName !== undefined) {
                fields.displayName = updates.displayName;
            }
            if (updates.photoURL !== undefined) {
                fields.photoURL = updates.photoURL;
            }
            if (Object.keys(fields).length === 0) {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-profile',
                    message: 'Supply a displayName or photoURL to update.'
                });
            }
            this.validateAuthProfileFields(fields);

            const oldPaths = new Set<string>();
            if (
                fields.photoURL !== undefined &&
                !options.keepOldPhoto &&
                this.storage?.bucketName
            ) {
                let oldProfile = profile;
                if (!oldProfile) {
                    const result = await this.firestore
                        .doc(
                            `${this.usersCollection}/${encodeURIComponent(uid)}`
                        )
                        .get();
                    const snapshot = firestoreData(result);
                    oldProfile = snapshot.data();
                }
                const user = authUser ?? (await this.getAuthUser(uid));

                const newPath = profilePhotoPath(
                    fields.photoURL,
                    this.storage?.bucketName,
                    this.profilePhotosPath,
                    uid
                );
                for (const url of [oldProfile?.photoURL, user.photoUrl]) {
                    const path = profilePhotoPath(
                        url,
                        this.storage?.bucketName,
                        this.profilePhotosPath,
                        uid
                    );
                    if (path && path !== newPath) {
                        oldPaths.add(path);
                    }
                }
            }

            const { error: authError } = await this.adminAuth.updateUser(
                uid,
                fields
            );
            if (authError) {
                throw authError;
            }

            const { error: writeError } = await this.writeProfile(
                uid,
                { ...extraFields, ...fields },
                {
                    replaceFields: Object.keys(extraFields).length > 0,
                    trackClaimFields
                }
            );
            if (writeError) {
                throw writeError;
            }
            for (const path of oldPaths) {
                const { error: cleanupError } =
                    await this.deleteStoredPhoto(path);
                if (cleanupError) {
                    throw new FirebaseEdgeError(
                        {
                            code: 'profiles/photo-cleanup-failed',
                            message:
                                'Profile updated, but the old photo could not be deleted.'
                        },
                        { cause: cleanupError, context: { path } }
                    );
                }
            }

            return { uid, ...extraFields, ...fields };
        });
    }

    private profileTimestampFields(
        profile: Record<string, unknown> | undefined
    ) {
        if (!this.profileTimestamps) {
            return {};
        }

        const timestamp = FieldValue.serverTimestamp();
        return {
            ...(profile?.createdAt === undefined
                ? { createdAt: timestamp }
                : {}),
            updatedAt: timestamp
        };
    }

    private profileWriteOptions(
        fields: Record<string, unknown>,
        replaceFields: boolean
    ): SetOptions {
        if (!replaceFields) {
            return { merge: true };
        }

        return {
            mergeFields: Object.keys(fields).map((key) => new FieldPath(key))
        };
    }

    private profileData(profile: Record<string, unknown> | undefined) {
        if (!profile) {
            return null;
        }

        const { [PROFILE_CLAIM_FIELDS]: internalClaims, ...fields } = profile;
        return fields as ProfileRecord<Fields, ClaimFields>;
    }

    private ownedProfileClaims(
        profile: Record<string, unknown> | undefined
    ): string[] {
        const fields = profile?.[PROFILE_CLAIM_FIELDS];
        if (fields === undefined) {
            return [];
        }
        if (
            !Array.isArray(fields) ||
            fields.some(
                (key) =>
                    typeof key !== 'string' ||
                    !key ||
                    (PROFILE_MANAGED_FIELDS as readonly string[]).includes(key)
            )
        ) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-claim-metadata',
                message:
                    'Profile claim ownership must be an array of custom field names.'
            });
        }

        return [...new Set(fields)] as string[];
    }

    private writeProfile(
        uid: string,
        fields: Record<string, unknown>,
        {
            replaceFields = false,
            trackClaimFields = [],
            releaseClaimFields = [],
            timestamps = true,
            skipMissing = false
        }: ProfileWriteOptions = {}
    ) {
        return firestoreResult(async () => {
            const ref = this.firestore.doc(
                `${this.usersCollection}/${encodeURIComponent(uid)}`
            );
            const trackOwnership =
                trackClaimFields.length > 0 || releaseClaimFields.length > 0;
            if (
                (!this.profileTimestamps || !timestamps) &&
                !trackOwnership &&
                !skipMissing
            ) {
                const result = await ref.set(
                    fields,
                    this.profileWriteOptions(fields, replaceFields)
                );
                firestoreData(result);
                return;
            }

            const result = await this.firestore.runTransaction(
                async (transaction) => {
                    const profileResult = await transaction.get(ref);
                    const profile = firestoreData(profileResult);
                    if (skipMissing && !profile.exists) {
                        return;
                    }

                    const data: Record<string, unknown> = {
                        ...fields,
                        ...(timestamps
                            ? this.profileTimestampFields(profile.data())
                            : {})
                    };
                    if (trackOwnership) {
                        const owned = new Set([
                            ...this.ownedProfileClaims(profile.data()),
                            ...trackClaimFields
                        ]);
                        for (const key of releaseClaimFields) {
                            owned.delete(key);
                        }
                        data[PROFILE_CLAIM_FIELDS] = owned.size
                            ? [...owned]
                            : FieldValue.delete();
                    }
                    transaction.set(
                        ref,
                        data,
                        this.profileWriteOptions(data, replaceFields)
                    );
                }
            );
            firestoreData(result);
        });
    }

    private removeProfileField(uid: string, field: string, shared: boolean) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }
            if (typeof field !== 'string') {
                throw new FirebaseEdgeError({
                    code: 'profiles/invalid-profile',
                    message: 'Supply one custom field name to remove.'
                });
            }
            this.customProfileFields(
                { [field]: null },
                shared ? 'claimFields' : 'fields'
            );
            const patch = { [field]: FieldValue.delete() };
            const ref = this.firestore.doc(
                `${this.usersCollection}/${encodeURIComponent(uid)}`
            );
            prepareWrite(ref, 'set', patch, { merge: true });
            const user = await this.getAuthUser(uid);
            const claims = this.prepareProfileClaims(user, {}, false);
            if (shared) {
                delete claims[field];
                const { error } = buildCustomClaimsRequest(claims);
                if (error) {
                    throw error;
                }
            }

            const result = await this.writeProfile(uid, patch, {
                replaceFields: true,
                trackClaimFields: shared ? [field] : [],
                skipMissing: true
            });
            firestoreData(result);
            if (!shared) {
                return { uid, field };
            }

            const { error } = await this.adminAuth.setCustomUserClaims(
                uid,
                claims
            );
            if (error) {
                throw error;
            }
            const releaseResult = await this.writeProfile(
                uid,
                {},
                {
                    replaceFields: true,
                    releaseClaimFields: [field],
                    timestamps: false,
                    skipMissing: true
                }
            );
            firestoreData(releaseResult);
            return { uid, field };
        });
    }

    private async clearProfileClaims(uid: string, owned: readonly string[]) {
        if (!owned.length) {
            return;
        }

        const user = await this.getAuthUser(uid);
        const claims = this.prepareProfileClaims(user, {}, false);
        for (const key of owned) {
            delete claims[key];
        }

        const { error } = await this.adminAuth.setCustomUserClaims(uid, claims);
        if (error) {
            throw error;
        }
    }

    private deleteStoredPhoto(path: string) {
        return firestoreResult(async () => {
            if (!this.storage) {
                return;
            }

            const { error: metadataError, data: metadata } =
                await this.storage.getMetadata(path);
            if (metadataError?.code === 'storage/object-not-found') {
                return;
            }
            if (metadataError) {
                throw metadataError;
            }

            const { error } = await this.storage.delete(path, {
                ifGenerationMatch: metadata.generation
            });
            if (error?.code === 'storage/object-not-found') {
                return;
            }
            if (error) {
                throw error;
            }
        });
    }

    /** Release username reservations and clear the profile and Auth claim. */
    private removeUsername(
        uid: string,
        saveClaims = this.saveUsernameToClaims,
        authUser?: UserInfo | null
    ) {
        return firestoreResult(async () => {
            const uidError = validateUserUid(uid);
            if (uidError) {
                throw uidError;
            }

            let customClaims: Record<string, unknown> = {};
            // Null is used only after deletion has confirmed the Auth account is missing.
            if (authUser !== null) {
                const user = authUser ?? (await this.getAuthUser(uid));
                customClaims = createUserRecord(user).customClaims ?? {};
            }

            const { username: removedClaim, ...claims } = customClaims;
            const ownerRef = this.firestore.doc(
                `${this.usernamesCollection}/uid:${encodeURIComponent(uid)}`
            );
            const userRef = this.firestore.doc(
                `${this.usersCollection}/${encodeURIComponent(uid)}`
            );
            const result = await this.firestore.runTransaction(
                async (transaction) => {
                    const ownerResult = await transaction.get(ownerRef);
                    const owner = firestoreData(ownerResult);
                    const profileResult = await transaction.get(userRef);
                    const profile = firestoreData(profileResult);
                    const names = new Set([
                        owner.data()?.username,
                        profile.data()?.username
                    ]);
                    const reservations = [];
                    for (const name of names) {
                        if (typeof name !== 'string') {
                            continue;
                        }
                        const normalized = this.normalizeUsername(name);
                        const ref = this.firestore.doc(
                            `${this.usernamesCollection}/${normalized}`
                        );
                        const nameResult = await transaction.get(ref);
                        const snapshot = firestoreData(nameResult);
                        if (snapshot.data()?.uid === uid) {
                            reservations.push(ref);
                        }
                    }
                    for (const ref of reservations) {
                        transaction.delete(ref);
                    }
                    transaction.delete(ownerRef);
                    transaction.set(
                        userRef,
                        {
                            username: null,
                            ...this.profileTimestampFields(profile.data())
                        },
                        { merge: true }
                    );
                    return { uid, username: null };
                }
            );
            const data = firestoreData(result);
            if (!saveClaims) {
                return data;
            }

            const { error: claimsError } =
                await this.adminAuth.setCustomUserClaims(uid, claims);
            if (claimsError) {
                throw claimsError;
            }

            return data;
        });
    }

    /** Atomically claim a name and release the user's previous reservation. */
    private updateUsername(
        uid: string,
        username: string,
        saveClaims = this.saveUsernameToClaims,
        authUser?: UserInfo
    ) {
        return firestoreResult(async () => {
            const error = validateUserUid(uid);
            if (error) {
                throw error;
            }

            const normalized = this.normalizeUsername(username);
            const ownerRef = this.firestore.doc(
                `${this.usernamesCollection}/uid:${encodeURIComponent(uid)}`
            );
            const nameRef = this.firestore.doc(
                `${this.usernamesCollection}/${normalized}`
            );
            const userRef = this.firestore.doc(
                `${this.usersCollection}/${encodeURIComponent(uid)}`
            );

            const user = authUser ?? (await this.getAuthUser(uid));
            const claims = this.prepareProfileClaims(
                user,
                { username: normalized },
                saveClaims
            );

            const result = await this.firestore.runTransaction(
                async (transaction) => {
                    const ownerResult = await transaction.get(ownerRef);
                    const owner = firestoreData(ownerResult);
                    const nameResult = await transaction.get(nameRef);
                    const name = firestoreData(nameResult);
                    if (name.exists && name.data()?.uid !== uid) {
                        throw new FirebaseEdgeError({
                            code: 'profiles/username-taken',
                            message: 'This username is already taken.'
                        });
                    }

                    let profileData: Record<string, unknown> | undefined;
                    if (this.profileTimestamps) {
                        const profileResult = await transaction.get(userRef);
                        const profile = firestoreData(profileResult);
                        profileData = profile.data();
                    }

                    const previous = owner.data()?.username;
                    if (
                        typeof previous === 'string' &&
                        previous !== normalized
                    ) {
                        const previousRef = this.firestore.doc(
                            `${this.usernamesCollection}/${this.normalizeUsername(previous)}`
                        );
                        const previousResult =
                            await transaction.get(previousRef);
                        const previousName = firestoreData(previousResult);
                        if (previousName.data()?.uid === uid) {
                            transaction.delete(previousRef);
                        }
                    }

                    transaction.set(nameRef, { uid });
                    transaction.set(ownerRef, { username: normalized });
                    transaction.set(
                        userRef,
                        {
                            username: normalized,
                            ...this.profileTimestampFields(profileData)
                        },
                        { merge: true }
                    );
                    return { uid, username: normalized };
                }
            );
            const data = firestoreData(result);
            if (!saveClaims) {
                return data;
            }

            const { error: claimsError } =
                await this.adminAuth.setCustomUserClaims(uid, claims);
            if (claimsError) {
                throw claimsError;
            }

            return data;
        });
    }
}

/** Awaitable, immutable profile update; awaiting the same builder commits only once. */
export class ProfileSetBuilder<
    Fields extends object = Record<string, unknown>,
    ClaimFields extends object = Record<string, unknown>
> implements PromiseLike<FirestoreResult<ProfileSetResult<Fields, ClaimFields>>>
{
    private result?: Promise<
        FirestoreResult<ProfileSetResult<Fields, ClaimFields>>
    >;

    constructor(
        private readonly commit: (
            updates: ProfileSetInput
        ) => Promise<FirestoreResult<ProfileSetResult<Fields, ClaimFields>>>,
        private readonly updates: ProfileSetInput,
        private readonly capture: (
            value: unknown,
            group: 'fields' | 'claimFields'
        ) => Record<string, unknown>,
        private readonly failure?: Error
    ) {}

    fields(
        values: ProfileFieldValues<Fields>
    ): ProfileSetBuilder<Fields, ClaimFields> {
        return this.extend('fields', values);
    }

    claimFields(
        values: ProfileFieldValues<ClaimFields>
    ): ProfileSetBuilder<Fields, ClaimFields> {
        return this.extend('claimFields', values);
    }

    private extend(group: 'fields' | 'claimFields', values: unknown) {
        let updates = this.updates;
        let failure = this.failure;
        if (!failure) {
            try {
                const fields = this.capture(values, group);
                updates = {
                    ...updates,
                    [group]: { ...updates[group], ...fields }
                };
            } catch (cause) {
                failure = ensureError(cause);
            }
        }
        return new ProfileSetBuilder<Fields, ClaimFields>(
            this.commit,
            updates,
            this.capture,
            failure
        );
    }

    private execute() {
        if (this.result) {
            return this.result;
        }
        this.result = this.failure
            ? firestoreResult<ProfileSetResult<Fields, ClaimFields>>(
                  async () => {
                      throw this.failure;
                  }
              )
            : this.commit(this.updates);
        return this.result;
    }

    then<
        TResult1 = FirestoreResult<ProfileSetResult<Fields, ClaimFields>>,
        TResult2 = never
    >(
        onfulfilled?:
            | ((
                  value: FirestoreResult<ProfileSetResult<Fields, ClaimFields>>
              ) => TResult1 | PromiseLike<TResult1>)
            | null,
        onrejected?:
            | ((reason: unknown) => TResult2 | PromiseLike<TResult2>)
            | null
    ): Promise<TResult1 | TResult2> {
        return this.execute().then(onfulfilled, onrejected);
    }
}

/** Immutable page-number pagination over the existing Identity query builder. */
export class ProfilesQuery<
    ClaimFields extends object = Record<string, unknown>
> {
    constructor(
        private readonly query: IdentityQuery<ProfileAuthClaims<ClaimFields>>,
        private readonly pageSize = 10,
        private readonly pageNumber = 1
    ) {
        if (!Number.isSafeInteger(pageSize) || pageSize < 1 || pageSize > 500) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-query',
                message: 'perPage must be an integer between 1 and 500.'
            });
        }
        if (!Number.isSafeInteger(pageNumber) || pageNumber < 1) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-query',
                message: 'page must be a positive safe integer, starting at 1.'
            });
        }
        if (!Number.isSafeInteger((pageNumber - 1) * pageSize)) {
            throw new FirebaseEdgeError({
                code: 'profiles/invalid-query',
                message:
                    'The requested page offset exceeds the safe integer range.'
            });
        }
    }

    where(field: IdentityNativeFilterField, operator: '==', value: string) {
        if (
            !['uid', 'email', 'phoneNumber'].includes(field) ||
            operator !== '=='
        ) {
            throw new FirebaseEdgeError({
                code: 'auth/invalid-argument',
                message:
                    'Paginated profile queries support only == filters on uid, email, or phoneNumber.'
            });
        }

        const query = this.query.where(field, operator, value);
        return new ProfilesQuery<ClaimFields>(
            query as IdentityQuery<ProfileAuthClaims<ClaimFields>>,
            this.pageSize,
            this.pageNumber
        );
    }

    orderBy(field: IdentityOrderField, direction: IdentityDirection = 'asc') {
        const query = this.query.orderBy(field, direction);
        return new ProfilesQuery<ClaimFields>(
            query as IdentityQuery<ProfileAuthClaims<ClaimFields>>,
            this.pageSize,
            this.pageNumber
        );
    }

    perPage(value: number): ProfilesQuery<ClaimFields> {
        return new ProfilesQuery<ClaimFields>(
            this.query,
            value,
            this.pageNumber
        );
    }

    page(value: number): ProfilesQuery<ClaimFields> {
        return new ProfilesQuery<ClaimFields>(this.query, this.pageSize, value);
    }

    /** Count matching Auth users independently of perPage and page. */
    count() {
        return this.query.count();
    }

    get() {
        const offset = (this.pageNumber - 1) * this.pageSize;
        return this.query.offset(offset).limit(this.pageSize).get();
    }
}
