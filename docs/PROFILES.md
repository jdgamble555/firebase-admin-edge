# Profiles

`Profiles` manages Firestore profiles, unique usernames, configured roles, and
Auth profile fields. Access it through `server.profiles`. Every async operation
returns `{ error, data }`. These are server-side APIs: authenticate and authorize
the caller before supplying a UID.

Use `profiles.usernames.isAvailable(username)` and `profiles.roles.getAll()` for
collection-wide operations. Bind user operations with `const profile =
profiles.byUid(uid)`; each operation validates its inputs when called.

| Group                           | Operations                                                                                                                                      |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `profiles`                      | `orderBy(field, direction?)`, `perPage(size)`, `page(number)`, `get()`                                                                          |
| `profiles.usernames`            | `isAvailable(username, options?)`                                                                                                               |
| `profiles.roles`                | `getAll()`                                                                                                                                      |
| `profiles.roles.bySlug(slug)`   | `set({ name, description })`, `get()`, `delete()`                                                                                               |
| `profiles.byUid(uid)`           | `get(options?)`, `set(builtins?, options?)`, `removeField(name)`, `removeClaimField(name)`, `delete(options?)`                                  |
| `profiles.byUsername(username)` | `get(options?)`                                                                                                                                 |
| `profile.username`              | `set(username)`, `remove()`                                                                                                                     |
| `profile.photo`                 | `update(url, options?)`, `remove(options?)`, `createUploadUrl(options?)`, `createResumableUploadUrl(options)`, `completeUpload(path, options?)` |
| `profile.role`                  | `set(slug)`, `remove()`                                                                                                                         |
| `profile.displayName`           | `set(displayName)`, `remove()`                                                                                                                  |

The former flat methods have moved to these groups; update callers to the names
above.

## Configuration

Pass `usernamesCollection` and `usersCollection` to `createFirebaseEdgeServer`:

```ts
const server = createFirebaseEdgeServer({
    serviceAccount,
    firebaseConfig,
    cookies,
    redirectUri: 'https://example.com/auth/callback',
    usernamesCollection: 'usernames',
    usersCollection: 'users',
    rolesCollection: 'roles',
    profileTimestamps: true,
    profilePhotosPath: 'profile-photos',
    profilePhotoMaxBytes: 8 * 1024 * 1024
});
```

The default paths are `usernames`, `users`, and `roles`. These collections must
all use different paths. Both top-level collections and fixed subcollection paths
are supported. All users sharing a path share a username
namespace. Use separate paths for separate tenant namespaces.

You can also construct the class with an existing Firestore instance:

```ts
import { Profiles } from 'firebase-admin-edge';

const profiles = new Profiles({
    firestore: server.firestore,
    adminAuth: server.adminAuth,
    usernamesCollection: 'usernames',
    usersCollection: 'users'
});
```

### Automatic timestamps

`profileTimestamps` defaults to `true`. Every profile mutation maintains Firestore
`createdAt` and `updatedAt` fields using server timestamps. This includes profile
`set`, username and role assignment or removal, display name changes, photo
updates and removal, and completed photo uploads.

The first tracked write sets both fields. Later writes preserve an existing
`createdAt` and refresh `updatedAt`, even when the assigned value is unchanged.
A legacy profile missing `createdAt` receives it on its first tracked mutation;
this records that write's time, not the original Auth account creation time.

Profile writes use a Firestore transaction to read the existing document and
preserve `createdAt` during concurrent updates. Username mutations include the
timestamps in the same transaction as their reservations. This adds a profile
read to timestamped writes. Auth updates, custom claims, and Storage cleanup
remain separate operations with the failure behavior described below.

To disable automatic timestamps:

```ts
const server = createFirebaseEdgeServer({
    serviceAccount,
    firebaseConfig,
    cookies,
    redirectUri: 'https://example.com/auth/callback',
    profileTimestamps: false
});
```

When disabled, profile mutations neither add nor change timestamps; existing
values remain stored. Reads and upload URL creation never update timestamps.
Username reservation documents, role definitions, and Auth custom claims do not
receive these fields. Deleting a profile removes its timestamps with the document.

For standalone `Profiles`, set the `profileTimestamps` option:

```ts
const profiles = new Profiles({
    firestore: server.firestore,
    adminAuth: server.adminAuth,
    usernamesCollection: 'usernames',
    usersCollection: 'users',
    storage: server.storage,
    profilePhotosPath: 'profile-photos',
    profilePhotoMaxBytes: 8 * 1024 * 1024,
    saveUsernameToClaims: true,
    rolesCollection: 'roles',
    saveRoleToClaims: true,
    profileTimestamps: false
});
```

Mutation results keep their existing shapes. Read the profile to obtain committed
Firestore `Timestamp` values, which support `toDate()` and `toMillis()`:

<!-- prettier-ignore -->
```ts
const { error: writeError } = await server
    .profiles
    .byUid(user.uid)
    .displayName
    .set('Alice');
if (writeError) {
    throw writeError;
}

const { error, data: profile } = await server.profiles.byUid(user.uid).get();
if (error) {
    throw error;
}
console.log(profile?.createdAt, profile?.updatedAt);
```

The managed `set()` API rejects caller-supplied timestamp fields, including in
`fields` or `claimFields`. Direct Firestore writes are outside automatic timestamp
management.

### Optional standalone types

Server creation needs no profile schema declarations or type parameters. Plain
`server.profiles` calls accept custom field objects directly.

If you construct `Profiles` separately, its optional type parameters can constrain
custom document fields and shared fields:

```ts
const profiles = new Profiles<{ bio: string }, { plan: 'free' | 'pro' }>({
    firestore: server.firestore,
    adminAuth: server.adminAuth
});
```

These provide compile-time checks on `.fields()`, `.claimFields()`, single-field
removal names, reads, and listings. They do not validate stored data at runtime.
Both schemas default to `Record<string, unknown>` when omitted.

## Profile listings

Use Identity's `where` filters on Auth fields. Equality filters on `uid`, `email`,
and `phoneNumber` support sorting and page-number pagination. Apply the filter
before or after pagination and sorting; only one `where` clause is supported.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .where('email', '==', 'alice@example.com')
    .orderBy('email')
    .perPage(5)
    .page(1)
    .get();
if (error) {
    throw error;
}
console.log(data.users);
```

`in` filters accept 1–100 identifiers for `uid`, `email`, `phoneNumber`, or
`initialEmail`; `provider` accepts `{ providerId, providerUid }` pairs. Equality
on `initialEmail` also uses an exact lookup. These lookups expose `get()` without
sorting or pagination and return all matching users in one request.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .where('uid', 'in', ['alice', 'bob'])
    .get();
if (error) {
    throw error;
}
console.log(data.users);
```

Use `or` to combine exact alternatives across those fields, including provider
pairs. Like Identity, OR lookups allow up to 100 identifiers total and support
only further `or` clauses and `get()`.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .or('email', '==', 'alice@example.com')
    .or('uid', 'in', ['bob', 'carol'])
    .get();
if (error) {
    throw error;
}
console.log(data.users);
```

Filters use Identity's validation and `auth/invalid-argument` errors. Custom
profile fields, username, role, and custom claims cannot be filtered this way.

Listing uses the existing `IdentityQuery` builder with the shared Auth client.
It makes one account-data request per `get()` and performs no Firestore reads or
joins. It includes Auth accounts even when they have no Firestore profile.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .orderBy('displayName', 'asc')
    .perPage(5)
    .page(2)
    .get();
if (error) {
    throw error;
}
console.log(data.users); // Up to five users, starting at offset 5.
```

Pages start at **1**, with **10 users per page** by default. The page offset is
`(page - 1) * perPage`. Omit sorting for UID-ascending order:

```ts
const { error, data } = await server.profiles.get();
if (error) {
    throw error;
}
console.log(data.users); // First ten Auth users.
```

Use a custom size or start at another page without specifying a sort:

```ts
const { error, data } = await server.profiles.perPage(5).get();
if (error) {
    throw error;
}
console.log(data.users); // First five Auth users.
```

```ts
const { error, data } = await server.profiles.page(2).get();
if (error) {
    throw error;
}
console.log(data.users); // Second page, ten users per page.
```

`orderBy` accepts Identity's `uid`, `displayName`, `email`, `createdAt`, and
`lastLoginAt` fields, with `asc` (default) or `desc`. These refer to Auth fields;
`createdAt` sorts by Auth account creation time, independently of the internal
Firestore profile timestamp. Identity does not support sorting by username, role,
or the Firestore `updatedAt` field.

`perPage` accepts integers from 1 to 500 so every page fits a single Identity
query. `page` requires a positive safe integer, and its calculated offset must
also be a safe integer. Invalid pagination arguments throw
`profiles/invalid-query` before any request. Invalid sort arguments use Identity's
`auth/invalid-argument` error. Request failures return `{ error, data: null }`.

Results retain Identity's `{ users, nextOffset, nextPageToken }` shape. Each user
is an Auth user record with fields such as `uid`, `displayName`, `photoURL`,
`email`, and `customClaims`. Read username and role from
`user.customClaims?.username` and `user.customClaims?.role`. When claim
synchronization is disabled, listing does not fetch Firestore-only values or
internal profile timestamps. An empty page returns `users: []`.

Builders are immutable. Pagination methods can be called in either order, and
repeated calls replace that setting. Changing `perPage` recomputes the offset for
the selected page:

```ts
const query = server.profiles.orderBy('email').perPage(5);
const { error, data } = await query.page(2).get();
if (error) {
    throw error;
}
console.log(data.users);
// query still represents page 1; page(2) returned a new ProfilesQuery.
```

Use `count().get()` to count all Auth users with one Identity count-only request,
including accounts without Firestore profiles:

```ts
const { error, data } = await server.profiles.count().get();
if (error) {
    throw error;
}
console.log(data.count); // Total Auth users.
```

On a listing query, `count()` preserves native filters and ignores `perPage` and
`page`, so the total covers all matches. Sorting does not affect the count. It
returns `{ error, data: { count } }`, or `{ error, data: null }` on failure, without
fetching user records or reading Firestore:

<!-- prettier-ignore -->
```ts
const query = server
    .profiles
    .orderBy('email')
    .perPage(5)
    .page(2);
const { error, data } = await query.count().get();
if (error) {
    throw error;
}
console.log(data.count); // Total Auth users across every page.
console.log(Math.ceil(data.count / 5)); // Total pages.
```

`ProfilesQuery` is exported for use with an existing Identity query:

```ts
import { ProfilesQuery } from 'firebase-admin-edge';

const query = new ProfilesQuery(server.identity.users().orderBy('email'));
const { error, data } = await query.perPage(5).page(2).get();
if (error) {
    throw error;
}
console.log(data.users);
```

Numeric pages do not follow Identity continuation tokens or scan earlier pages.
Concurrent account changes can shift offset-based pages. The continuation fields
are passed through from Identity; see the [Identity guide](IDENTITY.md#user-queries)
for their endpoint-specific meaning. Authorize listing in your server handlers.

## Profile documents

### Get a profile

```ts
const { error, data: profile } = await server.profiles.byUid(user.uid).get();
if (error) {
    throw error;
}
console.log(profile); // Stored Firestore document fields, or null when missing.
```

`get` reads the configured `usersCollection` using the same UID encoding as
profile writes. By default, it makes only the Firestore read and does not require
a matching Auth user.

Opt in to an additional Auth lookup when you need its current profile fields:

```ts
const { error, data: profile } = await server.profiles.byUid(user.uid).get({
    includeAuth: true
});
if (error) {
    throw error;
}
console.log(profile); // Firestore fields plus Auth uid, displayName, and photoURL.
```

Auth's `uid`, `displayName`, and `photoURL` override matching Firestore fields.
Cleared Auth names and photos become `null`. Other Firestore fields, such as
`username`, are preserved. The Auth lookup does not add email, provider records,
custom claims, or internal Auth fields. It does not remove fields already stored
in the Firestore document. A missing Firestore document returns an Auth-based
profile when `includeAuth` is true. Auth errors or a missing Auth user return an
error instead of partial data. The two reads are separate snapshots and do not
write or synchronize either service.

### Get a profile by username

<!-- prettier-ignore -->
```ts
const { error, data: profile } = await server
    .profiles
    .byUsername('Alice')
    .get();
if (error) {
    throw error;
}
console.log(profile); // Stored profile fields, or null when no reservation or profile exists.
```

The username uses the same validation and lowercase normalization as availability
checks and assignments. Lookup reads `<usernamesCollection>/<normalized name>`,
then uses its owner's UID to read the configured profile document. Each `get()`
resolves the reservation again, so a bound lookup follows subsequent assignments.
An invalid username returns `profiles/invalid-username`; malformed reservation
UIDs return `profiles/invalid-username-reservation`.

The same `includeAuth` option is available:

```ts
const { error, data: profile } = await server.profiles.byUsername('Alice').get({
    includeAuth: true
});
if (error) {
    throw error;
}
console.log(profile); // Stored fields plus authoritative Auth uid, displayName, and photoURL.
```

Without a reservation, the result is `null` even with `includeAuth`. With a
reservation, missing documents and Auth lookup errors behave like `byUid(uid).get()`.
Invalid options are rejected before reads. Reservation, profile, and optional Auth
reads are separate snapshots; a concurrent rename or removal can occur between
them. This method does not write data or expose a public route. Authorize access
before returning profile fields to a caller.

### Set profile fields

`set` accepts built-in `displayName`, `photoURL`, `username`, and `role` fields.
Chain `.fields()` and `.claimFields()` to add application data before awaiting the
update. For display name and photo changes, it updates Auth once, then merges the
same fields into the Firestore user document:

```ts
const { error, data } = await server.profiles.byUid(user.uid).set({
    displayName: 'Alice Smith',
    photoURL: 'https://example.com/photos/alice.jpg'
});
if (error) {
    throw error;
}
console.log(data); // { uid, displayName, photoURL }
```

Omitted or undefined fields are unchanged. Supply `null` to clear either field
in Auth and store `null` in Firestore. An empty display name is allowed; an empty
photo URL is rejected (use `null` instead). At least one value must be supplied.
Unknown keys inside `set()` are rejected; use the custom-field methods below. `username: null` and `role: null` use the same removal behavior as their
dedicated methods.

These are admin operations: authenticate and authorize the caller before passing
a UID. Other Firestore fields are preserved, and missing user documents are
created. As with photo updates, Auth and Firestore writes are separate; if the
Firestore write fails after Auth succeeds, the method returns an error. Retry the
same update to synchronize both. Existing tokens and sessions need refreshing or
reissuing to reflect changes.

#### Custom document fields and shared claims

Build one coordinated update using the fluent methods:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .set({ displayName: 'Alice', username: 'Alice', role: 'editor' })
    .fields({ bio: 'Developer', theme: 'dark' })
    .claimFields({ plan: 'pro', beta: true });
if (error) {
    throw error;
}
console.log(data); // { uid, displayName, username: 'alice', role, bio, theme, plan, beta }
```

- `set({...})` handles built-in fields with their existing normalization,
  validation, and claim synchronization settings.
- `.fields({...})` saves custom fields to the Firestore document only.
- `.claimFields({...})` saves custom fields to both the document and Auth claims,
  preserving unrelated claims. This is independent of the username and role
  synchronization settings.

There are no profile field declarations in server setup. The custom values are
stored flat: the example writes `bio`, `theme`, `plan`, and `beta` directly on the
user document. UID and username reads include them. Auth-only listings expose
`plan` and `beta` through `customClaims` without fetching document-only fields.

Omit the built-in fields when only custom data changes:

<!-- prettier-ignore -->
```ts
const { error } = await server
    .profiles
    .byUid(user.uid)
    .set()
    .fields({ bio: 'Developer' });
if (error) {
    throw error;
}
```

<!-- prettier-ignore -->
```ts
const { error } = await server
    .profiles
    .byUid(user.uid)
    .set()
    .claimFields({ plan: 'pro' });
if (error) {
    throw error;
}
```

Await the full chain to save the changes and receive `{ error, data }`:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .set({ displayName: 'Alice' })
    .fields({ bio: 'Developer' })
    .claimFields({ plan: 'pro' });

if (error) {
    throw error;
}

console.log(data.displayName);
```

`set()`, `fields()`, and `claimFields()` build the update without writing it.
The write starts when you await the chain; no `get()` or `commit()` call is needed.
Awaiting the same builder again returns its saved result without repeating writes.

`fields()` and `claimFields()` can appear in either order. Each call returns a new
builder, leaving the previous builder unchanged. Repeated calls merge values within
their group; later values replace earlier values for the same key. One key cannot
appear in both groups.

Supplied custom fields replace their whole top-level value in the document and,
for shared fields, in claims. Nested maps are replaced as a whole. Omitted fields
and claims remain unchanged. Custom `null` values are stored as `null`; use the
removal methods below to delete fields. Shared values use their JSON-serialized
representation in both stores.

Both custom-field methods require plain objects. They reject empty keys, managed
profile names (`uid`, `displayName`, `photoURL`, `username`, `role`, `createdAt`,
`updatedAt`), group names, internal metadata, and prototype-related keys. Use
`set()` for built-in fields. At least one value must be supplied across the whole
chain. The old `set({ fields: {...}, claimFields: {...} })` form is not supported.

Validation and captured-input errors return `{ error, data: null }` when the
chain is awaited. Firestore values and merged claims are validated before
mutations. Extra fields require an existing Auth user. Automatic timestamps and
`keepOldPhoto` apply to the combined update as usual; pass photo options as the
second argument to `set()`.

A combined update reuses one Auth lookup for custom claims, username and role
changes, and photo cleanup. Each separate update fetches fresh Auth state.

Writes run sequentially: username reservations, role changes, Auth name/photo and
the matching document fields, photo cleanup, then one merged claims write. They
are not atomic across services. An error stops later steps; earlier writes remain
committed. Resolve the error and build the same update again to retry. Re-awaiting
the failed builder returns its cached failure. Photo cleanup failures require the
object-path retry described under [Photos](#photos). Refresh tokens or sessions to
receive updated claims, and avoid concurrent claim/profile updates for one UID.

A later `.fields()` write only changes the document, even if the key was previously
saved through `.claimFields()`. Shared ownership remains tracked for cleanup.

### Remove a custom field

Use a field name directly:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .removeField('bio');
if (error) {
    throw error;
}
console.log(data); // { uid, field: 'bio' }
```

`removeField(name)` deletes only the document field. To delete a field from both
the document and Auth claims, use `removeClaimField(name)`:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .removeClaimField('plan');
if (error) {
    throw error;
}
console.log(data); // { uid, field: 'plan' }
```

Both methods preserve unrelated data and claims. Names refer to whole top-level
fields; a dot in a name is literal, not a nested field path. Only one custom field
name is accepted per call. Managed field restrictions match the setters. An
existing Auth user is required; repeated removal succeeds, and a missing profile
is not created. Existing documents maintain timestamps according to the configured
option.

For shared removal, document deletion commits before Auth removal. Ownership is
retained on failure so a fresh removal call or profile deletion can retry cleanup.
After Auth succeeds, ownership is released; a metadata release failure can also be
retried. Metadata-only release does not refresh `updatedAt`. Token refresh and
concurrent-claims limitations apply as with writes.

### Profile-owned claims

Fields saved through `claimFields` are recorded in the internal
`_profileClaimFields` array on the Firestore profile. Ownership is merged in the
same transaction as the document values, even with timestamps disabled. This
metadata is hidden from UID and username reads and mutation results, is never
added to Auth claims, and cannot be set or removed as a custom field. Keep it
server-managed alongside username and role fields.

Removing only the document copy retains ownership of its shared claim. `removeClaimField()` releases ownership after Auth removal succeeds. Deleting a
profile clears all remaining owned claims while preserving unrelated claims.
Ownership remains recorded until cleanup succeeds, so failed claims writes and
failed final document deletion can be retried safely.

Older shared fields written before ownership tracking have no automatic ownership
record. They remain untouched during profile deletion. Save those values again
through `claimFields` to register them, or explicitly name them in
`removeClaimField(name)` to remove a field from both stores. Corrupted
ownership metadata returns `profiles/invalid-claim-metadata`; deletion validates
it before beginning mutations.

### Delete a profile

```ts
const { error, data } = await server.profiles.byUid(user.uid).delete();
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid }
```

Deletion releases the username reservation, clears the profile's username and role
claims when their synchronization options are enabled, clears Auth display name
and photo, deletes the old managed photo, and deletes the Firestore profile
document. It also removes all tracked custom `claimFields` from Auth. The Firebase
Auth account and unrelated, untracked custom claims remain.
A missing profile document is allowed. If the Auth account has already been
deleted, deletion still releases username reservations owned by that UID, deletes
the managed photo referenced by the stored profile, and removes the profile
document. Auth updates are skipped. Other Auth lookup failures stop deletion.
Subcollections and historical uploads are not deleted.

To delete the Auth account too, pass `{ deleteAuth: true }`. The default is
`false`:

<!-- prettier-ignore -->
```ts
const { error } = await server
    .profiles
    .byUid(user.uid)
    .delete({ deleteAuth: true });
if (error) {
    throw error;
}
```

This validates the profile metadata and deletes Auth before cleanup begins. A
managed photo referenced only in Auth is saved to the profile first so cleanup
can be retried after Auth deletion. If saving that reference fails, Auth is kept. Auth
deletion failures stop cleanup. After Auth deletion, cleanup releases reservations
and removes the managed photo and profile document without updating Auth fields
or claims. If the account is already missing, Auth deletion is skipped. The same
call can be retried after a cleanup failure; the Auth account remains deleted.

The same call cleans up a profile after deleting its Auth account:

```ts
const { error } = await server.profiles.byUid(deletedUid).delete();
if (error) {
    throw error;
}
```

These steps run sequentially across services. A failure stops subsequent steps
and returns an error; earlier changes remain committed. Resolve the failure and
retry. For `profiles/photo-cleanup-failed`, delete the path in `error.context.path`
through Storage before retrying, as described under photo cleanup below.

## Usernames

`saveUsernameToClaims` defaults to `true`. Both `username.set` and
`username.remove` synchronize the Auth `username` custom claim. To keep username
changes in Firestore only, configure the server with:

```ts
const server = createFirebaseEdgeServer({
    serviceAccount,
    firebaseConfig,
    cookies,
    redirectUri: 'https://example.com/auth/callback',
    saveUsernameToClaims: false
});
```

For standalone `Profiles`, set the `saveUsernameToClaims` option:

```ts
const profiles = new Profiles({
    firestore: server.firestore,
    adminAuth: server.adminAuth,
    usernamesCollection: 'usernames',
    usersCollection: 'users',
    storage: server.storage,
    profilePhotosPath: 'profile-photos',
    profilePhotoMaxBytes: 8 * 1024 * 1024,
    saveUsernameToClaims: false
});
```

When disabled, neither method writes custom claims, so any existing `username`
claim remains unchanged. Both still require an existing Auth user and update
Firestore reservations and profile fields as usual. Claim write errors and token
refresh requirements below apply when synchronization is enabled.

### Check availability

```ts
const { error, data: available } =
    await server.profiles.usernames.isAvailable('Alice');
if (error) {
    throw error;
}
console.log(available); // true if unclaimed
```

When editing a username, pass `{ forUid: uid }` to also accept a reservation
already owned by that user:

<!-- prettier-ignore -->
```ts
const { error, data: available } = await server
    .profiles
    .usernames
    .isAvailable('Alice', { forUid: user.uid });
if (error) {
    throw error;
}
console.log(available); // true if unclaimed or already owned by this UID.
```

Without `forUid`, any existing reservation returns `false`. Another user's
reservation always returns `false`. This check does not reserve or change the
username and does not require an Auth lookup. Invalid UIDs return Auth validation
errors before reading Firestore.

Names must contain 3–30 ASCII letters, numbers, or underscores. Names are stored
in lowercase; whitespace is rejected. Invalid names return
`profiles/invalid-username`. Availability is advisory; another request can claim
the name before the update.

### Assign or change a username

<!-- prettier-ignore -->
```ts
const { error: sessionError, data: user } = await server.getUser();
if (sessionError) {
    throw sessionError;
}
if (!user) {
    throw new Error('Sign in first.');
}

const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .username
    .set('Alice');
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, username: 'alice' }
```

`username.set(username)` is an admin operation. Authenticate and authorize
the caller before supplying a UID. The UID must exist in Firebase Auth.
By default, after the Firestore transaction commits, it sets the Auth custom claim
`username` to the normalized name, preserving the user's existing custom claims.
It does not change Firebase Auth's display name.
A Firestore transaction reserves the new name and releases
the previous one. The same transaction sets the lowercase `username` field in
`<usersCollection>/<encoded UID>`, creating the user document if missing and
preserving its other fields. Ordinary Firebase UIDs are used unchanged; characters
requiring URL encoding (such as `/`) are encoded with `encodeURIComponent`.
Reassigning the same name also synchronizes the user document. Another owner's
name returns `profiles/username-taken`. Firestore failures use the usual
`{ error, data }` result convention.

When claim synchronization is enabled, merged claims are validated before the
Firestore transaction, so invalid or oversized claims leave reservations and
profile fields unchanged.
Auth claims are updated separately from the Firestore transaction. If the claim
write fails, the Firestore changes remain committed and the method returns an
error. Retry with the same username to synchronize the claim. Existing tokens
and session cookies retain their old claims until refreshed or reissued.
Avoid concurrent username or custom-claim updates for the same user: Firebase
Auth replaces the complete claims object and cannot commit atomically with Firestore.

The configured collection is reserved for this class: username documents contain
`{ uid }`, and `uid:<encoded UID>` documents contain `{ username }` for reverse
lookup. Keep these records server-managed so clients cannot bypass uniqueness.
Changing the configured path does not migrate existing reservations.

### Remove a username

```ts
const { error, data } = await server.profiles.byUid(user.uid).username.remove();
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, username: null }
```

Removal transactionally releases reservations owned by this UID, deletes its
reverse lookup record, and merges `username: null` into the configured user doc.
Other profile fields remain unchanged. The released name becomes available to
other users immediately. Reservations owned by someone else are never deleted.
Repeated removal succeeds even if no username is assigned.

By default, after the transaction commits, the method removes the `username` custom claim
while preserving other claims. Auth must contain the UID. Claim errors are
returned after the Firestore commit; retry the operation to synchronize Auth.
Existing tokens and session cookies need refreshing or reissuing. Avoid concurrent
username or custom-claim changes for the same user, as with `username.set`.

## Photos

### Update or remove a photo

These admin operations require an authorized caller and an existing Firebase Auth
user. They use the configured `usersCollection` (default: `users`) and preserve
other document fields.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .photo
    .update('https://example.com/photos/alice.jpg');
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, photoURL: 'https://example.com/photos/alice.jpg' }
```

```ts
const { error, data } = await server.profiles.byUid(user.uid).photo.remove();
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, photoURL: null }
```

`photo.update` requires a non-empty valid URL. Both methods update Firebase Auth
first, then merge `photoURL` into the Firestore user document, creating it if
missing. `photo.remove` clears the Auth photo and sets Firestore's `photoURL` to
`null`, then deletes the old managed image from Storage. Photo updates also
delete old managed images by default, after both profile writes succeed.
These writes cannot share
an atomic transaction across Auth and Firestore. If the Firestore write fails,
the method returns an error and Auth remains updated. Retry the same operation to
synchronize both. Existing tokens and sessions need refreshing or reissuing to
reflect the updated Auth photo.

To retain the old stored image when replacing a photo, pass `keepOldPhoto`:

<!-- prettier-ignore -->
```ts
const { error } = await server
    .profiles
    .byUid(user.uid)
    .photo
    .update('https://example.com/photos/new.jpg', { keepOldPhoto: true });
if (error) {
    throw error;
}
```

The same option applies to `photo.remove()` and profile `set()`. To remove the
profile photo while retaining its stored object:

```ts
const { error } = await server.profiles.byUid(user.uid).photo.remove({
    keepOldPhoto: true
});
if (error) {
    throw error;
}
```

To update several profile fields while retaining the old photo:

```ts
const { error } = await server.profiles.byUid(user.uid).set(
    {
        displayName: 'Alice',
        photoURL: 'https://example.com/photos/new.jpg'
    },
    { keepOldPhoto: true }
);
if (error) {
    throw error;
}
```

Cleanup considers old URLs from both Auth and the configured Firestore user doc.
It deletes only objects in the configured Storage bucket under
`<profilePhotosPath>/<encoded UID>/`. Firebase download URLs, Google Storage
download URLs, and bucket-hosted Storage URLs are supported. External photos,
other buckets, and objects outside that user's photo directory are left intact.
Standalone Profiles instances need Storage configured for deletion.
Without Storage, photo changes skip the Auth and profile lookups used only for
photo cleanup. Profile reads needed for timestamps and claim ownership still
apply. Profile deletion reuses its initial profile read for photo cleanup.
Different URLs pointing to the same object do not trigger deletion. Already
missing objects are ignored, and deletes use generation preconditions.

Storage cleanup occurs after the Auth and Firestore writes. If cleanup fails,
the profile stays updated and the method returns `profiles/photo-cleanup-failed`
with the remaining object path in `error.context.path`. Retry deletion of that
object through Storage; repeating the profile update cannot recover a URL that
has already been replaced. Avoid concurrent photo updates for the same user,
since Auth, Firestore, and Storage cannot participate in one transaction.

### Create a photo upload URL

Set `firebaseConfig.storageBucket` in the main server config. `Profiles` shares
`server.storage` and uses that bucket. The optional main config field
`profilePhotosPath` defaults to `profile-photos`. Upload paths are
`<profilePhotosPath>/<encoded UID>/<unique ID>`. Nested prefixes such as
`apps/main/profile-photos` are supported; use paths without leading or trailing
slashes, empty segments, or dot segments. Changing the prefix does not move
existing photos.

For standalone construction, set the `storage` option:

```ts
const profiles = new Profiles({
    firestore: server.firestore,
    adminAuth: server.adminAuth,
    usernamesCollection: 'usernames',
    usersCollection: 'users',
    storage: server.storage,
    profilePhotosPath: 'profile-photos'
});
```

After authenticating and authorizing the caller, create a URL for their UID:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .photo
    .createUploadUrl({
        contentType: 'image/png',
        expiresInSeconds: 900
    });
if (error) {
    throw error;
}

const response = await fetch(data.uploadUrl, {
    method: 'PUT',
    headers: data.headers,
    body: photoFile
});
if (!response.ok) {
    throw new Error('Photo upload failed.');
}
console.log(data.path); // profile-photos/<encoded UID>/<unique ID>
```

Options are optional: the defaults are `image/jpeg` and 900 seconds. Supported
content types are JPEG, PNG, WebP, GIF, and AVIF. The underlying Storage signer
validates expiration (1–604800 seconds) and bucket configuration. The uploader
must send the exact returned Content-Type. Browser uploads need bucket CORS
configured to allow the app's origin, PUT, and Content-Type.

Each call creates a unique object path. The URL grants permission to upload to
that object until expiration; it is not a permanent photo download URL. This
method does not write Auth or Firestore. After a successful upload, call `photo.completeUpload(path)` to validate and
publish the image.
A content-type header does not validate the uploaded image's contents.

#### Upload size limit

`profilePhotoMaxBytes` is optional in the main config. Omit it for the default
8 MiB (8,388,608 bytes), supply a positive safe integer for a custom byte limit,
or set it to `null` for no application-imposed size limit:

```ts
const server = createFirebaseEdgeServer({
    serviceAccount,
    firebaseConfig,
    cookies,
    redirectUri: 'https://example.com/auth/callback',
    profilePhotoMaxBytes: null
});
```

For standalone `Profiles`, set `profilePhotoMaxBytes` to the byte limit or `null`.

The upload result includes `maxBytes` and `headers`. Always send `data.headers`
with the PUT request. Limited uploads sign `x-goog-content-length-range` so Cloud
Storage rejects oversized uploads; omitting or changing that header invalidates
the signature. Include that header in your bucket's allowed CORS headers as well.
With `null`, the size-range header is omitted. Cloud Storage's service limits
still apply. You can also compare `photoFile.size` to `data.maxBytes` before
uploading to show an immediate error to the user.

### Create a resumable photo upload URL

`photo.createResumableUploadUrl(options)` calls the shared Storage instance's
`createResumableUpload` method and returns a session URI as `uploadUrl`. It uses
the same bucket, `profilePhotosPath`, supported image types, and
`profilePhotoMaxBytes` configuration as signed photo uploads.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .photo
    .createResumableUploadUrl({
        size: photoFile.size,
        contentType: 'image/png',
        origin: requestUrl.origin
    });
if (error) {
    throw error;
}

// The browser can upload in one request or use the resumable chunk protocol.
const response = await fetch(data.uploadUrl, {
    method: 'PUT',
    headers: {
        'Content-Type': data.contentType,
        'Content-Range': `bytes 0-${data.size - 1}/${data.size}`
    },
    body: photoFile
});
if (!response.ok) {
    throw new Error('Photo upload failed.');
}
```

`size` is required and must be a positive safe integer. The method rejects a
size above the configured cap before creating the session; `null` disables that
cap. It forwards the declared size to Storage as the session's expected upload
length. Unlike the signed PUT method, it does not use a signed size-range header.
The optional `origin` is forwarded to Storage for browser CORS; it is not inferred
from the app URL. Content type defaults to `image/jpeg`.

The result contains `{ uploadUrl, path, contentType, size, maxBytes }`.
The session URI authorizes uploads: give it only to the authorized caller.
There is no `expiresInSeconds` option for this method; Storage controls session
lifetime. For interrupted uploads, use the resumable protocol or the existing
`storage.getUploadStatus` and `storage.uploadChunk` methods, resuming from the
confirmed offset. Non-final chunks must be multiples of 256 KiB.

Creating a session does not change Auth or Firestore. After upload completion,
call `photo.completeUpload(path)` to validate and publish the image.

### Complete a photo upload

After either upload flow finishes, pass its returned object path:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .photo
    .completeUpload(upload.path);
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, photoURL: '<Firebase download URL>' }
```

Completion accepts the same `ProfilePhotoUpdateOptions` as photo updates. By
default, it deletes old managed photos after publishing the new URL. To retain
the old stored photos:

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .photo
    .completeUpload(upload.path, { keepOldPhoto: true });
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, photoURL: '<Firebase download URL>' }
```

`keepOldPhoto` must be a boolean when supplied. Invalid options return
`profiles/invalid-photo-options` before any Storage reads or mutations.

Completion requires a path under the user's configured photo directory in the
configured Storage bucket. It checks stored size against `profilePhotoMaxBytes`
(`null` disables the cap), validates the supported content type, and reads a small,
generation-pinned byte range to check the image signature. This is a signature
check, not full image decoding or malware scanning. Invalid uploads remain stored
but are not published to the profile.

The method preserves custom object metadata, creates or reuses a Firebase download
token with generation preconditions, and obtains the Firebase download URL through
Storage's existing API. Anyone possessing that token URL can download the image.
It then calls `photo.update`, updating Auth and Firestore and deleting old managed
photos by default. Missing uploads, validation failures, Storage failures, and
profile update failures return `{ error, data }`. Token creation and profile
updates are separate operations; failures can leave an uploaded object with a
download token before its URL is published. The existing photo cleanup behavior
and cross-service limitations apply.

All profile methods are server-side APIs. Authorize the caller's access to the UID
before exposing profile reads or mutations in your routes.

## Roles

### List available roles

```ts
const { error, data: roles } = await server.profiles.roles.getAll();
if (error) {
    throw error;
}
console.log(roles); // [{ slug: 'editor', name: 'Editor', description: 'Edit content' }]
```

Reads every document in `rolesCollection` and returns its document ID as `slug`
with its `name` and `description`. An empty collection returns `[]`. Malformed
metadata returns `profiles/invalid-roles-config` without partial results.

### Manage role definitions

Create or replace a definition with
`roles.bySlug(slug).set({ name, description })`.
The slug is the document ID; only `name` and `description` are stored. The name
must be non-empty and the description must be a string (an empty string is valid).
Invalid slugs return `profiles/invalid-role`; invalid metadata returns
`profiles/invalid-roles-config` before writing.

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .roles
    .bySlug('editor')
    .set({ name: 'Editor', description: 'Edit content' });
if (error) {
    throw error;
}
console.log(data); // { slug: 'editor', name: 'Editor', description: 'Edit content' }

const { error: readError, data: role } = await server
    .profiles
    .roles
    .bySlug('editor')
    .get();
if (readError) {
    throw readError;
}
console.log(role); // The role definition, or null when missing.

const { error: deleteError } = await server
    .profiles
    .roles
    .bySlug('editor')
    .delete();
if (deleteError) {
    throw deleteError;
}
```

`roles.bySlug(slug).get()` validates stored metadata like `getAll()`.
`roles.bySlug(slug).delete()` succeeds even when the definition is missing and
returns `undefined` data. Deleting a definition leaves existing profile roles and
Auth claims unchanged. All three methods use the configured `rolesCollection`.

### Set a role

`rolesCollection` selects the Firestore collection that stores available roles.
It defaults to `roles` and supports fixed subcollection paths such as
`apps/main/roles`. Standalone `Profiles` accepts the `rolesCollection` constructor
option. Each role is a document whose ID is the role key, such as `roles/admin`
or `roles/editor`, with `name` and `description` fields:

<!-- prettier-ignore -->
```ts
const { error: roleError } = await server
    .profiles
    .roles
    .bySlug('editor')
    .set({ name: 'Editor', description: 'Edit content' });
if (roleError) {
    throw roleError;
}

const { error, data } = await server
    .profiles
    .byUid('user-uid')
    .role
    .set('editor');
if (error) {
    throw error;
}
console.log(data); // { uid: 'user-uid', role: 'editor' }
```

`role.set(slug)` requires an existing Auth user and a matching document in the
configured roles collection. Each role has a non-empty `name` and a string
`description` (which may be empty). Malformed role metadata returns
`profiles/invalid-roles-config`; invalid IDs or missing role documents return
`profiles/invalid-role`. Role IDs cannot contain slashes, surrounding whitespace,
or be `.` or `..`. The profile and Auth claim store the role ID, such as `admin`,
rather than its metadata. Role assignments no longer read an admin configuration
document.

The method merges `role` into the configured user profile and, by default, sets
the Auth `role` custom claim, preserving other profile fields and claims.
`saveRoleToClaims` defaults to `true` and is independent of `saveUsernameToClaims`.
To save role assignments in Firestore only:

<!-- prettier-ignore -->
```ts
const server = createFirebaseEdgeServer({
    serviceAccount,
    firebaseConfig,
    cookies,
    redirectUri: 'https://example.com/auth/callback',
    saveRoleToClaims: false
});

const { error, data } = await server
    .profiles
    .byUid('user-uid')
    .role
    .set('editor');
if (error) {
    throw error;
}
```

Standalone `Profiles` accepts the `saveRoleToClaims` option. When disabled, role documents and Auth users are still
validated, but no custom claims are written; an existing role claim remains
unchanged.

When claim synchronization is enabled, merged claims are validated before writing
the profile; invalid or oversized claims leave the profile unchanged.
Existing tokens must be refreshed to
receive the new claim. Firestore is written before Auth claims;
if the claims write fails, the profile may already contain the new role. Fix the
failure and retry to synchronize both stores.

Call this method only from an authorized server handler. Restrict writes to the
roles collection and profile role fields to trusted administrators.

### Remove a role

```ts
const { error, data } = await server.profiles.byUid(user.uid).role.remove();
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, role: null }
```

Requires an existing Auth user, merges `role: null` into the profile, and removes
the Auth `role` claim while preserving other claims. It succeeds when no role is
assigned and does not require a role definition. With `saveRoleToClaims: false`,
existing claims remain unchanged. Firestore commits before claims, so claim
failures require a retry, just as with role assignment.

## Display names

### Set a display name

`displayName.set` updates the user's name in Firebase Auth and the configured
Firestore `usersCollection` (default: `users`):

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .displayName
    .set('Alice Smith');
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, displayName: 'Alice Smith' }
```

### Remove a display name

<!-- prettier-ignore -->
```ts
const { error, data } = await server
    .profiles
    .byUid(user.uid)
    .displayName
    .remove();
if (error) {
    throw error;
}
console.log(data); // { uid: user.uid, displayName: null }
```

Both methods update Auth first, then merge the field into Firestore, preserving
other fields. Missing profile documents are created. Removal clears the Auth
name and stores `null` in Firestore. An empty string is a valid display name.
Validation and cross-service error behavior match profile `set()`.
