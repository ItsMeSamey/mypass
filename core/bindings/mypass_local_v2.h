#ifndef MYPASS_LOCAL_V2_H
#define MYPASS_LOCAL_V2_H
#include <stddef.h>
#include <stdint.h>

#define MYPASS_LOCAL_ABI_MAJOR 2
#define MYPASS_LOCAL_HEADER_BYTES 59u
#define MYPASS_LOCAL_FILE_FRAME 1572864u
#define MYPASS_LOCAL_MAX_REQUEST 524288u
#define MYPASS_LOCAL_PASSKEY 0
#if defined(__linux__) && !defined(__ANDROID__)
#define MYPASS_LOCAL_SSH 1
#else
#define MYPASS_LOCAL_SSH 0
#endif
#define MYPASS_LOCAL_TOTP 1
#define MYPASS_LOCAL_SYNC 0
enum mypass_local_op {
    MYPASS_CREATE = 1, MYPASS_UNLOCK, MYPASS_LIVE, MYPASS_TRASH,
    MYPASS_READ_LOCAL, MYPASS_INSERT, MYPASS_REPLACE, MYPASS_DELETE,
    MYPASS_RESTORE, MYPASS_RECONCILE, MYPASS_BACKUP,
    MYPASS_PREVIEW_LIVE = 13, MYPASS_PREVIEW_TRASH,
    MYPASS_TOTP_CODE, MYPASS_INSERT_TOTP, MYPASS_REPLACE_TOTP,
    MYPASS_PREVIEW_TOTP_LIVE, MYPASS_PREVIEW_TOTP_TRASH,
    /* Linux centeral builds only. Unlock with account (64 lowercase hex),
       creation receipt (16 raw bytes), password (1..1024 bytes).
       Exchange repeats the account and returns OK or COMMITTED after a merge. */
    MYPASS_UNLOCK_LINKED, MYPASS_EXCHANGE,
    MYPASS_SUPPLEMENTAL_FIELD, MYPASS_SUPPLEMENTAL_EDIT_PREVIEW,
    MYPASS_INSERT_SUPPLEMENTAL, MYPASS_REPLACE_SUPPLEMENTAL,
    MYPASS_PORTABLE_PREVIEW=26, MYPASS_PORTABLE_FIELD=27, MYPASS_EXCHANGE_PORTABLE=28,
    MYPASS_PREVIEW_PORTABLE_LIVE=29, MYPASS_PREVIEW_PORTABLE_TRASH=30, MYPASS_PORTABLE_TOTP=31,
    MYPASS_DESKTOP_PASSKEY_DISCOVER=32, MYPASS_DESKTOP_PASSKEY_ASSERT=33,
    MYPASS_DESKTOP_FILL_DISCOVER=34, MYPASS_DESKTOP_FILL_SELECTED=35,
    MYPASS_PORTABLE_EDIT_PREPARE=36, MYPASS_PORTABLE_EDIT_COMMIT=37, MYPASS_PORTABLE_UNDO=38,
    MYPASS_ATTACHMENTS=39, MYPASS_ATTACH=40, MYPASS_READ_ATTACHMENT=41, MYPASS_ARCHIVE=42, MYPASS_DUPLICATES=43, MYPASS_TRASH_BATCH=44, MYPASS_CLEAN_DUPLICATES=45, MYPASS_LOGIN_NOTES=46,
    MYPASS_DESKTOP_PASSKEY_CREATE=47,
    MYPASS_PORTABLE_EDIT_FORM=48, MYPASS_PORTABLE_EDIT_BATCH=49,
    MYPASS_TOTP_OPTIONS=50, MYPASS_EDIT_TOTP_METADATA=51,
    /* Linux only, no durable ID. Empty identities request returns JSON rows
       with lowercase hex ref and standard base64 SSH public key blob.
       Sign takes raw ref[32], LE32 flags, LE32 length, data, then a fresh
       UTF-8 vault password (1..1024 bytes). Reply is two SSH strings
       (algorithm, signature). Ed25519 flags 0, RSA SHA-2 flags 2 or 4. */
    MYPASS_SSH_IDENTITIES=52, MYPASS_SSH_SIGN=53,
    /* Linux desktop-only boot-capability operations: unlock takes exact
       creation receipt16 + derived material48 (or 160 with bound account).
       Active export returns only 48/160 derived bytes, never a password. */
    MYPASS_UNLOCK_BOOT=54, MYPASS_BOOT_MATERIAL=55,
    /* Popup-only Linux actor metadata: owner token16 + LE32 page offset. */
    MYPASS_BROWSER_LIST=56
};
enum mypass_local_status {
    MYPASS_OK = 0, MYPASS_PENDING = 1, MYPASS_COMMITTED = 2,
    MYPASS_INVALID = -1, MYPASS_AUTHENTICATION = -2, MYPASS_UNAVAILABLE = -3,
    MYPASS_IO = -4, MYPASS_TOO_LARGE = -5, MYPASS_CONFLICT = -6,
    MYPASS_UNCERTAIN = -7, MYPASS_RANDOM = -8, MYPASS_LOCKED = -9,
    MYPASS_MISSING = -10, MYPASS_CLOCK = -11, MYPASS_RESOURCE = -12,
    MYPASS_CANCELED = -13, MYPASS_BUSY = -14, MYPASS_CLOSED = -15,
    MYPASS_TOO_LATE = -16, MYPASS_STALE_ITEM = -17, MYPASS_IMPORT_CONFLICT = -18
};

#ifdef __cplusplus
extern "C" {
#endif
#if defined(__linux__) && !defined(__ANDROID__)
int32_t mypass_desktop_command(int32_t argc,const char *const *argv);
#endif

/* 0 succeeds, 1 means pending, negative values are errors.
 * IDs are opaque spans of exactly 16 bytes. All spans are borrowed only
 * for the call, non-null and disjoint. Outputs require writable memory.
 * Consume outputs only on success. Caller owns and wipes its buffers.
 * Request header (59 bytes, no padding): LE u16 major 2, admission ID16,
 * expected session16, LE u64 deadline ms, opcode u8, durable operation ID16,
 * then payload. The operation ID must be nonzero and distinct from admission
 * for opcodes 1, 6, 7, 8, 9, 16, 17, 24, 25, 37, 38, 40, 42, 44, 49 and 51; all zero otherwise.
 * Imported form (48): item/revision IDs32 and optional UTF-8 vault proof
 * (1..1024 bytes for reprompt only). Reply JSON {grant,editors:[{selector,
 * label,view}]}. Concealed values are omitted. Decode grant as base64url.
 * Batch commit (49): same IDs32, grant ID16, then a UTF-8 JSON array of
 * tagged edits. One use, 120 seconds, no intervening operations. A changed
 * item returns a committed receipt. An unchanged item returns OK, no payload.
 * Linux desktop create (47): zero durable ID, LE32 length of the UTF-8 request
 * JSON {origin,rpId,challenge,excludeCredentialIds,userHandle,username}, then
 * that JSON and the raw UTF-8 vault password (1..1024 bytes). COMMITTED
 * returns {credentialId,clientDataJSON,authenticatorData,attestationObject,
 * publicKey} as base64url strings. Do not retry an uncertain registration.
 * 45 recomputes login cleanup. Four LE32 counts: moved, restored, ambiguous, groups.
 * Atomic Trash (44) takes 1..4096 packed item/revision IDs32 and returns the first receipt.
 * Duplicate login review (43) takes no payload and returns arrays of item/revision hex IDs.
 * Archive (42) takes item/revision IDs32 and bool u8. Portable preview flags
 * add 4 for files, 8 for archive, 16 for linked TOTP, 32 for a visible password slot
 * and 64 for passkey presence on a live, unrestricted login.
 * Attachments (39..41) start with the live note item/revision IDs32.
 * 39 returns JSON [{id,name,size}]. 40 appends JSON {name,data} with
 * standard padded Base64 (1 MiB decoded maximum) and returns a receipt.
 * 41 appends the attachment item/revision IDs32 and returns raw bytes.
 * TOTP code (15): exact item and revision IDs32; payload reply only LE u64
 * step start and end Unix seconds, digit count u8, ASCII digits. The core
 * checks wall-clock step validity on copy. Check expiry again before display.
 * Typed seed submit (16/17): 17 begins with exact item/revision IDs32, then
 * algorithm u8 (1 SHA1,2 SHA256,3 SHA512), digit count u8, period LE u32,
 * four LE u16 length-prefixed UTF-8 fields (title, issuer, account, canonical
 * uppercase unpadded Base32 seed). A duplicate durable ID is never compared
 * to any existing seed: reconcile by nonsecret receipt instead.
 * 50 reads standalone TOTP settings for a live item/revision IDs32.
 * Reply: algorithm byte, digits byte, period LE32, no setup key.
 * 51 takes the same frame as 17 but requires zero length in the seed field.
 * Only the exact live revision supplies the unchanged key. 16/17 still
 * require a new nonempty seed. All three writes return a durable receipt.
 * Preview 18/19 opts into kind5 metadata (title, account, issuer); legacy
 * preview 13/14 remains compatible and does not expose that metadata.
 * Typed supplemental read 22: exact item/revision IDs32, kind u8 (3 card,
 * 4 identity), field u8 (1 holder/2 PAN/3 expiry/4 CVV, or 5 name/6 email/
 * 7 phone/8 address). Reply is one JSON element {field,value}, selected only.
 * Typed edit preview 23: exact IDs32 and kind u8; one JSON element with kind
 * plus editable metadata, card last_four/has_cvv only (never PAN/CVV prefill).
 * Both use zero durable ID, current live nonconflicted head and normal
 * snapshot/owner/deadline copy fences. No old opcode changes.
 * Typed supplemental mutation 24/25: externally tagged strict Card/Identity
 * JSON as in mobile; 25 prepends exact item/revision IDs32. Card number uses
 * explicit "keep" or {"set":{"value":...}}; CVV additionally "clear".
 * Keep requires the exact current live item of the same kind. Known durable
 * ID is never re-submitted or compared to an old secret; reconcile by its
 * authenticated receipt (10). No changes to old generic mutation behavior.
 * Each session allows 4096 single-use admission IDs. Poll and cancel with
 * the same expected session token and admission ID used for submit.
 * Poll without a matching request returns MYPASS_MISSING. A successful poll
 * transfers a lease. Release it exactly once with reply_free, even if copy
 * fails. On a completed Conflict, Io or Uncertain reply, or such a failure
 * copying a snapshot, release the lease. The prior session is locked. Use
 * its token with a fresh admission to unlock, then reconcile the durable
 * operation ID before deciding whether to retry. At the admission limit,
 * lock_exact first to renew the challenge. A rejected submit is not an
 * operation reply. It does not change session state.
 * STALE_ITEM is a completed normal targeted read/edit/code response from
 * the current authenticated storage after a stale/wrong-view/conflicted
 * selection. It carries no payload, does not publish or lock the session;
 * refresh the row metadata rather than retrying the old reference. It does
 * not replace storage Conflict/Io/Uncertain or durable receipt recovery.
 * Revoked leases are free-only. Last 32 revoked IDs are free-only. Older IDs return MYPASS_MISSING. */
int32_t mypass_local_v2_open(const uint8_t *path, size_t len,
                             uint8_t *out_client16, uint8_t *out_session16);
int32_t mypass_local_v2_submit(const uint8_t *client16, const uint8_t *request, size_t len);
#if defined(__linux__) && !defined(__ANDROID__)
/* Native trusted foreground UI only. begin duplicates real terminal fds.
 * A zero digest selects encrypted local replay only and never launches a client.
 * Confirm the supported subset explicitly after reviewing any rejected counts.
 * review outputs 15 sanitized counts (records, accepted, passkeys, rejected, default URI count,
 * malformed, unsupported type, organization, attachment, reprompt, unsupported
 * passkey, duplicate item, duplicate passkey, missing folder, bounds).
 * 1=pending. commit consumes exact reviewed generation; poll admission as
 * normal. No source credential bytes cross this ABI. */
int32_t mypass_local_v2_import_replay(const uint8_t *client16,const uint8_t *session16,uint8_t *job16);
int32_t mypass_local_v2_import_begin(const uint8_t *client16,const uint8_t *session16,
    const uint8_t *cli,size_t cli_len,const uint8_t *approved_digest32,
    const uint8_t *runtime,size_t runtime_len,int32_t stdin_fd,int32_t stderr_fd,uint8_t *job16);
int32_t mypass_local_v2_import_review(const uint8_t *client16,const uint8_t *session16,
    const uint8_t *job16,uint64_t *counts15);
int32_t mypass_local_v2_import_default(const uint8_t *client16,const uint8_t *session16,const uint8_t *job16,uint8_t mode);
int32_t mypass_local_v2_import_cancel(const uint8_t *client16,const uint8_t *session16,const uint8_t *job16);
int32_t mypass_local_v2_import_commit(const uint8_t *client16,const uint8_t *session16,
    const uint8_t *job16,const uint8_t *admission16,uint64_t deadline);
#endif
int32_t mypass_local_v2_cancel(const uint8_t *client16, const uint8_t *expected_session16,
                               const uint8_t *admission16);
int32_t mypass_local_v2_poll(const uint8_t *client16, const uint8_t *expected_session16,
                             const uint8_t *admission16, uint8_t *out_reply_id16, size_t *out_len);
int32_t mypass_local_v2_reply_copy(const uint8_t *reply_id16, uint8_t *out, size_t len);
int32_t mypass_local_v2_reply_free(const uint8_t *reply_id16);
int32_t mypass_local_v2_lock_exact(const uint8_t *client16, const uint8_t *session16,
                                   uint8_t *out_new_locked16);
int32_t mypass_local_v2_close_join(const uint8_t *client16);
uint64_t mypass_local_v2_now_ms(void);

#ifdef __cplusplus
}
#endif
#endif
