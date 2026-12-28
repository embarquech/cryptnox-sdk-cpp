/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * Copyright (c) 2026 Cryptnox SA
 */

/**
 * @file CryptnoxWallet.h
 * @brief High-level API for interacting with a Cryptnox Hardware Wallet over NFC.
 *
 * Declares @ref CryptnoxWallet, the main entry point for application code.
 * The class wires together the four abstract adapters supplied by the host
 * integration (NFC transport, crypto provider, logger, platform) and exposes
 * the wallet operations: card connection, secure channel establishment,
 * card info retrieval, PIN verification, transaction signing, and user-data
 * writing.
 *
 * @see CW_NfcTransport
 * @see CW_CryptoProvider
 * @see CW_Logger
 * @see CW_Platform
 */

#ifndef CRYPTNOXWALLET_H
#define CRYPTNOXWALLET_H

/******************************************************************
 * 1. Included files
 ******************************************************************/

#include "platform_compat.h"
#include "CW_Defs.h"
#include "CW_Logger.h"
#include "CW_Platform.h"
#include "CW_SecureChannel.h"
#include "CW_Utils.h"

/******************************************************************
 * 2. Typedefs / structs (sign API)
 ******************************************************************/

/** @brief Max name length stored on a Cryptnox card (per card spec). */
#define CW_CARD_NAME_MAX_LEN  (20U)

/** @brief Max email length stored on a Cryptnox card (per card spec). */
#define CW_CARD_EMAIL_MAX_LEN (60U)

/**
 * @struct CW_CardInfo
 * @ingroup api
 * @brief Subset of the Cryptnox card info returned by APDU 0x80FA0000.
 *
 * Mirrors the fields the Python SDK exposes as @c card._owner: ASCII name
 * and email programmed when the card was initialised. NUL-terminated.
 */
struct CW_CardInfo {
    char name[CW_CARD_NAME_MAX_LEN + 1U] {};    /**< NUL-terminated ASCII name. */
    char email[CW_CARD_EMAIL_MAX_LEN + 1U] {};  /**< NUL-terminated ASCII email. */

    CW_CardInfo() = default;
};

/**
 * @struct CW_SignRequest
 * @ingroup api
 * @brief Request parameters for @ref CryptnoxWallet::sign.
 *
 * Owns the PIN buffer for the lifetime of the request — the destructor
 * securely wipes it (@ref CW_Utils::secure_wipe), so allocating the request
 * on the stack inside a tight scope is the recommended pattern.
 */
struct CW_SignRequest {
    CW_SecureSession& session;       /**< Reference to an open secure session. */
    uint8_t keyType {};                 /**< Key / path type — one of the @c CW_SIGN_CURR_*, @c CW_SIGN_DERIVE_*, @c CW_SIGN_PINLESS_K1, @c CW_SIGN_*_ED25519 constants. */
    uint8_t signatureType {};           /**< Signature format — @c CW_SIGN_SIG_ECDSA_LOW_S / EOSIO / SCHNORR_BIP340. Ignored for Ed25519 key types (EdDSA is forced). */
    uint8_t pin[CW_MAX_PIN_LENGTH] {};  /**< PIN bytes (4–9 ASCII digits) up to the first 0x00; only those are sent. All zero = no PIN in the payload (PIN already verified with @ref CryptnoxWallet::verifyPin). Wiped by @ref CryptnoxWallet::sign and the destructor. */
    bool pinLessMode {};                /**< false = PIN path, true = PIN-less path (requires @c keyType == @ref CW_SIGN_PINLESS_K1). */
    const uint8_t* hash {};             /**< Data to sign. For ECDSA: a digest (typically 32 bytes). For Ed25519 (@c CW_SIGN_*_ED25519): the RAW message — the card hashes it internally. */
    uint8_t hashLength {};              /**< Length of @c hash. ECDSA / Schnorr: exactly @ref CW_HASH_SIZE. Ed25519: whatever the page leaves after the length prefix, the path actually sent and the PIN — 197 B with the current key, 181 B with a 4-level path; @ref CW_MAX_ED25519_MESSAGE_LENGTH (177) is the worst case. */
    const uint8_t* derivePath {};       /**< BIP32 path bytes for DERIVE modes; must be @c NULL (length 0) for CURR / PINLESS modes. */
    uint8_t derivePathLength {};        /**< Length of @c derivePath in bytes (must be a multiple of 4). */

    /**
     * @brief Construct a sign request with sensible defaults.
     * @param[in] sess    Open secure session.
     * @param[in] kType   Key type. Defaults to @ref CW_SIGN_CURR_K1.
     * @param[in] sigType Signature type. Defaults to @ref CW_SIGN_SIG_ECDSA_LOW_S.
     * @param[in] pinless PIN mode. Defaults to PIN required (@ref CW_SIGN_WITH_PIN).
     */
    explicit CW_SignRequest(CW_SecureSession& sess,
                            uint8_t kType   = CW_SIGN_CURR_K1,
                            uint8_t sigType = CW_SIGN_SIG_ECDSA_LOW_S,
                            bool pinless    = CW_SIGN_WITH_PIN)
        : session(sess), keyType(kType), signatureType(sigType),
          pinLessMode(pinless), hash(NULL), hashLength(0U),
          derivePath(NULL), derivePathLength(0U) {
    }

    /** @brief Securely wipes the PIN buffer. */
    ~CW_SignRequest() {
        CW_Utils::secure_wipe(pin, sizeof(pin));
    }
};

/**
 * @struct CW_SignResult
 * @brief Result of @ref CryptnoxWallet::sign.
 *
 * The error code is checked first: when it is @ref CW_OK the signature is
 * valid raw (r || s) on secp256k1 / secp256r1 (depending on the
 * @c keyType used). On any other code @c signature is left zero.
 */
struct CW_SignResult {
    uint8_t signature[CW_RAW_SIGNATURE_SIZE] {}; /**< Raw 64-byte signature: ECDSA r[32]||s[32], or Ed25519 R[32]||S[32]. Zero on failure. */
    uint8_t errorCode {};                        /**< @ref CW_OK on success, otherwise a @c CW_SIGN_* / @c CW_INVALID_SESSION code. */
    uint16_t cardSw {};                          /**< Card status word once the SIGN APDU was sent (0x9000 on success, 0x63Cx on a wrong PIN with x tries left), 0 if none was received. A non-9000 SW is unauthenticated: see @ref CW_SecureChannel::lastCardSw. */

    /** @brief Construct a default-failure result. */
    CW_SignResult() : errorCode(CW_NOK) {
    }
};

/******************************************************************
 * 3. CryptnoxWallet class
 ******************************************************************/

/**
 * @class CryptnoxWallet
 * @ingroup api
 * @brief High-level interface for interacting with a Cryptnox Hardware Wallet over NFC.
 *
 * Manages card connection, secure channel establishment (delegated to
 * @ref CW_SecureChannel), PIN verification, transaction signing, user-data
 * writing, and card-info retrieval.
 *
 * Dependencies are injected by the caller via the constructor. The class
 * itself only talks to the four abstract adapters, keeping the
 * implementation platform-independent.
 *
 * @par Typical lifecycle
 * @code
 * CryptnoxWallet wallet(transport, logger, crypto, platform);
 * wallet.begin();
 *
 * CW_SecureSession session;
 * if (wallet.connect(session)) {
 *     wallet.verifyPin(session, pin, pinLen);
 *     wallet.sign(req);
 * }
 * wallet.disconnect(session);   // mandatory — even on connect() failure
 * @endcode
 *
 * @note Single-shot use — the class is non-copyable. Reuse the same
 *       @ref CryptnoxWallet instance across multiple card sessions; do not
 *       construct one per APDU.
 */
class CryptnoxWallet {
public:
    /**
     * @brief Construct a CryptnoxWallet.
     *
     * @param driver   Reference to the NFC transport implementation.
     * @param logger   Reference to the logging implementation.
     * @param crypto   Reference to the crypto provider implementation.
     * @param platform Reference to the platform abstraction (for sleep_ms).
     */
    CryptnoxWallet(CW_NfcTransport& driver, CW_Logger& logger,
                   CW_CryptoProvider& crypto, CW_Platform& platform);

    CryptnoxWallet(const CryptnoxWallet&) = delete;
    CryptnoxWallet& operator=(const CryptnoxWallet&) = delete;

    /**
     * @brief Initialize the NFC module via the underlying transport driver.
     * @return true if the module was successfully initialised, false otherwise.
     */
    bool begin();

    /**
     * @brief Connect to the Cryptnox card and establish a secure channel.
     *
     * Retries the full card activation sequence up to @c CW_CONNECT_MAX_ATTEMPTS
     * times. On any failure (including transient transport errors) the session
     * is securely wiped before the next attempt so no partial key material
     * can survive a retry (CRIT-04).
     *
     * @param[out] session Secure session to populate with derived keys and IV
     *                     on success; left zero-wiped on failure.
     * @return true if the secure channel was established and @p session is
     *         ready for use, false otherwise.
     *
     * @post On true: @p session holds valid Kenc / Kmac / IV.
     * @post On false: @p session is zero-wiped.
     * @warning Always call @ref disconnect() after this — even on failure — to
     *          release the reader for the next card cycle.
     */
    bool connect(CW_SecureSession& session);

    /**
     * @brief Establish a secure channel (SELECT → certificate → ECDH → mutual auth).
     *
     * Lower-level than @ref connect(): runs the full activation sequence once,
     * without the retry loop. Used internally by @ref connect(); exposed for
     * advanced callers that handle retry policy themselves.
     *
     * @param[out] session Secure session to populate.
     * @return true if mutual authentication succeeded, false if any step of
     *         the activation sequence (SELECT, certificate chain verification,
     *         ECDH, MAC check) failed.
     *
     * @warning All sensitive ephemeral key material is wiped from the stack
     *          on every exit path (H-01, M-02).
     */
    bool establishSecureChannel(CW_SecureSession& session);

    /**
     * @brief Certificate-chain result of the last @ref establishSecureChannel().
     *
     * Lets a caller tell a card that failed its authenticity check from one
     * that was pulled away or did not answer — both make
     * establishSecureChannel() return false.
     *
     * @return @c CW_CERT_OK unless the last attempt reached the chain check and
     *         it failed; then the @c CW_CERT_* code (@ref CW_Defs.h). Reset to
     *         @c CW_CERT_OK at the start of every attempt.
     */
    uint8_t lastCertResult() const { return _lastCertResult; }

    /**
     * @brief Disconnect and securely clear the session.
     *
     * Wipes any session keys and resets the NFC reader so the next card
     * detection cycle starts from a clean state.
     *
     * @param[in,out] session Session to clear (always wiped). Safe to pass a
     *                        never-connected or partially-connected session.
     *
     * @pre Must be called at the end of every card-processing iteration —
     *      including iterations where @ref connect() failed — otherwise the
     *      NFC reader may remain in an unresponsive state.
     */
    void disconnect(CW_SecureSession& session);

    /**
     * @brief Send a secured GET CARD INFO APDU (0x80FA0000) and optionally
     *        decode the owner name/email from the response.
     *
     * @param[in,out] session  Valid secure session.
     * @param[out]    info     Optional output. When non-NULL and the call
     *                         succeeds, populated with the card's owner
     *                         name and email (ASCII, NUL-terminated).
     * @return true if the secure exchange completed and (when @c info is
     *         non-NULL) parsing the name/email fields succeeded. @p info is
     *         only written on success; fields with bytes outside printable
     *         ASCII are refused.
     */
    bool getCardInfo(CW_SecureSession& session, CW_CardInfo* info = NULL);

    /**
     * @brief Verify the PIN code on the card.
     *
     * Sends an encrypted VERIFY PIN APDU. The card maintains a try counter:
     * every wrong attempt decrements it, and reaching zero locks the PIN
     * permanently until a successful PUK / re-initialisation flow.
     *
     * @param[in,out] session   Valid secure session.
     * @param[in]     pin       PIN bytes (ASCII digits, 4–9 characters).
     * @param[in]     pinLength Length of the PIN (must be in
     *                          [@ref CW_MIN_PIN_LENGTH, @ref CW_MAX_PIN_LENGTH]).
     * @return true if the card accepted the PIN, false on wrong PIN, closed
     *         or invalid session, length out of range, a non-digit byte, or
     *         transport / MAC failure.
     *
     * @warning Each failed attempt decrements the card's PIN counter. Treat
     *          a false return as "wrong PIN" only after confirming session
     *          validity — a transport glitch should not be retried with a
     *          new PIN. A wrong PIN or any card / transport failure clears @p session:
     *          call @ref connect again before the next command.
     */
    bool verifyPin(CW_SecureSession& session, const uint8_t* pin, uint8_t pinLength);

    /**
     * @brief Read a public key from the card for a BIP32 derivation path.
     *
     * Sends an encrypted GET PUBLIC KEY APDU (@c 80 C2 P1 01) with the
     * wire-format path as data, and returns the uncompressed key with the
     * @c 0x04 SEC1 prefix stripped — the form
     * @ref CW_Tron::addressFromPublicKey and the Ethereum address derivation
     * both expect.
     *
     * Without this a terminal cannot learn which account the card in front of
     * it owns, so the account has to be compiled in; with it, any card works.
     *
     * @param[in,out] session          Valid secure session.
     * @param[in]     derivePath       Wire-format BIP32 path (5 big-endian
     *                                 uint32 levels, hardened levels carrying
     *                                 the high bit), or @c NULL to read the
     *                                 card's current key.
     * @param[in]     derivePathLength Length of @p derivePath in bytes; must be
     *                                 a multiple of 4 and at most
     *                                 @ref CW_MAX_DERIVE_PATH_LENGTH. Pass 0
     *                                 with a @c NULL path.
     * @param[out]    publicKey64      64-byte output: X || Y.
     * @return true on success; false on bad arguments, a closed session, a
     *         card refusal, or a response that is not an uncompressed key.
     *
     * @pre The PIN must already have been verified for this session (see
     *      @ref verifyPin) — the card refuses the export otherwise, except on
     *      the PIN-less path.
     */
    bool getPublicKey(CW_SecureSession& session,
                      const uint8_t* derivePath, uint8_t derivePathLength,
                      uint8_t* publicKey64);

    /**
     * @brief Sign a digest or message using a card-resident key.
     *
     * Builds the SIGN payload, sends it through the secure channel and
     * returns the signature in its 64-byte raw form. Depending on the key and
     * signature type:
     *
     * - **ECDSA** (@ref CW_SIGN_SIG_ECDSA_LOW_S / @ref CW_SIGN_SIG_ECDSA_EOSIO):
     *   @c hash is exactly a 32-byte digest. Payload: hash || optional BIP32
     *   path || optional PIN. The card's DER signature is unpacked to
     *   r[32] || s[32]; zero or malformed r / s is refused.
     * - **Ed25519** (@c CW_SIGN_*_ED25519, applet 2.0+): @c hash is the RAW
     *   message, the card hashes it. Payload: len(2, big-endian) || message ||
     *   optional path || optional PIN. P2 is forced to @ref CW_SIGN_SIG_EDDSA.
     *   The card returns a raw 64-byte R[32] || S[32]. The maximum message
     *   length depends on the path sent: 197 bytes with the current key,
     *   181 bytes with a 4-level path.
     * - **Schnorr BIP340** (@ref CW_SIGN_SIG_SCHNORR_BIP340): @c hash is a
     *   32-byte digest; the card returns a raw 64-byte signature, no DER.
     *
     * @param[in] request Sign parameters — must reference a valid secure
     *                    session, the digest or message, the desired
     *                    key/signature type, and the PIN (unless
     *                    @c pinLessMode is set).
     * @return @ref CW_SignResult. On success @c errorCode is @ref CW_OK and
     *         @c signature holds the 64-byte raw signature. On failure the
     *         signature is zeroed and @c errorCode indicates the cause:
     *
     * @retval CW_OK                                  Signature valid.
     * @retval CW_INVALID_SESSION                     Secure channel not open.
     * @retval CW_SIGN_KEY_TOO_SHORT                  Missing hash buffer or zero length.
     * @retval CW_SIGN_BAD_DIGEST_LENGTH              ECDSA / Schnorr digest that is not 32 bytes.
     * @retval CW_SIGN_INVALID_PATH                   Bad derivation path, or a path with a
     *                                                current-key / PIN-less key type.
     * @retval CW_SIGN_MESSAGE_TOO_LONG               Hash/message too long for the key type.
     * @retval CW_SIGN_UNSUPPORTED_KEY_TYPE           Unknown key or signature type, derive-and-make-current,
     *                                                or Ed25519 on an applet older than 2.0.
     * @retval CW_SIGN_PIN_INCORRECT                  PIN malformed locally (1-3 bytes or not
     *                                                ASCII digits); nothing was sent.
     * @retval CW_SIGN_PIN_REJECTED                   Card refused the PIN (SW 63Cx, x = tries
     *                                                left, in @c cardSw). Do not retry the same PIN.
     * @retval CW_SIGN_NO_KEY_LOADED                  Card refused the SIGN APDU with another SW
     *                                                (in @c cardSw).
     * @retval CW_SIGN_CHANNEL_ERROR                  Transport, MAC or response-format failure;
     *                                                the session is cleared, reconnect.
     * @retval CW_NOK                                 Malformed signature in the card's answer.
     * @retval CW_SIGN_KEY_TOO_SHORT_WITH_PINLESS_MODE
     *                                                @c pinLessMode and @ref CW_SIGN_PINLESS_K1
     *                                                not used together.
     *
     * @warning When @c pinLessMode is false the @c request.pin field must be
     *          populated (or all zero after @ref verifyPin). sign() wipes
     *          @c request.pin before returning, so set it again before reusing
     *          the request; the caller must zero any other copy.
     */
    CW_SignResult sign(CW_SignRequest& request);

    /**
     * @brief Read a card-resident public key (GET PUBLIC KEY, APDU 0x80C2).
     *
     * Returns the key exactly as the card sends it: for @ref CW_SIGN_CURR_ED25519 /
     * @ref CW_SIGN_DERIVE_ED25519 a raw 32-byte Ed25519 key (the Solana address bytes);
     * for k1/r1 key types the 65-byte uncompressed point (0x04 || X[32] || Y[32]).
     *
     * @param[in,out] session          Valid secure session.
     * @param[in]     keyType          One of the @c CW_SIGN_CURR_* / @c CW_SIGN_DERIVE_* constants;
     *                                 anything else (derive-and-make-current, PIN-less, unknown curve) is refused.
     * @param[in]     derivePath       BIP32 path bytes for DERIVE key types; must be @c NULL for current-key.
     * @param[in]     derivePathLength Length of @p derivePath (multiple of 4); must be 0 for current-key.
     * @param[out]    pubKey           Buffer to receive the raw key bytes.
     * @param[in]     pubKeyBufSize    Size of @p pubKey (≥ 32 for Ed25519, ≥ 65 for k1/r1).
     * @param[out]    pubKeyLength     Actual number of key bytes written on success.
     * @return true on success, false on closed/invalid session, bad parameters,
     *         a buffer too small for the returned key, a key of the wrong length
     *         or format (Ed25519: 32 bytes; k1/r1: 65 bytes starting 0x04, or a
     *         bare 64-byte X || Y), or transport / MAC failure.
     *
     * @note Ed25519 key types require applet v2.0+. On an older applet this
     *       returns false without sending anything.
     */
    bool getPublicKey(CW_SecureSession& session, uint8_t keyType,
                      const uint8_t* derivePath, uint8_t derivePathLength,
                      uint8_t* pubKey, uint16_t pubKeyBufSize, uint16_t& pubKeyLength);

    /**
     * @brief Write user data (WRITE APDU 0x80FC, P1=0 user-data slot, single page).
     *
     * Writes @p data in one APDU to page 0 of the card's single 3600-byte
     * user-data area (three 1200-byte pages, P2 = page index).
     *
     * - At most @ref CW_USER_DATA_PAGE_SIZE (208) bytes, page 0 only.
     * - Each write replaces the previous content: the card sets the stored
     *   length to this write's length. Nothing is appended.
     * - The limit is the transport's, not the card's. A page is one APDU on
     *   the card (up to 1239 bytes), but this SDK caps APDUs at 255 bytes
     *   (PN532 frame size; @c sendAPDU takes a @c uint8_t length), and pages 1
     *   and 2 are refused until page 0 holds a full 1200 bytes. A full page
     *   would also need a ~1240-byte buffer, ruling out AVR targets.
     *
     * Writing more needs extended APDUs in the SDK (readers such as PN7150 or
     * PC/SC, targets such as ESP32) or an applet change (offset/append on P2).
     *
     * @param[in,out] session    Valid secure session.
     * @param[in]     data       Data to write.
     * @param[in]     dataLength Bytes to write (1..CW_USER_DATA_PAGE_SIZE).
     * @return true on success, false on closed session, bad parameters,
     *         @p dataLength above one page, or transport / MAC failure.
     */
    bool writeUserData(CW_SecureSession& session,
                       const uint8_t* data, uint16_t dataLength);

    /**
     * @brief Parse a DER-encoded ECDSA signature to extract raw r and s values.
     *
     * @param[in]  der       DER-encoded signature bytes.
     * @param[in]  derLength DER length.
     * @param[out] r         Buffer for r (at least 33 bytes).
     * @param[out] rLength   Actual r length written.
     * @param[out] s         Buffer for s (at least 33 bytes).
     * @param[out] sLength   Actual s length written.
     * @return true on success, false on malformed DER: a missing tag or length
     *         byte, a long-form or mismatched SEQUENCE length, trailing bytes,
     *         an empty or over-long INTEGER, a 33-byte INTEGER without
     *         the 0x00 pad, or r / s equal to 0.
     */
    static bool parseDerSignature(const uint8_t* der, uint8_t derLength,
                                  uint8_t* r, uint8_t& rLength,
                                  uint8_t* s, uint8_t& sLength);

private:
    CW_Logger&       _logger;   ///< Logging interface.
    CW_Platform&     _platform; ///< Platform abstraction (sleep_ms).
    CW_SecureChannel _secure;   ///< Owned secure channel.
    uint8_t          _lastCertResult = CW_CERT_OK; ///< See lastCertResult().

    static bool isSecureChannelOpen(const CW_SecureSession& session);
    bool printPN532FirmwareVersion();

    /* Sign helper methods */
    bool validateSignRequest(const CW_SignRequest& request, CW_SignResult& result);
    static void buildSignPayload(const CW_SignRequest& request, uint8_t* data, uint16_t& dataLength);
    bool sendSignApdu(CW_SignRequest& request, const uint8_t* data, uint16_t dataLength,
                      uint8_t* derResponse, uint16_t derResponseSize,
                      uint16_t& derLength, CW_SignResult& result);
    bool extractRawSignature(const uint8_t* derResponse, uint16_t derLength, CW_SignResult& result);
    void debugPrintSignature(const uint8_t* signature);
};

#endif // CRYPTNOXWALLET_H
