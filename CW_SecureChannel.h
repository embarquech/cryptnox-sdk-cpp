/*
 * SPDX-License-Identifier: LGPL-3.0-or-later
 * Copyright (c) 2026 Cryptnox SA
 */

/**
 * @file CW_SecureChannel.h
 * @brief Cryptnox secure channel protocol over NFC.
 *
 * Declares @ref CW_SecureChannel, responsible for every low-level APDU
 * exchange required to establish and use an authenticated, encrypted
 * session with a Cryptnox Hardware Wallet:
 *  - SELECT AID
 *  - Manufacturer + card certificate retrieval and chain verification
 *  - Ephemeral key extraction and ECDH session key derivation
 *  - MUTUALLY AUTHENTICATE
 *  - AES-CBC + MAC secure messaging (encrypt / decrypt / SW check)
 *
 * The class is composed inside @ref CryptnoxWallet and is not normally used
 * directly by application code.
 */

#ifndef CW_SECURECHANNEL_H
#define CW_SECURECHANNEL_H

/******************************************************************
 * 1. Public constants
 ******************************************************************/

#define CW_PAIRING_DATA       "Cryptnox Basic CommonPairingData"
#define CW_PAIRING_DATA_BYTES (sizeof(CW_PAIRING_DATA) - 1U)

/******************************************************************
 * 2. Included files
 ******************************************************************/

#include "platform_compat.h"
#include "CW_NfcTransport.h"
#include "CW_Logger.h"
#include "CW_CryptoProvider.h"
#include "CW_Platform.h"
#include "CW_Defs.h"          /* for CW_SecureSession, CW_Curve, and constants */

/******************************************************************
 * 2. Class declaration
 ******************************************************************/

/**
 * @class CW_SecureChannel
 * @ingroup protocol
 * @brief Implements the Cryptnox secure channel protocol over NFC.
 *
 * Handles all low-level APDU exchanges required to establish and use
 * a secure session with the Cryptnox smart card:
 *  - Application selection (SELECT APDU)
 *  - Card certificate retrieval and ephemeral key extraction
 *  - ECDH-based session key derivation (OPEN SECURE CHANNEL + MUTUALLY AUTHENTICATE)
 *  - AES-CBC-MAC secure messaging (encrypt / decrypt / MAC verify)
 *  - Status word checking
 *
 * CW_SecureChannel is composed inside CryptnoxWallet and is not
 * intended to be used directly by application code.
 */
class CW_SecureChannel {
public:
    /**
     * @brief Construct a CW_SecureChannel.
     *
     * @param driver   Reference to the NFC transport.
     * @param logger   Reference to the logging interface.
     * @param crypto   Reference to the crypto provider.
     * @param platform Reference to the platform abstraction (for sleep_ms).
     */
    CW_SecureChannel(CW_NfcTransport& driver, CW_Logger& logger,
                     CW_CryptoProvider& crypto, CW_Platform& platform);

    CW_SecureChannel(const CW_SecureChannel&) = delete;
    CW_SecureChannel& operator=(const CW_SecureChannel&) = delete;

    /**
     * @brief Initialize the NFC transport module.
     * @return true if the module was successfully initialised, false otherwise.
     */
    bool begin();

    /**
     * @brief Detect a passive NFC target (ISO-DEP card).
     * @return true if a card was found, false otherwise.
     */
    bool inListPassiveTarget();

    /**
     * @brief Reset the NFC reader hardware.
     */
    void resetReader();

    /**
     * @brief Print the NFC reader firmware version to the logger.
     * @return true on success, false otherwise.
     */
    bool printFirmwareVersion();

    /**
     * @brief Applet major version read at the last SELECT.
     * @return 1 for 1.6.x, 2 for 2.x, 0 if unknown (no SELECT yet).
     */
    uint8_t appletMajor() const { return _appletMajor; }

    /**
     * @brief Status word of the last @ref aesCbcEncrypt exchange.
     *
     * The inner SW when the response MAC verified, otherwise the bare outer
     * SW (which carries no MAC: an NFC man-in-the-middle can forge it), or 0
     * when no SW was received (transport, MAC or local failure).
     * Use it to tell a wrong PIN (63Cx, x = tries left) from other failures.
     */
    uint16_t lastCardSw() const { return _lastCardSw; }

    /**
     * @brief Send the SELECT APDU to activate the Cryptnox application.
     *
     * Also records the applet major version (SELECT byte 1), which gates the
     * 2.0 channel features: the anti-replay MAC counter and the mutual-auth proof.
     *
     * On 1.6.x the response MAC uses a zero IV and no counter, so a response
     * recorded earlier in the same session can be replayed for a later command
     * (only its first block decrypts wrongly). That is a protocol limit: build
     * with @c -DCW_MIN_APPLET_MAJOR=2 wherever only 2.x cards are deployed.
     * @return true on success, false otherwise.
     */
    bool selectApdu();

    /**
     * @brief Retrieve the card's ephemeral public key via GET CARD CERTIFICATE.
     *
     * Sends a random challenge nonce to the card and stores it internally.
     * The nonce echo check is performed inside verifyCertificateChain() to
     * ensure replay protection is coupled with signature verification.
     *
     * @param[out] cardCertificate       Buffer to receive the raw certificate bytes.
     * @param[out] cardCertificateLength Actual certificate length (bytes).
     * @return true on success, false otherwise.
     */
    bool getCardCertificate(uint8_t* cardCertificate, uint8_t& cardCertificateLength);

    /**
     * @brief Extract the card's ephemeral EC P-256 public key from a certificate.
     *
     * @param[in]  cardCertificate      Raw certificate bytes.
     * @param[in]  cardCertLen          Length of @p cardCertificate.
     * @param[out] cardEphemeralPubKey  64-byte key (X||Y, no 0x04 prefix) for ECDH.
     * @param[out] fullEphemeralPubKey65 Optional 65-byte key including 0x04 prefix.
     * @return true on success, false otherwise.
     */
    static bool extractCardEphemeralKey(const uint8_t* cardCertificate,
                                        uint8_t cardCertLen,
                                        uint8_t* cardEphemeralPubKey,
                                        uint8_t* fullEphemeralPubKey65 = NULL);

    /**
     * @brief Send OPEN SECURE CHANNEL and retrieve the session salt.
     *
     * Generates a client EC key pair via the crypto provider and sends the
     * public key to the card; the card responds with a 32-byte salt that
     * later feeds into Kenc / Kmac derivation in @ref mutuallyAuthenticate.
     *
     * @param[out] salt             32-byte session salt returned by the card.
     * @param[out] clientPublicKey  64-byte freshly generated client public key.
     * @param[out] clientPrivateKey 32-byte freshly generated client private key.
     * @param[in]  sessionCurve     ECC curve for key generation (secp256r1).
     * @return true on success, false otherwise.
     *
     * @pre @ref selectApdu must have been called successfully.
     * @warning @p clientPrivateKey is sensitive — the caller MUST wipe it
     *          via @ref CW_Utils::secure_wipe on every exit path.
     */
    bool openSecureChannel(uint8_t* salt,
                           uint8_t* clientPublicKey,
                           uint8_t* clientPrivateKey,
                           CW_Curve sessionCurve);

    /**
     * @brief Perform ECDH derivation and MUTUALLY AUTHENTICATE with the card.
     *
     * Final step of the secure channel handshake:
     *  1. ECDH shared secret = clientPrivateKey · cardEphemeralPubKey
     *  2. (Kenc || Kmac) ← SHA-512(sharedSecret || pairingKey || salt);
     *     initial IV = Kenc[:16], MAC counter = 0
     *  3. Sends a 32-byte random challenge as the first wrapped command
     *     (MUTUALLY AUTHENTICATE, MAC counter 1); the response MAC is verified
     *  4. Applet 2.0+: checks the response equals SHA256(Kenc || challenge),
     *     proving the card holds this session's Kenc. 1.6.x replies random bytes
     *     and only the length is checked.
     *
     * @param[out] session             Secure session populated with derived keys + initial IV.
     * @param[in]  salt                32-byte salt from @ref openSecureChannel.
     * @param[in]  clientPublicKey     64-byte client public key.
     * @param[in]  clientPrivateKey    32-byte client private key.
     * @param[in]  sessionCurve        ECC curve.
     * @param[in]  cardEphemeralPubKey 64-byte card ephemeral public key.
     * @return true on success, false if ECDH failed, the card's challenge
     *         response did not match, or any APDU exchange failed.
     *
     * @pre @ref openSecureChannel must have been called and returned true.
     * @post On true: @p session has Kenc, Kmac, and rolling IV ready for
     *       @ref aesCbcEncrypt. On false: @p session is cleared.
     * @warning All ephemeral key material in the caller's stack
     *          (@p clientPrivateKey, @p salt) must be wiped after this call.
     */
    bool mutuallyAuthenticate(CW_SecureSession& session,
                              const uint8_t* salt,
                              uint8_t* clientPublicKey,
                              const uint8_t* clientPrivateKey,
                              CW_Curve sessionCurve,
                              const uint8_t* cardEphemeralPubKey);

    /**
     * @brief Retrieve the manufacturer certificate stored in card flash.
     *
     * @param[out] cert    Buffer to receive the raw DER certificate bytes.
     * @param[out] certLen Actual certificate length written.
     * @return true on success, false if APDU fails or buffer too small.
     */
    bool getManufacturerCertificate(uint8_t* cert, uint16_t& certLen);

    /**
     * @brief Fetch and cache the manufacturer certificate before getCardCertificate().
     *
     * The Cryptnox card state machine advances after GET_CARD_CERTIFICATE (INS=F8)
     * and will not respond to GET_MANUFACTURER_CERTIFICATE (INS=F7) after that point.
     * Call this method immediately after selectApdu() and before getCardCertificate()
     * so that verifyCertificateChain() can use the cached copy without an APDU.
     *
     * @return true if the certificate was fetched and cached, false otherwise.
     */
    bool preFetchManufacturerCert();

    /**
     * @brief Verify the full card certificate chain against the trusted CA.
     *
     * Walks the cached manufacturer certificate (fetched earlier by
     * @ref preFetchManufacturerCert), verifies its ECDSA signature against
     * each entry in @ref CW_TRUSTED_CA_KEYS, then verifies the card's
     * ephemeral certificate against the manufacturer public key. Also
     * checks that the challenge nonce sent in @ref getCardCertificate was
     * echoed back inside the card certificate.
     *
     * @param[in] cardCert    Raw card certificate bytes (typically 146 bytes).
     * @param[in] cardCertLen Length of @p cardCert.
     * @return One of the @c CW_CERT_* result codes:
     *
     * @retval CW_CERT_OK                 Chain verified end-to-end.
     * @retval CW_CERT_FORMAT_ERROR       Malformed certificate / unexpected TLV.
     * @retval CW_CERT_NONCE_MISMATCH     Card did not echo the challenge nonce.
     * @retval CW_CERT_CARD_SIG_INVALID   Card cert ECDSA signature failed verification.
     * @retval CW_CERT_MANUF_SIG_INVALID  Manufacturer cert signature does not match any trusted CA key.
     * @retval CW_CERT_KEY_NOT_FOUND      Device public-key OID not found in the certificate.
     *
     * @pre @ref preFetchManufacturerCert must have been called and returned
     *      true (the manufacturer certificate is cached internally and not
     *      re-fetchable after @ref getCardCertificate).
     * @pre @ref getCardCertificate must have been called so the challenge
     *      nonce is recorded internally.
     */
    uint8_t verifyCertificateChain(const uint8_t* cardCert, uint8_t cardCertLen);

    /**
     * @brief AES-CBC encrypt + MAC, send APDU, and decrypt response.
     *
     * Performs one secure messaging round-trip: pads and encrypts @p data
     * with Kenc using a copy of the current IV; computes a raw AES-CBC-MAC
     * (16-byte tag, not CMAC) over (header || Lc block || cipher) with Kmac;
     * sends the wrapped APDU; on the response, verifies the MAC and decrypts
     * the payload. Only then does the session IV move: the new IV is the
     * first 16 bytes of the response, i.e. the card's response MAC (rolling IV).
     *
     * @param[in,out] session               Secure session (Kenc / Kmac / IV).
     * @param[in]     apdu                  APDU header (CLA, INS, P1, P2).
     * @param[in]     apduLength            Header length (must be 4).
     * @param[in]     data                  Plaintext payload.
     * @param[in]     dataLength            Plaintext length (≤ @ref CW_USER_DATA_PAGE_SIZE).
     * @param[out]    decryptedOutput       Buffer for the decrypted response payload, or NULL.
     * @param[in]     decryptedOutputSize   Capacity of @p decryptedOutput. Only the card
     *                decides how long its answer is, so pass the real size: a payload that
     *                does not fit is refused instead of overrunning the buffer.
     * @param[out]    decryptedOutputLength Receives the decrypted payload length, or NULL.
     * @return true if the APDU was sent and the response MAC verified +
     *         decrypted successfully; false otherwise. The session is cleared
     *         (renegotiate) on an exhausted MAC counter, a MAC IV or MAC
     *         computation failure, a send-length failure, a transport failure
     *         (including a driver reporting more bytes than the buffer holds),
     *         a bad response MAC, or any status word other than 9000. It is
     *         NOT cleared on bad parameters (header not 4 bytes, payload too
     *         large) or a data encryption failure, both before the counter
     *         advances. @ref lastCardSw gives the card's status word.
     *
     * @pre @p session must be the output of a successful
     *      @ref mutuallyAuthenticate call.
     * @warning Mutates @c session.iv. The failures listed above clear the
     *          session automatically. That includes a card error such as a
     *          wrong PIN (0x63Cn): a bare status word carries no MAC and may
     *          be forged in the NFC path, and keeping the old IV would let
     *          the card silently mis-decrypt the next command's first block.
     *          Reconnect before the next command.
     * @warning Reuses module-private static buffers (@c s_apduBuf, @c s_macBuf,
     *          @c s_dataBuf). Not safe to call concurrently from multiple
     *          tasks; serialise at the application level.
     */
    bool aesCbcEncrypt(CW_SecureSession& session,
                       const uint8_t apdu[], uint16_t apduLength,
                       const uint8_t data[], uint16_t dataLength,
                       uint8_t* decryptedOutput, uint16_t decryptedOutputSize,
                       uint16_t* decryptedOutputLength);

    /**
     * @brief @ref aesCbcEncrypt for a command whose response payload is discarded.
     *
     * The output buffer and its capacity come as a pair in the full overload,
     * so there is no way to pass one without the other.
     */
    bool aesCbcEncrypt(CW_SecureSession& session,
                       const uint8_t apdu[], uint16_t apduLength,
                       const uint8_t data[], uint16_t dataLength);

    /**
     * @brief Verify MAC and decrypt an encrypted APDU response.
     *
     * Internal helper called from @ref aesCbcEncrypt — exposed for the fuzz
     * harness. Verifies the response MAC against Kmac, then decrypts the
     * payload with Kenc using the supplied IV (which is the MAC of the
     * sent request, by protocol).
     *
     * @param[in,out] session               Secure session.
     * @param[in]     response              Encrypted response buffer (MAC || cipher || SW).
     * @param[in]     responseLen           Response length.
     * @param[in]     macValue              MAC of the request — used as decrypt IV.
     * @param[out]    decryptedOutput       Plaintext output buffer, or NULL.
     * @param[in]     decryptedOutputSize   Capacity of @p decryptedOutput; see @ref aesCbcEncrypt.
     * @param[out]    decryptedOutputLength Plaintext output length, or NULL.
     * @return true if MAC matched and decryption succeeded, false otherwise.
     *
     * @warning A false return indicates either tampering or a corrupted
     *          channel — the session must not be reused without renegotiation.
     */
    bool aesCbcDecrypt(const CW_SecureSession& session,
                       uint8_t* response, size_t responseLen,
                       uint8_t* macValue,
                       uint8_t* decryptedOutput, uint16_t decryptedOutputSize,
                       uint16_t* decryptedOutputLength);

    /**
     * @brief Verify the SW1/SW2 status word at the end of an APDU response.
     *
     * @param response       APDU response buffer.
     * @param responseLength Response length.
     * @param sw1Expected    Expected SW1 byte.
     * @param sw2Expected    Expected SW2 byte.
     * @return true if last two bytes match expectations, false otherwise.
     */
    bool checkStatusWord(const uint8_t* response, uint16_t responseLength,
                         uint8_t sw1Expected, uint8_t sw2Expected);

    /**
     * @brief Parse a DER ECDSA signature into raw r[32] || s[32].
     *
     * Strict: the SEQUENCE must end exactly after s, and each INTEGER must be
     * 1-33 bytes (33 only with the 0x00 sign pad) and non-zero.
     *
     * @param[in]  der    DER signature (SEQUENCE { INTEGER r, INTEGER s }).
     * @param[in]  derLen Bytes available at @p der (the SEQUENCE may be shorter).
     * @param[out] raw64  64-byte output, zeroed on failure.
     * @return true if well formed with r, s != 0.
     */
    static bool parseDerSigToRaw(const uint8_t* der, uint8_t derLen,
                                 uint8_t* raw64);

private:
    CW_NfcTransport&   _driver;   ///< NFC transport for APDU exchange.
    CW_Logger&         _logger;   ///< Logging interface.
    CW_CryptoProvider& _crypto;   ///< Crypto operations (AES, SHA, ECDH, RNG).
    CW_Platform&       _platform; ///< Platform abstraction (sleep_ms).

    /** @brief Nonce sent in the last getCardCertificate() call; checked in verifyCertificateChain(). */
    uint8_t _lastNonce[CW_CERT_NONCE_SIZE] {};

    /** @brief True between getCardCertificate() and the verifyCertificateChain() that consumes the nonce. */
    bool _haveNonce {};

    /** @brief See @ref lastCardSw. */
    uint16_t _lastCardSw {};

    /** @brief Non-zero when s_mfCertBuf holds a valid pre-fetched manufacturer certificate.
     *  s_mfCertBuf is shared by every instance: one reader at a time. */
    uint16_t _cachedMfCertLen {};

    /** @brief Applet major version from the last SELECT (0 = unknown → legacy channel). */
    uint8_t _appletMajor {};

    /** @brief MAC IV for the current counter (zero on 1.6.x). @return false if AES failed. */
    bool macIvForCounter(const CW_SecureSession& session, uint8_t* macIv);

    bool verifyEcdsaSha256(const uint8_t* pubKey64,
                           const uint8_t* message, uint16_t msgLen,
                           const uint8_t* derSig, uint8_t derSigLen);

#ifdef CW_FUZZ_BUILD
    friend struct DerFuzzTarget;
#endif
};

#endif // CW_SECURECHANNEL_H
